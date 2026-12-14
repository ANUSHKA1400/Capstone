import struct
import socket
import json
from collections import defaultdict

def create_sample_pcap(pcap_path="sample_network.pcap"):
    """
    Generates a valid binary .pcap file containing:
    1. Cleartext HTTP login credential leak (from 192.168.1.150 to 10.0.0.1:80).
    2. Port scan simulation (from 192.168.1.200 probing 20 unique ports).
    3. TCP SYN flood attack (from 192.168.1.105 sending 15 SYN packets).
    """
    # PCAP Global Header: Magic Number, Version Major/Minor, Thiszone, Sigfigs, Snaplen, Network (1 = Ethernet)
    pcap_global_header = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)

    packets = []

    def build_ipv4_packet(src_ip, dst_ip, payload, proto=6, flags=0x02, dport=80):
        # Ethernet Header (14 bytes): Dst MAC, Src MAC, Type (0x0800 IPv4)
        eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00'
        
        # IP Header (20 bytes)
        src_bytes = socket.inet_aton(src_ip)
        dst_bytes = socket.inet_aton(dst_ip)
        ip_total_len = 20 + 20 + len(payload)
        ip_hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, ip_total_len, 54321, 0, 64, proto, 0, src_bytes, dst_bytes)

        # TCP Header (20 bytes)
        sport = 49152
        seq = 1000
        ack = 0
        data_offset = (5 << 4)  # 20 bytes header
        tcp_flags = flags        # 0x02 = SYN, 0x18 = PSH+ACK
        window = 64240
        tcp_hdr = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, data_offset, tcp_flags, window, 0, 0)

        raw_frame = eth + ip_hdr + tcp_hdr + payload
        frame_len = len(raw_frame)
        
        # Packet Header (16 bytes): ts_sec, ts_usec, incl_len, orig_len
        pkt_hdr = struct.pack('<IIII', 1700000000, 0, frame_len, frame_len)
        return pkt_hdr + raw_frame

    # 1. Cleartext HTTP Credential Leak Packet
    http_payload = b"POST /login HTTP/1.1\r\nHost: 10.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername=admin&password=SuperSecretPassword123!"
    packets.append(build_ipv4_packet("192.168.1.150", "10.0.0.1", http_payload, flags=0x18, dport=80))

    # 2. Port Scan Packets (20 unique ports from 192.168.1.200)
    for target_port in range(20, 40):
        packets.append(build_ipv4_packet("192.168.1.200", "10.0.0.1", b"", flags=0x02, dport=target_port))

    # 3. TCP SYN Flood Packets (15 SYN packets from 192.168.1.105)
    for _ in range(15):
        packets.append(build_ipv4_packet("192.168.1.105", "10.0.0.1", b"", flags=0x02, dport=80))

    with open(pcap_path, 'wb') as f:
        f.write(pcap_global_header)
        for pkt in packets:
            f.write(pkt)

def parse_network_forensics(pcap_file_path="sample_network.pcap"):
    """
    Parses a binary PCAP file frame-by-frame:
    - Extracts IPv4, TCP headers, and payload.
    - Detects Port Scans, SYN Floods, and Cleartext Password Leaks.
    - Returns structured JSON threat alerts with SOAR containment commands.
    """
    alerts = []
    alert_counter = 1

    port_scan_tracker = defaultdict(set)
    syn_flood_tracker = defaultdict(int)

    with open(pcap_file_path, 'rb') as f:
        global_hdr = f.read(24)
        if len(global_hdr) < 24:
            return alerts

        magic = struct.unpack('<I', global_hdr[:4])[0]
        endian = '<' if magic in (0xa1b2c3d4, 0xd4c3b2a1) else '>'

        while True:
            pkt_hdr = f.read(16)
            if len(pkt_hdr) < 16:
                break

            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f'{endian}IIII', pkt_hdr)
            frame_data = f.read(incl_len)
            if len(frame_data) < 34:  # 14 eth + 20 ip
                continue

            # Ethernet Protocol Check (0x0800 IPv4)
            eth_proto = struct.unpack('!H', frame_data[12:14])[0]
            if eth_proto != 0x0800:
                continue

            # IPv4 Header Parsing
            ip_hdr = frame_data[14:34]
            ip_fields = struct.unpack('!BBHHHBBH4s4s', ip_hdr)
            ip_proto = ip_fields[6]
            src_ip = socket.inet_ntoa(ip_fields[8])
            dst_ip = socket.inet_ntoa(ip_fields[9])

            # TCP Protocol Header Parsing
            if ip_proto == 6 and len(frame_data) >= 54:
                tcp_hdr = frame_data[34:54]
                tcp_fields = struct.unpack('!HHIIBBHHH', tcp_hdr)
                src_port = tcp_fields[0]
                dst_port = tcp_fields[1]
                tcp_flags = tcp_fields[5]

                payload = frame_data[54:]

                # 1. Detect Cleartext Credentials in HTTP Payloads
                if payload and (b'password=' in payload.lower() or b'passwd=' in payload.lower()):
                    alerts.append({
                        "alert_id": f"CS-ALERT-{alert_counter:04d}",
                        "source_module": "Module 2: Network Forensics",
                        "event_type": "CLEARTEXT_CREDENTIAL_LEAK",
                        "severity": "HIGH",
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "target_port": dst_port,
                        "soar_mitigation": {
                            "linux_iptables": f"sudo iptables -A INPUT -s {src_ip} -j DROP",
                            "windows_netsh": f'netsh advfirewall firewall add rule name="Block {src_ip}" dir=in action=block remoteip={src_ip}'
                        },
                        "description": f"Cleartext HTTP login credentials detected in packet stream from {src_ip} to {dst_ip}:{dst_port}"
                    })
                    alert_counter += 1

                # 2. Track Port Scan & SYN Flood Activity
                if (tcp_flags & 0x02):  # SYN Flag set
                    port_scan_tracker[src_ip].add(dst_port)
                    syn_flood_tracker[src_ip] += 1

    # Evaluate Port Scan Anomalies (>15 unique ports)
    for ip, ports in port_scan_tracker.items():
        if len(ports) > 15:
            alerts.append({
                "alert_id": f"CS-ALERT-{alert_counter:04d}",
                "source_module": "Module 2: Network Forensics",
                "event_type": "PORT_SCAN_ANOMALY",
                "severity": "MEDIUM",
                "source_ip": ip,
                "ports_probed_count": len(ports),
                "soar_mitigation": {
                    "linux_iptables": f"sudo iptables -A INPUT -s {ip} -j DROP",
                    "windows_netsh": f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}'
                },
                "description": f"Port scan detected: IP {ip} probed {len(ports)} unique target ports"
            })
            alert_counter += 1

    # Evaluate SYN Flood Anomalies (>=10 SYN packets)
    for ip, count in syn_flood_tracker.items():
        if count >= 10:
            alerts.append({
                "alert_id": f"CS-ALERT-{alert_counter:04d}",
                "source_module": "Module 2: Network Forensics",
                "event_type": "TCP_SYN_FLOOD_ATTACK",
                "severity": "CRITICAL",
                "source_ip": ip,
                "syn_packet_count": count,
                "soar_mitigation": {
                    "linux_iptables": f"sudo iptables -A INPUT -s {ip} -j DROP",
                    "windows_netsh": f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}'
                },
                "description": f"TCP SYN Flood attack detected: IP {ip} sent {count} unacknowledged SYN packets"
            })
            alert_counter += 1

    return alerts

if __name__ == "__main__":
    create_sample_pcap("sample_network.pcap")
    results = parse_network_forensics("sample_network.pcap")
    print(json.dumps(results, indent=2))