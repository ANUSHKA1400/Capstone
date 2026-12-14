import json
from datetime import datetime

from host_telemetry import create_sample_log, parse_host_telemetry
from network_forensics import create_sample_pcap, parse_network_forensics
from vulnerability_scanner import parse_vulnerability_scanner
from incident_response import parse_incident_response


def run_capstone_engine(): 
    """
    Central orchestrator for the cross-platform threat detection and active
    containment engine. Executes Modules 1 through 4 sequentially,
    aggregates findings, and runs the NIST SP 800-61r2 incident response.
    """
    print("=" * 80)
    print(" UNIVERSAL CAPSTONE CONCEPT: CROSS-PLATFORM THREAT DETECTION & CONTAINMENT ENGINE")
    print(" Modules 1–4 Integrated Execution Pipeline")
    print("=" * 80)
    print(f"[*] Execution Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    print(">>> [MODULE 1] Processing Host OS Telemetry Logs...")
    create_sample_log("auth.log")
    host_alerts = parse_host_telemetry("auth.log")
    print(f" [+] Module 1 Alerts Generated: {len(host_alerts)}")

    print("\n>>> [MODULE 2] Unpacking Binary PCAP Packet Streams...")
    create_sample_pcap("sample_network.pcap")
    net_alerts = parse_network_forensics("sample_network.pcap")
    print(f" [+] Module 2 Alerts Generated: {len(net_alerts)}")

    print("\n>>> [MODULE 3] Scanning Web Endpoints & Calculating CVSS v3.1 Metrics...")
    vuln_alerts = parse_vulnerability_scanner("http://target-app.internal")
    print(f" [+] Module 3 Vulnerabilities Identified: {len(vuln_alerts)}")

    print("\n>>> [MODULE 4] Executing NIST SP 800-61r2 Incident Response Playbook...")
    ir_playbook = parse_incident_response(
        target_host="10.0.0.1",
        attacker_ip="192.168.1.105",
        host_alerts=host_alerts,
        net_alerts=net_alerts,
        vuln_alerts=vuln_alerts,
    )
    containment_actions = ir_playbook["phases"][2]["containment_actions"]
    print(f" [+] Module 4 Playbook Status: EXECUTED ({len(containment_actions)} Containment Actions)")

    print("\n" + "=" * 80)
    print(" EXECUTIVE SOC THREAT & SOAR CONTAINMENT MATRIX")
    print("=" * 80)
    print(f"{'Source Module':<26} | {'Event / Vulnerability Title':<35} | {'Severity':<10}")
    print("-" * 80)

    all_findings = []
    for h in host_alerts:
        all_findings.append((h["source_module"], h["event_type"], h["severity"]))
    for n in net_alerts:
        all_findings.append((n["source_module"], n["event_type"], n["severity"]))
    for v in vuln_alerts:
        all_findings.append((v["source_module"], v["title"][:35], v["severity"]))

    for module, title, severity in all_findings:
        print(f"{module:<26} | {title:<35} | {severity:<10}")

    print("=" * 80)
    unified_telemetry = {
        "execution_timestamp": datetime.now().isoformat(),
        "host_alerts": host_alerts,
        "network_alerts": net_alerts,
        "vulnerability_scan": vuln_alerts,
        "incident_response_playbook": ir_playbook,
    }
    with open("unified_alerts.json", "w", encoding="utf-8") as f:
        json.dump(unified_telemetry, f, indent=2)

    print("[+] Complete unified telemetry saved to: unified_alerts.json")
    print("[+] Engine Execution Completed Successfully!")
    print("=" * 80)

if __name__ == "__main__":
    run_capstone_engine()