import re
import json
from collections import defaultdict

def create_sample_log(log_path="auth.log"):
    """Creates a sample auth.log file for testing."""
    sample_logs = """Dec 14 01:00:01 server sshd[1234]: Accepted password for anushka from 192.168.1.50 port 52110 ssh2
Dec 14 01:01:12 server sshd[1235]: Failed password for invalid user admin from 192.168.1.105 port 41200 ssh2
Dec 14 01:01:14 server sshd[1236]: Failed password for invalid user admin from 192.168.1.105 port 41202 ssh2
Dec 14 01:01:16 server sshd[1237]: Failed password for root from 192.168.1.105 port 41204 ssh2
Dec 14 01:01:18 server sshd[1238]: Failed password for root from 192.168.1.105 port 41206 ssh2
Dec 14 01:01:20 server sshd[1239]: Failed password for anushka from 192.168.1.105 port 41208 ssh2
Dec 14 01:01:22 server sshd[1240]: Failed password for anushka from 192.168.1.105 port 41210 ssh2
Dec 14 01:02:05 server sudo:  anushka : TTY=pts/0 ; PWD=/home/anushka ; USER=root ; COMMAND=/bin/bash
Dec 14 01:03:00 server sshd[1241]: Accepted password for dev_user from 192.168.1.60 port 52120 ssh2
"""
    with open(log_path, "w", encoding="utf-8") as f:
        f.write(sample_logs)

def parse_host_telemetry(log_file_path="auth.log", threshold=5):
    """Parses auth.log for brute-force attacks and privilege escalation."""
    failed_attempts_by_ip = defaultdict(list)
    alerts = []
    alert_counter = 1

    failed_password_pattern = re.compile(
        r'^(?P<timestamp>\w{3}\s+\d+\s+[\d:]+)\s+\S+\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2'
    )
    sudo_escalation_pattern = re.compile(
        r'^(?P<timestamp>\w{3}\s+\d+\s+[\d:]+)\s+\S+\s+sudo:\s+(?P<user>\S+)\s+:.*USER=(?P<target_user>\S+)\s+;\s+COMMAND=(?P<command>.*)'
    )

    with open(log_file_path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            failed_match = failed_password_pattern.search(line)
            if failed_match:
                data = failed_match.groupdict()
                failed_attempts_by_ip[data['ip']].append(data)
                continue

            sudo_match = sudo_escalation_pattern.search(line)
            if sudo_match:
                data = sudo_match.groupdict()
                if data['target_user'] == 'root' and any(sh in data['command'] for sh in ['/bin/bash', '/bin/sh', 'su']):
                    alerts.append({
                        "alert_id": f"CS-ALERT-{alert_counter:04d}",
                        "timestamp": data['timestamp'],
                        "source_module": "Module 1: Host Telemetry",
                        "event_type": "PRIVILEGE_ESCALATION_ATTEMPT",
                        "severity": "HIGH",
                        "user": data['user'],
                        "target_user": data['target_user'],
                        "command": data['command'],
                        "description": f"Suspicious privilege escalation detected: user '{data['user']}' spawned root shell via sudo ({data['command']})"
                    })
                    alert_counter += 1

    for ip, attempts in failed_attempts_by_ip.items():
        if len(attempts) >= threshold:
            alerts.append({
                "alert_id": f"CS-ALERT-{alert_counter:04d}",
                "timestamp": attempts[-1]['timestamp'],
                "source_module": "Module 1: Host Telemetry",
                "event_type": "SSH_BRUTE_FORCE_ATTACK",
                "severity": "CRITICAL",
                "source_ip": ip,
                "attempt_count": len(attempts),
                "target_accounts": list(sorted(set(a['user'] for a in attempts))),
                "description": f"Detected SSH Brute-Force attack exceeding threshold ({len(attempts)} failed logins from IP {ip})"
            })
            alert_counter += 1

    return alerts

if __name__ == "__main__":
    create_sample_log("auth.log")
    results = parse_host_telemetry("auth.log")
    print(json.dumps(results, indent=2))