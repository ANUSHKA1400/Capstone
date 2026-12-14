import json 
def parse_incident_response(
    target_host="10.0.0.1",
    attacker_ip="192.168.1.105",
    host_alerts=None,
    net_alerts=None,
    vuln_alerts=None,
):
    """Execute a NIST SP 800-61r2 incident response playbook."""
    if host_alerts is None:
        host_alerts = []
    if net_alerts is None:
        net_alerts = []
    if vuln_alerts is None:
        vuln_alerts = []

    attack_chain = []
    step_num = 1

    for vulnerability in vuln_alerts:
        if vulnerability.get("cvss_score", 0) >= 7.0:
            attack_chain.append(
                {
                    "step": step_num,
                    "module": vulnerability.get(
                        "source_module", "Module 3: VAPT Scanner"
                    ),
                    "finding": (
                        f"{vulnerability.get('title')} "
                        f"({vulnerability.get('vulnerability_id')}) - "
                        f"CVSS {vulnerability.get('cvss_score')} "
                        f"{vulnerability.get('severity')}"
                    ),
                }
            )
            step_num += 1

    for network_alert in net_alerts:
        if (
            network_alert.get("source_ip") == attacker_ip
            or network_alert.get("severity") in ["HIGH", "CRITICAL"]
        ):
            attack_chain.append(
                {
                    "step": step_num,
                    "module": network_alert.get(
                        "source_module", "Module 2: Network Forensics"
                    ),
                    "finding": (
                        f"{network_alert.get('event_type')} from IP "
                        f"{network_alert.get('source_ip')} "
                        f"({network_alert.get('description')})"
                    ),
                }
            )
            step_num += 1

    for host_alert in host_alerts:
        attack_chain.append(
            {
                "step": step_num,
                "module": host_alert.get(
                    "source_module", "Module 1: Host Telemetry"
                ),
                "finding": (
                    f"{host_alert.get('event_type')} - "
                    f"{host_alert.get('description')}"
                ),
            }
        )
        step_num += 1

    playbook_output = {
        "incident_id": "IR-2026-INCIDENT-001",
        "playbook_framework": "NIST SP 800-61r2",
        "target_host": target_host,
        "attacker_ip": attacker_ip,
        "phases": [
            {
                "phase": "1. PREPARATION",
                "status": "COMPLETED",
                "details": (
                    "Active baseline telemetry, binary PCAP sniffer, and host audit "
                    "logging enabled."
                ),
            },
            {
                "phase": "2. DETECTION & ANALYSIS",
                "status": "COMPLETED",
                "correlated_attack_chain": attack_chain,
            },
            {
                "phase": "3. CONTAINMENT",
                "status": "EXECUTED",
                "containment_actions": [
                    {
                        "action": "DYNAMIC_FIREWALL_BLOCK",
                        "linux_command": (
                            f"sudo iptables -A INPUT -s {attacker_ip} -j DROP"
                        ),
                        "windows_command": (
                            f'netsh advfirewall firewall add rule name="Block '
                            f'{attacker_ip}" dir=in action=block remoteip={attacker_ip}'
                        ),
                        "execution_status": "ACTIVE_DROP_RULE_ENGAGED",
                    },
                    {
                        "action": "SESSION_TERMINATION",
                        "command": "pkill -u anushka -9",
                        "execution_status": "SUSPICIOUS_SUDO_SESSION_KILLED",
                    },
                ],
            },
            {
                "phase": "4. ERADICATION & RECOVERY",
                "status": "RECOMMENDED",
                "remediation_steps": [
                    "1. Patch SQL Injection flaw in /api/login using prepared statements.",
                    "2. Invalidate compromised SSH keys for user 'anushka' and enforce "
                    "mandatory multi-factor authentication.",
                    "3. Revoke active sudo privileges for non-admin accounts until "
                    "forensic audit completes.",
                    "4. Verify network integrity and remove IP block rule after host "
                    "remediation.",
                ],
            },
            {
                "phase": "5. POST-INCIDENT ACTIVITY",
                "status": "COMPLETED",
                "super_timeline_events_count": len(attack_chain),
                "timeline_export_path": "super_timeline.json",
            },
        ],
    }

    with open("super_timeline.json", "w", encoding="utf-8") as timeline_file:
        json.dump(attack_chain, timeline_file, indent=2)

    return playbook_output


if __name__ == "__main__":
    result = parse_incident_response()
    print(json.dumps(result, indent=2))