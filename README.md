# Universal Capstone Concept: Cross-Platform Threat Detection &amp; Active Containment Engine (Modules 1–4)

An end-to-end, zero-dependency cybersecurity telemetry monitoring, network forensics, web vulnerability risk scoring, and automated SOAR containment engine engineered in Python.

---

## 🛡️ Key Features &amp; Module Architecture

### 🔹 Module 1: Host Telemetry &amp; OS Log Parser (`host_telemetry.py`)
* **System Log Auditing:** Parses Linux `/var/log/auth.log` and Windows Event logs line-by-line using optimized regular expressions.
* **Brute-Force Detection:** Tracks failed authentication attempts per IP and triggers a **CRITICAL** alert when exceeding 5 attempts.
* **Privilege Escalation Tracking:** Flags unauthorized interactive root shell spawns (`sudo /bin/bash`).

### 🔹 Module 2: Network Forensics &amp; PCAP Sniffer (`network_forensics.py`)
* **Zero-Dependency Binary Parser:** Unpacks Ethernet, IPv4, and TCP headers frame-by-frame directly from `.pcap` files using Python's native `struct` module.
* **Network Anomaly Detection:** Flags **TCP SYN Floods** (\\(\ge 10\\) unacknowledged SYN packets), **Port Scans** (\\(&gt;15\\) target ports), and **Cleartext HTTP Credential Leaks** (`password=` in payload).
* **Automated SOAR Mitigation:** Dynamically outputs OS-level firewall blocking rules (`iptables` for Linux / `netsh` for Windows).

### 🔹 Module 3: Web Vulnerability Scanner &amp; CVSS v3.1 Risk Engine (`vulnerability_scanner.py`)
* **OWASP Top 10 Auditing:** Evaluates web application endpoints for SQL Injection, IDOR, Reflected DOM XSS, and Missing Security Headers.
* **CVSS v3.1 Scoring Algorithm:** Programmatically calculates Base Scores using official NVD Exploitability and Impact sub-metrics (\\(AV, AC, PR, UI, S, C, I, A\\)).

### 🔹 Module 4: Attack Simulation &amp; Incident Response Playbooks (`incident_response.py`)
* **NIST SP 800-61r2 Alignment:** Executes a 5-phase incident handling workflow (Preparation, Detection &amp; Analysis, Containment, Eradication &amp; Recovery, Post-Incident).
* **Forensic Evidence Timeline:** Exports correlated cross-module attack chains into `super_timeline.json`.

### 🔹 Central Engine Pipeline (`capstone_engine.py`)
* **Unified Orchestrator:** Sequentially runs all 4 modules, aggregates findings, prints an executive SOC matrix, and saves consolidated telemetry to `unified_alerts.json`.

---

## 🚀 Getting Started

### Prerequisites
* **Python 3.8+** (Standard Library only — zero external third-party dependencies required).

### Execution

1. Clone or copy the project files into your workspace folder:
   ```bash
   capstone/
   ├── host_telemetry.py
   ├── network_forensics.py
   ├── vulnerability_scanner.py
   ├── incident_response.py
   └── capstone_engine.py

```

1. Open your terminal inside the `capstone` directory and run:

```
python capstone_engine.py

```

---

## 📊 Sample Executive Matrix Output

```
================================================================================
 EXECUTIVE SOC THREAT &amp; SOAR CONTAINMENT MATRIX
================================================================================
Source Module              | Event / Vulnerability Title         | Severity  
--------------------------------------------------------------------------------
Module 1: Host Telemetry   | PRIVILEGE_ESCALATION_ATTEMPT        | HIGH      
Module 1: Host Telemetry   | SSH_BRUTE_FORCE_ATTACK              | CRITICAL  
Module 2: Network Forensics | CLEARTEXT_CREDENTIAL_LEAK           | HIGH      
Module 2: Network Forensics | PORT_SCAN_ANOMALY                   | MEDIUM    
Module 2: Network Forensics | TCP_SYN_FLOOD_ATTACK                | CRITICAL  
Module 2: Network Forensics | TCP_SYN_FLOOD_ATTACK                | CRITICAL  
Module 3: VAPT Scanner     | Unauthenticated SQL Injection in /a | CRITICAL  
Module 3: VAPT Scanner     | IDOR in User Shopping Cart Access ( | HIGH      
Module 3: VAPT Scanner     | Reflected DOM XSS via Search Query  | MEDIUM    
Module 3: VAPT Scanner     | Missing Content-Security-Policy and | MEDIUM    
================================================================================
[+] Complete unified telemetry saved to: unified_alerts.json
=======================================================================
