from flask import Flask, render_template_string, jsonify, request  # pyright: ignore[reportMissingImports]
import json
import os
from datetime import datetime

from host_telemetry import create_sample_log, parse_host_telemetry
from network_forensics import create_sample_pcap, parse_network_forensics
from vulnerability_scanner import parse_vulnerability_scanner
from incident_response import parse_incident_response

app = Flask(__name__)

HTML_TEMPLATE = """

    
    
    
    <link rel="stylesheet" />
    

    <nav>
        <a href="#">🛡️ Universal Capstone Threat Engine</a>
        <span>Cross-Platform Detection &amp; SOAR Engine</span>
    </nav>

    <div>
        <div>
            <div>
                
            </div>
        </div>

        
        <div>
            <div>
                <div>
                    <h6>Total Detections</h6>
                    <h2>0</h2>
                </div>
            </div>
            <div>
                <div>
                    <h6>Critical Threats</h6>
                    <h2>0</h2>
                </div>
            </div>
            <div>
                <div>
                    <h6>SOAR Actions Engaged</h6>
                    <h2>0</h2>
                </div>
            </div>
            <div>
                <div>
                    <h6>NIST IR Status</h6>
                    <h2>IDLE</h2>
                </div>
            </div>
        </div>

        
        <div>
            <div>
                <div>
                    <div>📊 Executive SOC Threat &amp; Containment Matrix</div>
                    <div>
                        <div>
                            <table>
                                <thead>
                                    <tr>
                                        <th>Source Module</th>
                                        <th>Event / Vulnerability</th>
                                        <th>Severity</th>
                                        <th>Details</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <tr><td colspan="4">Click "Run Full Security Assessment" to execute telemetry engine.</td></tr>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>

            
            <div>
                <div>
                    <div>🔥 Dynamic SOAR Firewall Rules</div>
                    <div>
                        <p>Generated OS Firewall Block Rules:</p>
                        <div># Linux iptables Rule<br />Awaiting scan...</div>
                        <div># Windows netsh Rule<br />Awaiting scan...</div>
                    </div>
                </div>

                <div>
                    <div>📜 Forensic Timeline Export</div>
                    <div>
                        <p>Correlated Attack Chain (NIST SP 800-61r2):</p>
                        <div>No timeline generated yet.</div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    

"""

@app.route('/')
def home():
    return render_template_string(HTML_TEMPLATE)

@app.route('/api/run', methods=['GET'])
def run_api():
    create_sample_log("auth.log")
    host_alerts = parse_host_telemetry("auth.log")

    create_sample_pcap("sample_network.pcap")
    net_alerts = parse_network_forensics("sample_network.pcap")

    vuln_alerts = parse_vulnerability_scanner("http://target-app.internal")

    ir_playbook = parse_incident_response(
        target_host="10.0.0.1",
        attacker_ip="192.168.1.105",
        host_alerts=host_alerts,
        net_alerts=net_alerts,
        vuln_alerts=vuln_alerts
    )

    return jsonify({
        "timestamp": datetime.now().isoformat(),
        "host_alerts": host_alerts,
        "network_alerts": net_alerts,
        "vulnerability_scan": vuln_alerts,
        "incident_response_playbook": ir_playbook
    })

if __name__ == "__main__":
    print("=" * 70)
    print(" 🚀 Launching Universal Capstone SOC Web Application")
    print(" 🌐 Access Web UI at: [suspicious link removed]")
    print("=" * 70)
    app.run(host="0.0.0.0", port=5000, debug=True)

