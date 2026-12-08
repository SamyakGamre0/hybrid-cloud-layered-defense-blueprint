# Layered Defense Blueprint for Hybrid Cloud Networks

[![Policy Validation](https://img.shields.io/badge/Policy%20Validation-6%2F6%20Compliant-brightgreen)](#automated-policy-validation)
[![Architecture](https://img.shields.io/badge/Architecture-Zero%20Trust%20Hybrid%20Cloud-blue)](#network-architecture)
[![Defense Model](https://img.shields.io/badge/Model-Defense--in--Depth-orange)](#defense-layers)

## Executive Summary

Modern enterprise networks span **On-Premises Corporate Datacenters** and **Public Cloud VPCs (AWS / Azure)** linked over site-to-site IPsec VPNs and dedicated private interconnects. This hybrid footprint expands the enterprise attack surface across three high-risk vectors: internet-facing DMZ applications, lateral movement across hybrid transit links, and unauthorized data exfiltration from cloud workloads and storage.

This blueprint implements a **Zero Trust, Defense-in-Depth architecture** that eliminates flat network trust. Rather than relying on a single perimeter firewall, traffic is continuously segmented and inspected across **Ingress**, **Egress**, and **East-West** boundaries—combining L4/L7 firewall policy enforcement, dual-tier NIDS/HIDS telemetry, endpoint behavioral containment, and an automated Python policy validation engine.

---

## Network Architecture

![Hybrid Cloud Layered Defense Topology](diagrams/hybrid_cloud_topology.png)

### Segmentation Breakdown

| Zone / Tier | CIDR Block | Function & Isolation Posture |
| --- | --- | --- |
| **On-Premises Corporate LAN & Management** | `10.10.0.0/16`, `10.10.1.0/24` | Separates user workstations/ERP (`10.10.0.0/16`) from isolated PAM Bastion, jump hosts, and SIEM infrastructure (`10.10.1.0/24`). |
| **Secure Hybrid Tunnel & Transit Gateway** | `10.254.0.0/24` | Encrypted IPsec VPN / AWS Direct Connect interconnect terminating at a centralized Cloud Transit Gateway with BGP route filtering and inspection hairpins. |
| **Cloud DMZ Subnet** | `10.20.1.0/24` | Sole public ingress tier hosting the Public ALB, Reverse Proxy, and Edge WAF (`HTTPS 443` only; unsolicited egress dropped). |
| **Cloud Internal App Tier** | `10.20.2.0/24` | Isolated microservices and business logic with no public IPs, mTLS service-to-service auth, and monitored egress proxy routing. |
| **Cloud Internal Database Tier** | `10.20.3.0/24` | Private Aurora / PostgreSQL clusters with **strictly no Internet Gateway or NAT route**; accessible only from the App Tier on TCP `5432`. |

For full routing rules and boundary specifications, see [docs/NETWORK_ARCHITECTURE.md](docs/NETWORK_ARCHITECTURE.md) and the editable Mermaid diagram in [docs/topology_mermaid.md](docs/topology_mermaid.md).

---

## Defense Layers

### 1. Boundary & Stateful / L7 Firewalls
- **Boundary 1 (Perimeter Internet <-> Cloud DMZ):** Enforces Edge WAF OWASP filtering (blocking SQLi, XSS, SSRF payloads), TLS 1.3 inspection, rate limiting on `TCP/443`, and explicit `DROP`/`DENY` defaults for unapproved inbound and outbound flows (`FW-B1-001`–`FW-B1-006`).
- **Boundary 2 (Cloud DMZ <-> Internal App Tier):** Restricts DMZ-to-App communication to authenticated proxy calls on `TCP/8080` (`FW-B2-001`) and App-to-DB queries on `TCP/5432` (`FW-B2-004`), while blocking direct DMZ-to-DB and DMZ-to-On-Premises pivoting.
- **Boundary 3 (On-Premises <-> Cloud Transit Gateway):** Limits SSH (`22`) and RDP (`3389`) strictly to MFA-authenticated PAM Bastion hosts (`10.10.1.0/24`), allows encrypted internal API replication (`443, 8443`), and drops cross-boundary NetBIOS/SSDP/mDNS broadcasts.
- Full policy definitions: [policies/firewall_rules.yaml](policies/firewall_rules.yaml) and [docs/FIREWALL_RULES.md](docs/FIREWALL_RULES.md).

### 2. NIDS / HIDS Placement Strategy (Suricata, Zeek & Wazuh)
- **NIDS / NIPS (Suricata & Zeek):** Inline Suricata NIPS runs in a Transit Gateway Security Inspection VPC (`10.254.0.0/24`) via Gateway Load Balancer (GWLB) to drop malicious cross-boundary flows in real time, paired with passive Zeek protocol logging and out-of-band VPC Traffic Mirroring / switch SPAN taps on DMZ and App subnets.
- **HIDS (Wazuh / OSSEC):** Agents deployed across all Cloud DMZ proxies, App Tier instances, PAM Bastions, and On-Premises servers provide File Integrity Monitoring (FIM), syscall auditing, and post-decryption visibility inside TLS 1.3/mTLS sessions.
- Full sensor specification: [docs/IDS_IPS_DEPLOYMENT.md](docs/IDS_IPS_DEPLOYMENT.md).

### 3. Zero-Day Malware Countermeasures (EDR & Sandboxing)
- **Endpoint Protection (EDR/EPP):** Behavioral heuristics (ransomware canary traps, process tree analysis), in-memory shellcode/injection inspection, and automated host isolation halting lateral movement before cross-tunnel spread.
- **Email Security Gateway:** Enforces `DMARC p=reject`, SPF/DKIM validation, Content Disarm and Reconstruction (CDR) attachment sanitization, and global Mark-of-the-Web macro blocking.
- **Dynamic Sandboxing:** Detonates unknown binaries in an isolated Cuckoo / Cloud Sandbox VLAN bubble with automated indicator feed updates to NGFW, Suricata, and EDR policies.
- Full countermeasure strategy: [docs/MALWARE_DEFENSE.md](docs/MALWARE_DEFENSE.md).

---

## Risk Assessment Summary

The blueprint addresses five primary enterprise hybrid-cloud threats cataloged in [policies/risk_assessment.json](policies/risk_assessment.json) and [docs/RISK_ASSESSMENT.md](docs/RISK_ASSESSMENT.md):

| Threat ID & Name | MITRE ATT&CK | Pre-Mitigation | Key Layered Mitigations | Residual Risk |
| --- | --- | --- | --- | --- |
| **THR-001**: Lateral Movement via Compromised VPN | Initial Access (`T1078`), Lateral Movement (`T1021`) | High / Critical | Phishing-resistant MFA + ZTNA, East-West NGFW micro-segmentation, Network IDS/IPS | **Low** |
| **THR-002**: Zero-Day Ransomware via Phishing | Initial Access (`T1566`), Impact (`T1486`) | High / Critical | Secure Email Gateway sandboxing, EDR/XDR containment, NGFW SMB filtering, immutable backups | **Medium** |
| **THR-003**: Cloud S3/Blob Storage Data Exfiltration | Collection (`T1530`), Exfiltration (`T1567`) | High / Critical | CSPM, VPC Endpoints/PrivateLink, Cloud DLP, egress deny-by-default rules | **Low** |
| **THR-004**: Public DMZ Web Exploit / SQLi | Initial Access (`T1190`), Credential Access (`T1552`) | High / High | Edge WAF & DDoS shield, DMZ NGFW + IPS virtual patching, DB activity monitoring | **Low** |
| **THR-005**: Insider Credential & IAM Abuse | Privilege Escalation (`T1078`), Defense Evasion (`T1562`) | High / Critical | PAM Just-In-Time elevation, SIEM/UEBA anomaly alerting, immutable centralized logging | **Low** |

---

## Automated Policy Validation

Install dependencies and run the automated compliance validation engine against `policies/firewall_rules.yaml`:

```bash
pip install -r requirements.txt
python src/validate_defense.py
```

### Sample Validation Output

```text
========================================================================================================
HYBRID CLOUD LAYERED DEFENSE — POLICY VALIDATION ENGINE REPORT
========================================================================================================
ID      Status   Expected  Actual    Matched Rule Inspection             Scenario
--------------------------------------------------------------------------------------------------------
SIM-01  PASS     ALLOW     ALLOW     FW-B1-001    L7                     Legitimate HTTPS request to DMZ Web ALB
SIM-02  PASS     DENY      DENY      FW-B1-005    Stateful               Direct internet attempt to connect to Database Subnet
SIM-03  PASS     DENY      DENY      FW-B2-003    Stateful               Compromised DMZ server lateral movement to On-Premises LAN
SIM-04  PASS     ALLOW     ALLOW     FW-B2-004    Deep Packet Inspection App tier querying Database on port 5432
SIM-05  PASS     DENY      DENY      FW-B1-006    Deep Packet Inspection Ransomware C2 beaconing on port 4444 to external IP
SIM-06  PASS     BLOCKED   BLOCKED   FW-B1-003    L7                     Malicious payload with SQLi signature through ALB
--------------------------------------------------------------------------------------------------------
Summary: 6/6 scenarios compliant
========================================================================================================
```

Additional helper generators:
- Regenerate risk matrix: `python src/generate_risk_table.py`
- Regenerate topology PNG: `python src/draw_topology.py`
- Regenerate firewall Markdown tables: `python src/export_firewall_tables.py`

---

## Repository Structure

```text
hybrid-cloud-layered-defense-blueprint/
├── .gitignore
├── README.md
├── requirements.txt
├── diagrams/
│   └── hybrid_cloud_topology.png     # Rendered matplotlib network & boundary diagram
├── docs/
│   ├── FIREWALL_RULES.md             # Generated Markdown firewall rule tables
│   ├── IDS_IPS_DEPLOYMENT.md         # Suricata/Zeek NIDS & Wazuh HIDS architecture
│   ├── MALWARE_DEFENSE.md            # EDR, Email Gateway & Dynamic Sandboxing spec
│   ├── NETWORK_ARCHITECTURE.md       # Hybrid CIDR segmentation & inspection boundaries
│   ├── RISK_ASSESSMENT.md            # Generated Markdown enterprise risk matrix
│   └── topology_mermaid.md           # Editable Mermaid diagram for GitHub rendering
├── policies/
│   ├── firewall_rules.yaml           # Machine-readable L4/L7 firewall rule policy
│   └── risk_assessment.json          # Structured hybrid cloud threat & mitigation dataset
├── src/
│   ├── draw_topology.py              # Generates diagrams/hybrid_cloud_topology.png
│   ├── export_firewall_tables.py     # Exports policies/firewall_rules.yaml to docs/
│   ├── generate_risk_table.py        # Exports policies/risk_assessment.json to docs/
│   └── validate_defense.py           # Automated packet & attack simulation engine
└── tests/                            # Reserved for automated policy & schema unit tests
```
