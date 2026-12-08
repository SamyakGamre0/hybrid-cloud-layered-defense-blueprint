# Hybrid Cloud Enterprise Risk Assessment

- **Blueprint Version:** 1.0
- **Scope:** Hybrid Cloud Enterprise Network (On-Premises Datacenter to AWS/Azure VPC)
- **Total Threats Assessed:** 5

## Threat & Layered Defense Matrix

| Threat ID & Name | Threat Actor & Attack Vector | MITRE ATT&CK Mapping | Pre-Mitigation Risk (Likelihood / Impact) | Layered Mitigation Control | Post-Mitigation Residual Risk |
| --- | --- | --- | --- | --- | --- |
| **THR-001**: Lateral Movement via Compromised VPN | **External Adversary / Cybercrime Syndicate** — Compromised remote-access credentials used to pivot across site-to-site IPsec/Direct Connect tunnels between on-premises and cloud VPC subnets. | Initial Access (T1078), Lateral Movement (T1021) | High / Critical | Phishing-resistant MFA + Zero Trust Network Access (ZTNA), East-West Next-Gen Firewall (NGFW) micro-segmentation, and Network IDS/IPS behavioral inspection. | Low |
| **THR-002**: Zero-Day Ransomware via Phishing | **Ransomware-as-a-Service (RaaS) Operator** — Spear-phishing payload delivered to corporate endpoints that propagates encryption across on-premises SMB shares and hybrid cloud workloads. | Initial Access (T1566), Impact (T1486) | High / Critical | Secure Email Gateway sandboxing, Endpoint Detection & Response (EDR/XDR) behavioral containment, NGFW SMB/egress filtering, and immutable air-gapped cloud backups. | Medium |
| **THR-003**: Cloud S3/Blob Storage Data Exfiltration | **External Attacker / Opportunistic Threat Group** — Misconfigured cloud bucket policies or leaked IAM keys exploited to extract sensitive enterprise datasets over public internet egress. | Collection (T1530), Exfiltration (T1567) | High / Critical | Cloud Security Posture Management (CSPM), VPC Endpoints/PrivateLink private routing, Cloud DLP inspection, and egress firewall deny-by-default rules. | Low |
| **THR-004**: Public DMZ Web Exploit / SQLi | **External Web Attacker / Hacktivist** — Exploitation of internet-facing DMZ web application vulnerabilities to access backend hybrid databases across cloud/on-prem tiers. | Initial Access (T1190), Credential Access (T1552) | High / High | Edge Web Application Firewall (WAF) & DDoS shield, DMZ perimeter NGFW + IPS virtual patching, and database activity monitoring with strict tier isolation. | Low |
| **THR-005**: Insider Credential & IAM Abuse | **Malicious or Compromised Privileged Insider** — Abuse of over-provisioned Active Directory or cloud IAM roles to modify firewall rules, disable logging, or access restricted cross-environment assets. | Privilege Escalation (T1078), Defense Evasion (T1562) | High / Critical | Privileged Access Management (PAM) with Just-In-Time elevation, SIEM/UEBA anomaly alerting, and immutable centralized audit logging. | Low |
