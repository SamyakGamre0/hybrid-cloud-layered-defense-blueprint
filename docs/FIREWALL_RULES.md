# Hybrid Cloud Enterprise Firewall Policy

- **Policy Version:** 1.0
- **Default Posture:** `DENY`
- **Total Boundaries:** 3

## Boundary 1: Perimeter Internet <-> Cloud DMZ
- **Enforcement Points:** Edge WAF & Public ALB, DMZ Perimeter NGFW

| rule_id | source | destination | protocol | port | action | inspection_type | description |
| --- | --- | --- | --- | --- | --- | --- | --- |
| FW-B1-001 | 0.0.0.0/0 (Internet) | 10.20.1.0/24 (Cloud DMZ ALB/WAF) | TCP | 443 | ALLOW | L7 | Permit HTTPS ingress with TLS 1.3 inspection, rate limiting (100 req/s/IP), and OWASP WAF filtering. |
| FW-B1-002 | 0.0.0.0/0 (Internet) | 10.20.1.0/24 (Cloud DMZ ALB) | TCP | 80 | ALLOW | L7 | Permit HTTP solely for edge 301 redirect to HTTPS 443; rate-limited. |
| FW-B1-003 | 0.0.0.0/0 (Internet) | 10.20.1.0/24 (Cloud DMZ WAF) | TCP | 443 | DENY | L7 | Block SQLi, XSS, SSRF, and malformed HTTP payloads matching OWASP CRS or rate-limit thresholds. |
| FW-B1-004 | 10.20.1.0/24 (Cloud DMZ) | 0.0.0.0/0 (Internet) | ANY | ANY | DROP | Stateful | Drop unsolicited outbound egress initiated from DMZ hosts to public Internet. |
| FW-B1-005 | 0.0.0.0/0 (Internet) | 10.20.0.0/16 (Cloud VPC) | ANY | ANY | DROP | Stateful | Explicit default-drop for all other inbound ports and protocols targeting Cloud DMZ, App, or Database tiers. |
| FW-B1-006 | 10.20.0.0/16, 10.10.0.0/16 (Internal Cloud & On-Premises) | 0.0.0.0/0 (Internet) | ANY | ANY | DENY | Deep Packet Inspection | Egress default-deny blocking unapproved outbound ports (e.g., C2 port 4444) and unauthorized external beaconing. |

## Boundary 2: Cloud DMZ <-> Internal App Tier
- **Enforcement Points:** East-West Tier NGFW, VPC Security Groups & NACLs

| rule_id | source | destination | protocol | port | action | inspection_type | description |
| --- | --- | --- | --- | --- | --- | --- | --- |
| FW-B2-001 | 10.20.1.0/24 (DMZ Reverse Proxy) | 10.20.2.0/24 (Internal App Tier) | TCP | 8080 | ALLOW | Deep Packet Inspection | Permit authenticated mTLS proxy-to-microservice API traffic on port 8080 with IPS signature inspection. |
| FW-B2-002 | 10.20.1.0/24 (Cloud DMZ) | 10.20.3.0/24 (Database Tier) | ANY | ANY | DENY | Stateful | Strictly deny direct DMZ-to-Database tier connectivity across all ports. |
| FW-B2-003 | 10.20.1.0/24 (Cloud DMZ) | 10.10.0.0/16 (On-Premises Network) | ANY | ANY | DENY | Stateful | Deny direct pivoting from Cloud DMZ across the hybrid interconnect into On-Premises subnets. |
| FW-B2-004 | 10.20.2.0/24 (Internal App Tier) | 10.20.3.0/24 (Database Tier) | TCP | 5432 | ALLOW | Deep Packet Inspection | Permit authorized App Tier queries to Private Aurora/PostgreSQL with protocol anomaly inspection. |
| FW-B2-005 | 10.20.2.0/24 (Internal App Tier) | 10.20.1.0/24 (Cloud DMZ) | ANY | ANY | DROP | Stateful | Drop reverse-initiated connections from Internal App Tier back into Cloud DMZ. |

## Boundary 3: On-Premises <-> Cloud Transit Gateway
- **Enforcement Points:** On-Premises Perimeter NGFW, Cloud Transit Gateway Inspection VPC

| rule_id | source | destination | protocol | port | action | inspection_type | description |
| --- | --- | --- | --- | --- | --- | --- | --- |
| FW-B3-001 | 10.10.1.0/24 (On-Prem Bastion / PAM w/ MFA) | 10.20.2.0/24 (Internal App Tier via 10.254.0.0/24) | TCP | 22 | ALLOW | Deep Packet Inspection | Permit MFA-enforced administrative SSH sessions strictly from PAM Bastion hosts. |
| FW-B3-002 | 10.10.1.0/24 (On-Prem Bastion / PAM w/ MFA) | 10.20.2.0/24 (Internal App Tier via 10.254.0.0/24) | TCP | 3389 | ALLOW | Deep Packet Inspection | Permit MFA-enforced administrative RDP sessions strictly from PAM Bastion hosts. |
| FW-B3-003 | 10.10.0.0/16 (Corporate LAN Services) | 10.20.2.0/24 (Internal App Tier via 10.254.0.0/24) | TCP | 443, 8443 | ALLOW | L7 | Permit mutual-TLS internal API replication and directory synchronization over hybrid tunnel. |
| FW-B3-004 | 10.10.0.0/16 (On-Premises) | 10.254.0.0/24, 10.20.0.0/16 (Cloud TGW/VPC) | UDP | 137-138, 1900, 5353 | DROP | Stateful | Drop NetBIOS, SSDP, and mDNS cross-boundary broadcast and discovery traffic. |
| FW-B3-005 | 10.10.0.0/16 (Corporate LAN) | 10.20.3.0/24 (Cloud Database Tier) | ANY | ANY | DENY | Stateful | Deny direct Corporate LAN access to Cloud Database subnet; require audited App/Bastion path. |
