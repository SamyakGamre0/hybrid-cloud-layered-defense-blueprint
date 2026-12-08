# Hybrid Cloud IDS/IPS Sensor Deployment Specification

## 1. Strategic Objective

To eliminate blind spots across North-South and East-West traffic in the hybrid enterprise (`10.10.0.0/16` On-Premises <-> `10.254.0.0/24` Transit Gateway <-> `10.20.0.0/16` Cloud VPC), this blueprint deploys a dual-tier **Network Intrusion Detection/Prevention (NIDS/NIPS)** and **Host Intrusion Detection (HIDS)** architecture feeding centralized SIEM telemetry.

## 2. NIDS/NIPS Placement Strategy (Suricata & Zeek)

### 2.1 Cloud Transit Gateway Inspection VPC (Inline NIPS + Passive Zeek)
- **Deployment Point:** Dedicated Security Inspection VPC attached to **Cloud Transit Gateway (`10.254.0.0/24`)** via Gateway Load Balancer (GWLB) / GENEVE encapsulation.
- **Engine Role:**
  - **Suricata (Inline IPS Mode):** Inspects all hybrid tunnel (`10.10.0.0/16` <-> `10.20.0.0/16`) and inter-VPC East-West packets in real time; drops exploit payloads, C2 beacons, and lateral SMB/RPC abuse before packets reach spoke subnets.
  - **Zeek (Passive Tap):** Consumes mirrored transit streams to generate structured protocol metadata (`conn.log`, `dns.log`, `ssl.log`, `http.log`) for long-horizon threat hunting.
- **Justification:** Centralizing NIPS at the Transit Gateway avoids per-workload bottlenecking while guaranteeing 100% inspection of cross-environment traffic.

### 2.2 Cloud DMZ & Internal App SPAN / VPC Traffic Mirroring
- **Deployment Point:** Cloud VPC Traffic Mirroring (or Azure vTAP) on **Cloud DMZ (`10.20.1.0/24`)** reverse proxies and **Internal App Tier (`10.20.2.0/24`)** ENIs, plus On-Premises core switch SPAN ports (`10.10.0.0/16` & `10.10.1.0/24`).
- **Justification:** Captures East-West lateral probing within a single subnet that does not traverse the Transit Gateway. Out-of-band mirroring guarantees zero latency impact on low-latency DMZ-to-App `8080` API flows.

## 3. HIDS Placement Strategy (Wazuh / OSSEC Agents)

- **Deployment Scope:** Mandatory **Wazuh/OSSEC** agents baked into golden AMIs/VM templates across:
  - All Cloud DMZ Reverse Proxies (`10.20.1.0/24`)
  - All Cloud Internal App Tier containers/VMs (`10.20.2.0/24`)
  - All On-Premises Datacenter servers, AD Domain Controllers, PAM Bastion hosts (`10.10.1.0/24`), and on-prem database servers
- **Core Capabilities:**
  - **File Integrity Monitoring (FIM):** Real-time alerts on modifications to `/etc/passwd`, `/etc/ssh/sshd_config`, systemd units, and webroot binaries.
  - **Process & Syscall Auditing:** Detects privilege escalation, reverse shells, and anomalous child processes spawned by web/app runtimes (`nginx`, `java`, `python`).
  - **Encrypted Payload Visibility:** Sees post-decryption application logs and OS events even when network traffic is protected by TLS 1.3 or mTLS.
- **Managed PaaS Databases (`10.20.3.0/24`):** For managed Aurora/PostgreSQL where OS agent installation is restricted, pair VPC Flow Logs + Database Activity Streams with Wazuh manager ingestion.

## 4. Sensor Placement Comparison Matrix: NIDS vs. HIDS

| Dimension | NIDS / NIPS (Suricata / Zeek) | HIDS (Wazuh / OSSEC) |
| --- | --- | --- |
| **Coverage Scope** | Segment-wide visibility across Transit Gateway (`10.254.0.0/24`), DMZ (`10.20.1.0/24`), and On-Premises spans; detects unmanaged/rogue devices. | Host-level visibility on every instrumented VM, container host, Bastion, and on-prem DB server; blind to unmonitored appliances. |
| **Throughput & Latency Impact** | Inline NIPS (GWLB/Transit) introduces sub-millisecond inspection overhead and requires horizontal scaling; out-of-band SPAN/Traffic Mirroring has zero inline impact. | Minimal network impact (lightweight telemetry forwarding); consumes ~1–3% host CPU/RAM during FIM scans and log parsing. |
| **Encrypted Payload Visibility** | Blind to TLS 1.3 / mTLS payloads unless paired with Edge ALB/Proxy TLS termination or key-escrow decryption; still inspects JA3/JA4, SNI, and DNS metadata. | Full post-decryption visibility into application logs, memory/process execution, and local socket bindings regardless of wire encryption. |
| **Active Prevention Capability** | **NIPS** actively drops malicious packets and resets C2 flows before reaching target hosts. | **Active Response** quarantines local processes, revokes sessions, or triggers host firewall blocks after execution telemetry is observed. |

## 5. Signature-Based vs. Anomaly-Based Detection Strategy

| Detection Paradigm | Implementation & Tooling | Primary Use Cases | Operational Tuning |
| --- | --- | --- | --- |
| **Signature-Based Detection** | Suricata ET Open / Proofpoint rulesets; WAF OWASP Core Rule Set; Wazuh CVE & rootkit rules. | Known CVEs, SQLi/XSS web payloads, known ransomware C2 domains, brute-force patterns, and malware hashes. | Automated daily rule feed updates; suppress verified false positives via scoped per-subnet BPF/rule thresholds. |
| **Anomaly-Based Detection** | Zeek behavioral baselines + SIEM/UEBA models; VPC Flow Log & DNS entropy analytics. | Zero-day ransomware lateral propagation, anomalous East-West port sweeps, DNS tunneling, and abnormal S3/DB data volume exfiltration. | 14-day rolling baseline per subnet (`10.20.2.0/24`, `10.10.1.0/24`); alert escalation when z-score or beaconing periodicity breaches threshold. |

