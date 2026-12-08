# Hybrid Cloud Network Segmentation Architecture

## 1. Executive Overview

This specification defines the segmented hybrid-cloud network topology connecting the **On-Premises Corporate Datacenter** (`10.10.0.0/16`) to the **Cloud VPC** (`10.20.0.0/16`) via an encrypted **Hybrid Interconnect & Transit Gateway** (`10.254.0.0/24`). The architecture enforces Zero Trust micro-segmentation, strict tier isolation, and deterministic **Ingress**, **Egress**, and **East-West** security inspection boundaries.

## 2. Network Zones & CIDR Allocation

| Zone / Tier | CIDR Block | Hosted Components | Internet Exposure | Primary Security Controls |
| --- | --- | --- | --- | --- |
| **On-Premises Corporate LAN** | `10.10.0.0/16` | User workstations, internal directory services, legacy ERP workloads | Egress via on-prem proxy/NGFW only | Perimeter NGFW, NAC, Endpoint EDR/XDR |
| **On-Premises Management Subnet** | `10.10.1.0/24` | Bastion jump hosts, PAM vault, SIEM collectors, out-of-band admin tools | None (isolated) | Hardware MFA, PAM JIT elevation, strict ACLs |
| **Hybrid Interconnect / Transit Gateway** | `10.254.0.0/24` | Cloud Transit Gateway (TGW), redundant IPsec VPN / AWS Direct Connect attachments | None (private tunnel/circuit) | IKEv2/IPsec AES-256-GCM, BGP route filtering, NGFW + IDS/IPS inspection |
| **Cloud DMZ Subnet** | `10.20.1.0/24` | Public Application Load Balancer (ALB), Reverse Proxy, Edge WAF | Public Ingress (HTTPS 443 only) | WAF (OWASP CRS), DDoS protection, Perimeter NGFW, Ingress IDS/IPS |
| **Cloud Internal App Tier** | `10.20.2.0/24` | Containerized microservices, API runtime, core business logic | None (no public IPs; private egress via NAT/Proxy) | Tier NGFW / Security Groups, East-West IDS/IPS, mTLS service mesh |
| **Cloud Internal Database Tier** | `10.20.3.0/24` | Private Aurora / PostgreSQL clusters, encrypted read replicas | **Strictly No Internet Route** (no IGW, no NAT route) | Stateful NACL + DB Security Group, DB Activity Monitoring, KMS TDE |

## 3. Tiered Connectivity & Routing Rules

1. **On-Premises (`10.10.0.0/16`) & Management (`10.10.1.0/24`):**
   - Administrative access into cloud workloads is permitted exclusively from the **Management Subnet (`10.10.1.0/24`)** through authenticated PAM/Bastion sessions traversing the hybrid tunnel.
   - General Corporate LAN (`10.10.0.0/16`) traffic is restricted to authorized internal application endpoints in `10.20.2.0/24` and is explicitly denied direct access to `10.20.3.0/24`.
2. **Hybrid Interconnect (`10.254.0.0/24`):**
   - Primary high-throughput connectivity uses **AWS Direct Connect** (or Azure ExpressRoute) wrapped in **IPsec VPN** encryption, backed by a redundant site-to-site IPsec failover tunnel.
   - All inter-environment packets terminate at the **Cloud Transit Gateway (`10.254.0.0/24`)** and are hairpinned through a centralized inspection VPC/NGFW before reaching spoke subnets.
3. **Cloud DMZ (`10.20.1.0/24`):**
   - Serves as the sole public ingress point. Unsolicited inbound traffic is terminated at the **WAF + Public ALB + Reverse Proxy** stack.
   - DMZ nodes can initiate connections only to approved ports on the **Internal App Tier (`10.20.2.0/24`)**; direct DMZ-to-Database (`10.20.3.0/24`) routing is blocked.
4. **Cloud Internal App Tier (`10.20.2.0/24`):**
   - Hosts stateless microservices and business logic in private subnets with no public IP addresses.
   - Outbound internet dependencies (package mirrors, threat intel feeds, SaaS APIs) route through a monitored Egress Proxy / NGFW with domain allowlisting.
5. **Cloud Internal Database Tier (`10.20.3.0/24`):**
   - Hosts private **Aurora / PostgreSQL** instances in isolated subnets whose route table contains **no Internet Gateway (`0.0.0.0/0 -> IGW`) and no NAT Gateway route**.
   - Accepts connections solely from authorized App Tier (`10.20.2.0/24`) security groups on the database service port (TCP `5432`) and backup/management traffic from approved private endpoints.

## 4. Security Boundary Definitions

### 4.1 Ingress Inspection Boundary (North-South Inbound)
- **Location:** Internet Edge -> Cloud DMZ (`10.20.1.0/24`) and On-Premises Perimeter.
- **Controls:** DDoS mitigation, Edge **WAF** (L7 payload inspection, SQLi/XSS blocking), **Perimeter NGFW** (L3/L4 stateful filtering, Geo-IP/threat-feed blocking), and **Ingress IDS/IPS** (signature and anomaly detection on TLS-decrypted sessions).

### 4.2 Egress Inspection Boundary (North-South Outbound)
- **Location:** Cloud Internal App Tier (`10.20.2.0/24`) / Corporate LAN (`10.10.0.0/16`) -> External Internet & Cloud Storage.
- **Controls:** Explicit-deny **Egress Firewall**, **TLS-inspecting Forward Proxy / Cloud DLP**, DNS Sinkholing (RPZ), and **VPC Endpoints / PrivateLink** so cloud storage traffic never traverses the public internet.

### 4.3 East-West Inspection Boundary (Inter-Tier & Hybrid Transit)
- **Location:**
  - Between **On-Premises (`10.10.0.0/16`)** and **Cloud Transit Gateway (`10.254.0.0/24`)**.
  - Between **Cloud DMZ (`10.20.1.0/24`)** -> **Internal App Tier (`10.20.2.0/24`)** -> **Database Tier (`10.20.3.0/24`)**.
- **Controls:** Centralized **East-West NGFW** inspection, **Network IDS/IPS** sensors monitoring lateral movement and protocol anomalies, strict subnet **NACLs & Security Groups**, and **mTLS** service-to-service authentication.

## 5. Visual Diagrams

- Rendered Topology Diagram: [hybrid_cloud_topology.png](file:///d:/Samyak/Projects/hybrid-cloud-layered-defense-blueprint/diagrams/hybrid_cloud_topology.png)
- Editable Mermaid Specification: [topology_mermaid.md](file:///d:/Samyak/Projects/hybrid-cloud-layered-defense-blueprint/docs/topology_mermaid.md)

