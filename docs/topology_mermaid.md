# Hybrid Cloud Topology (Mermaid Reference)

Copy the Mermaid block below directly into `README.md` or any GitHub-hosted Markdown document for dynamic rendering.

```mermaid
flowchart LR
    subgraph ONPREM["On-Premises Corporate Datacenter"]
        LAN["Corporate LAN\n10.10.0.0/16\nWorkstations & ERP"]
        MGMT["Management Subnet\n10.10.1.0/24\nPAM Vault, Bastion, SIEM"]
    end

    OP_FW["Perimeter NGFW + IDS/IPS"]

    TUNNEL["Secure Hybrid Tunnel\nIPsec VPN / AWS Direct Connect"]

    subgraph VPC["Cloud VPC (10.20.0.0/16)"]
        TGW["Cloud Transit Gateway\n10.254.0.0/24"]
        EW_FW["East-West NGFW + IDS/IPS"]

        subgraph DMZ["Cloud DMZ Subnet (10.20.1.0/24)"]
            ALB["Public ALB + Reverse Proxy + Edge WAF"]
        end

        subgraph APP["Internal App Tier (10.20.2.0/24)"]
            MICRO["Isolated Microservices & Business Logic\n(mTLS + Private Egress Proxy)"]
        end

        subgraph DB["Internal Database Tier (10.20.3.0/24)"]
            PG["Private Aurora / PostgreSQL\n(Strictly No Internet Route)"]
        end
    end

    INET["Public Internet"]

    LAN -->|"Allowed App Traffic"| OP_FW
    MGMT -->|"Authenticated PAM / SSH"| OP_FW
    OP_FW -->|"AES-256 IPsec"| TUNNEL
    TUNNEL -->|"BGP / Private Interconnect"| TGW
    TGW -->|"Inspected Transit"| EW_FW
    EW_FW -->|"Authorized Flows"| MICRO

    INET -->|"HTTPS 443 (Ingress WAF + NGFW)"| ALB
    ALB -->|"Filtered API Calls (IDS/IPS)"| MICRO
    MICRO -->|"TCP 5432 (DB Firewall + NACL)"| PG
    MICRO -.->|"Monitored Egress Proxy / DLP"| INET
```

