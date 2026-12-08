"""Generate the Hybrid Cloud Layered Defense network topology diagram."""

from __future__ import annotations

from pathlib import Path

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch


def _draw_box(
    ax: plt.Axes,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str,
    facecolor: str,
    edgecolor: str,
    title_color: str = "#0F172A",
    linewidth: float = 1.8,
    linestyle: str = "-",
) -> None:
    """Draw a rounded container box with exact bounds and centered title/subtitle."""
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.0,rounding_size=0.015",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=linewidth,
        linestyle=linestyle,
        zorder=2,
    )
    ax.add_patch(box)
    ax.text(
        x + w / 2,
        y + h * 0.67,
        title,
        ha="center",
        va="center",
        fontsize=9.6,
        fontweight="bold",
        color=title_color,
        zorder=3,
    )
    ax.text(
        x + w / 2,
        y + h * 0.30,
        subtitle,
        ha="center",
        va="center",
        fontsize=8.2,
        color="#334155",
        linespacing=1.32,
        zorder=3,
    )


def _draw_arrow(
    ax: plt.Axes,
    start: tuple[float, float],
    end: tuple[float, float],
    color: str = "#475569",
    style: str = "<->",
    linestyle: str = "-",
    label: str | None = None,
    label_pos: tuple[float, float] | None = None,
) -> None:
    """Draw a directional or bidirectional network link with an optional label."""
    arrow = FancyArrowPatch(
        start,
        end,
        arrowstyle=style,
        mutation_scale=13,
        linewidth=1.8,
        linestyle=linestyle,
        color=color,
        zorder=4,
    )
    ax.add_patch(arrow)
    if label:
        lx, ly = label_pos if label_pos else ((start[0] + end[0]) / 2, (start[1] + end[1]) / 2)
        ax.text(
            lx,
            ly,
            label,
            ha="center",
            va="center",
            fontsize=7.7,
            fontweight="bold",
            color=color,
            bbox=dict(boxstyle="round,pad=0.18", facecolor="#F8FAFC", edgecolor="none", alpha=0.96),
            zorder=8,
        )


def _draw_inspection_boundary(
    ax: plt.Axes,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    color: str,
    linestyle: str,
    badge_text: str,
    badge_pos: tuple[float, float] | None = None,
) -> None:
    """Draw a vertical or horizontal security boundary line with a labeled pill badge."""
    ax.plot([x1, x2], [y1, y2], color=color, linestyle=linestyle, linewidth=2.3, zorder=6)
    bx, by = badge_pos if badge_pos else ((x1 + x2) / 2, (y1 + y2) / 2)
    ax.text(
        bx,
        by,
        badge_text,
        ha="center",
        va="center",
        fontsize=7.5,
        fontweight="bold",
        color="white",
        bbox=dict(boxstyle="round,pad=0.25", facecolor=color, edgecolor="white", linewidth=1.0),
        zorder=7,
    )


def build_topology_diagram(output_path: Path) -> Path:
    """Create and save the Hybrid Cloud Layered Defense topology diagram."""
    fig, ax = plt.subplots(figsize=(16, 9.8), dpi=200)
    fig.patch.set_facecolor("#F8FAFC")
    ax.set_facecolor("#F8FAFC")
    ax.set_xlim(0, 1.0)
    ax.set_ylim(0, 1.0)
    ax.axis("off")

    # Title & Subtitle
    ax.text(
        0.50,
        0.96,
        "Hybrid Cloud Enterprise Network — Layered Defense Architecture",
        ha="center",
        va="center",
        fontsize=15.5,
        fontweight="bold",
        color="#0F172A",
    )
    ax.text(
        0.50,
        0.927,
        "Zero Trust Segmentation | Ingress, Egress & East-West NGFW / IDS-IPS Inspection Boundaries",
        ha="center",
        va="center",
        fontsize=10.0,
        color="#475569",
    )

    # Public Internet (Outside Cloud VPC, top-right)
    _draw_box(
        ax,
        0.70,
        0.785,
        0.21,
        0.09,
        "Public Internet",
        "Untrusted Clients (HTTPS 443)",
        facecolor="#FEE2E2",
        edgecolor="#DC2626",
        title_color="#991B1B",
    )

    # Outer Cloud VPC Container (below Public Internet)
    vpc_container = FancyBboxPatch(
        (0.455, 0.125),
        0.525,
        0.605,
        boxstyle="round,pad=0.0,rounding_size=0.02",
        facecolor="#EFF6FF",
        edgecolor="#2563EB",
        linewidth=2.0,
        linestyle="--",
        zorder=1,
    )
    ax.add_patch(vpc_container)
    ax.text(
        0.555,
        0.703,
        "AWS / Azure Cloud VPC\n(10.20.0.0/16)",
        ha="center",
        va="center",
        fontsize=10.8,
        fontweight="bold",
        color="#1E3A8A",
        zorder=2,
    )

    # Outer On-Premises Datacenter Container
    onprem_container = FancyBboxPatch(
        (0.02, 0.18),
        0.215,
        0.54,
        boxstyle="round,pad=0.0,rounding_size=0.02",
        facecolor="#F1F5F9",
        edgecolor="#334155",
        linewidth=2.0,
        zorder=1,
    )
    ax.add_patch(onprem_container)
    ax.text(
        0.1275,
        0.692,
        "On-Premises Datacenter",
        ha="center",
        va="center",
        fontsize=11.0,
        fontweight="bold",
        color="#0F172A",
        zorder=2,
    )

    # On-Premises Subnets
    _draw_box(
        ax,
        0.038,
        0.465,
        0.179,
        0.185,
        "Corporate LAN",
        "10.10.0.0/16\nWorkstations, AD & ERP",
        facecolor="#FFFFFF",
        edgecolor="#475569",
    )
    _draw_box(
        ax,
        0.038,
        0.215,
        0.179,
        0.185,
        "Management Subnet",
        "10.10.1.0/24\nPAM Vault, Bastion, SIEM",
        facecolor="#FEFCE8",
        edgecolor="#CA8A04",
    )

    # Secure Hybrid Tunnel
    _draw_box(
        ax,
        0.290,
        0.38,
        0.142,
        0.19,
        "Secure Hybrid Tunnel",
        "IPsec VPN / Direct Connect\nAES-256-GCM Encrypted\nBGP Failover",
        facecolor="#ECFDF5",
        edgecolor="#059669",
        title_color="#065F46",
    )

    # Cloud Transit Gateway
    _draw_box(
        ax,
        0.472,
        0.38,
        0.150,
        0.19,
        "Cloud Transit Gateway",
        "10.254.0.0/24\nCentral Hub & Spoke\nRoute Inspection",
        facecolor="#E0F2FE",
        edgecolor="#0284C7",
        title_color="#0C4A6E",
    )

    # Cloud DMZ Subnet
    _draw_box(
        ax,
        0.68,
        0.56,
        0.25,
        0.135,
        "Cloud DMZ Subnet (10.20.1.0/24)",
        "Public ALB | Reverse Proxy | Edge WAF\nOWASP Filtering & TLS Termination",
        facecolor="#FFF7ED",
        edgecolor="#EA580C",
        title_color="#9A3412",
    )

    # Internal App Subnet
    _draw_box(
        ax,
        0.68,
        0.355,
        0.25,
        0.14,
        "Internal App Subnet (10.20.2.0/24)",
        "Microservices & Business Logic (Isolated)\nmTLS Service Mesh | Private Egress Proxy",
        facecolor="#FFFFFF",
        edgecolor="#2563EB",
        title_color="#1E40AF",
    )

    # Database Subnet
    _draw_box(
        ax,
        0.68,
        0.15,
        0.25,
        0.14,
        "Database Subnet (10.20.3.0/24)",
        "Private Aurora / PostgreSQL Cluster\nSTRICTLY NO INTERNET ROUTE (No IGW/NAT)",
        facecolor="#F5F3FF",
        edgecolor="#7C3AED",
        title_color="#5B21B6",
    )

    # Network Connections
    _draw_arrow(
        ax,
        (0.217, 0.555),
        (0.290, 0.50),
        color="#0F766E",
        label="LAN",
        label_pos=(0.255, 0.565),
    )
    _draw_arrow(
        ax,
        (0.217, 0.31),
        (0.290, 0.43),
        color="#B45309",
        label="PAM/SSH",
        label_pos=(0.255, 0.345),
    )
    _draw_arrow(
        ax,
        (0.432, 0.475),
        (0.472, 0.475),
        color="#0369A1",
        label="BGP",
        label_pos=(0.452, 0.505),
    )
    _draw_arrow(
        ax,
        (0.622, 0.455),
        (0.680, 0.435),
        color="#1D4ED8",
        label="Transit",
        label_pos=(0.650, 0.48),
    )
    _draw_arrow(
        ax,
        (0.805, 0.785),
        (0.805, 0.695),
        color="#DC2626",
        style="->",
        label="HTTPS 443",
        label_pos=(0.862, 0.768),
    )
    _draw_arrow(
        ax,
        (0.885, 0.56),
        (0.885, 0.495),
        color="#EA580C",
        style="->",
        label="API",
        label_pos=(0.885, 0.527),
    )
    _draw_arrow(
        ax,
        (0.892, 0.355),
        (0.892, 0.29),
        color="#7C3AED",
        style="->",
        label="TCP 5432",
        label_pos=(0.892, 0.322),
    )

    # Egress Control Path (App Tier -> Egress Firewall -> Public Internet)
    ax.plot([0.93, 0.958, 0.958], [0.425, 0.425, 0.83], color="#0F766E", linestyle="--", linewidth=1.9, zorder=4)
    _draw_arrow(
        ax,
        (0.958, 0.83),
        (0.91, 0.83),
        color="#0F766E",
        style="->",
        linestyle="--",
        label="Egress Proxy / DLP",
        label_pos=(0.952, 0.865),
    )

    # Distinct Colored Boundary Lines: Firewalls (Crimson Dashed) & IDS/IPS (Amber Dotted)
    # 1. On-Premises Perimeter Firewall & IDS/IPS
    _draw_inspection_boundary(
        ax, 0.252, 0.195, 0.252, 0.665,
        color="#DC2626", linestyle="--", badge_text="Perimeter NGFW", badge_pos=(0.252, 0.682)
    )
    _draw_inspection_boundary(
        ax, 0.265, 0.195, 0.265, 0.665,
        color="#D97706", linestyle=":", badge_text="IDS/IPS", badge_pos=(0.265, 0.175)
    )

    # 2. Transit / East-West Cloud Firewall & IDS/IPS
    _draw_inspection_boundary(
        ax, 0.644, 0.145, 0.644, 0.645,
        color="#DC2626", linestyle="--", badge_text="East-West NGFW", badge_pos=(0.644, 0.655)
    )
    _draw_inspection_boundary(
        ax, 0.656, 0.145, 0.656, 0.645,
        color="#D97706", linestyle=":", badge_text="IDS/IPS", badge_pos=(0.656, 0.125)
    )

    # 3. Cloud Ingress Boundary (Internet -> DMZ)
    _draw_inspection_boundary(
        ax, 0.68, 0.742, 0.93, 0.742,
        color="#DC2626", linestyle="--", badge_text="Ingress WAF / NGFW", badge_pos=(0.76, 0.742)
    )

    # 4. DMZ-to-App Inspection Boundary
    _draw_inspection_boundary(
        ax, 0.68, 0.527, 0.93, 0.527,
        color="#D97706", linestyle=":", badge_text="Tier IDS/IPS + NGFW", badge_pos=(0.765, 0.527)
    )

    # 5. App-to-DB Isolation Boundary
    _draw_inspection_boundary(
        ax, 0.68, 0.322, 0.93, 0.322,
        color="#DC2626", linestyle="--", badge_text="DB NACL / Firewall (Zero Internet)", badge_pos=(0.765, 0.322)
    )

    # Legend
    legend_handles = [
        Line2D([0], [0], color="#DC2626", lw=2.3, linestyle="--", label="Firewall / NGFW Security Boundary"),
        Line2D([0], [0], color="#D97706", lw=2.3, linestyle=":", label="IDS / IPS Deep Packet Inspection Point"),
        Line2D([0], [0], color="#0F766E", lw=2.0, linestyle="--", label="Controlled Egress Proxy / DLP Path"),
        mpatches.Patch(facecolor="#F5F3FF", edgecolor="#7C3AED", lw=1.5, label="Air-Gapped Private DB Tier (No IGW/NAT)"),
    ]
    ax.legend(
        handles=legend_handles,
        loc="lower center",
        bbox_to_anchor=(0.5, 0.015),
        ncol=2,
        frameon=True,
        facecolor="white",
        edgecolor="#CBD5E1",
        fontsize=9.2,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=200, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    return output_path


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    output_path = repo_root / "diagrams" / "hybrid_cloud_topology.png"
    generated = build_topology_diagram(output_path)
    print(f"Generated {generated}")


if __name__ == "__main__":
    main()
