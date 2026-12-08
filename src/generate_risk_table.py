"""Generate docs/RISK_ASSESSMENT.md from policies/risk_assessment.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HEADERS = [
    "Threat ID & Name",
    "Threat Actor & Attack Vector",
    "MITRE ATT&CK Mapping",
    "Pre-Mitigation Risk (Likelihood / Impact)",
    "Layered Mitigation Control",
    "Post-Mitigation Residual Risk",
]


def _escape_cell(value: str) -> str:
    """Escape pipe characters and normalize whitespace for Markdown table cells."""
    return " ".join(value.replace("|", "\\|").splitlines()).strip()


def _format_rows(threats: list[dict[str, Any]]) -> list[list[str]]:
    """Transform threat records into formatted table rows."""
    rows: list[list[str]] = []
    for item in threats:
        threat_label = f"**{item['threat_id']}**: {item['threat_name']}"
        actor_vector = f"**{item['threat_actor']}** — {item['attack_vector']}"
        mitre_list = item.get("mitre_attack", [])
        mitre = ", ".join(mitre_list) if isinstance(mitre_list, list) else str(mitre_list)
        pre_risk = (
            f"{item['pre_mitigation_likelihood']} / {item['pre_mitigation_impact']}"
        )
        controls = item["layered_mitigation_control"]
        residual = item["post_mitigation_residual_risk"]

        rows.append([
            _escape_cell(threat_label),
            _escape_cell(actor_vector),
            _escape_cell(mitre),
            _escape_cell(pre_risk),
            _escape_cell(controls),
            _escape_cell(residual),
        ])
    return rows


def _render_markdown_table(headers: list[str], rows: list[list[str]]) -> str:
    """Render a GitHub-flavored Markdown table using tabulate if installed, else pure Python."""
    try:
        from tabulate import tabulate  # type: ignore

        return tabulate(rows, headers=headers, tablefmt="github")
    except ImportError:
        header_line = "| " + " | ".join(headers) + " |"
        separator_line = "| " + " | ".join("---" for _ in headers) + " |"
        body_lines = ["| " + " | ".join(row) + " |" for row in rows]
        return "\n".join([header_line, separator_line, *body_lines])


def generate_risk_assessment(input_path: Path, output_path: Path) -> Path:
    """Read risk assessment JSON and write a formatted Markdown report."""
    with input_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    threats = data.get("threats", [])
    rows = _format_rows(threats)
    table_md = _render_markdown_table(HEADERS, rows)

    scope = data.get("scope", "Hybrid Cloud Enterprise Network")
    version = data.get("blueprint_version", "1.0")

    document = "\n".join([
        "# Hybrid Cloud Enterprise Risk Assessment",
        "",
        f"- **Blueprint Version:** {version}",
        f"- **Scope:** {scope}",
        f"- **Total Threats Assessed:** {len(threats)}",
        "",
        "## Threat & Layered Defense Matrix",
        "",
        table_md,
        "",
    ])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")
    return output_path


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    input_path = repo_root / "policies" / "risk_assessment.json"
    output_path = repo_root / "docs" / "RISK_ASSESSMENT.md"
    generated = generate_risk_assessment(input_path, output_path)
    print(f"Generated {generated}")


if __name__ == "__main__":
    main()

