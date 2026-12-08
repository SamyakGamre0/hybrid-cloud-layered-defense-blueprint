"""Export policies/firewall_rules.yaml into formatted Markdown tables in docs/FIREWALL_RULES.md."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

HEADERS = [
    "rule_id",
    "source",
    "destination",
    "protocol",
    "port",
    "action",
    "inspection_type",
    "description",
]


def _escape_cell(value: Any) -> str:
    """Normalize and escape table cell values for GitHub-flavored Markdown."""
    text = str(value).replace("|", "\\|")
    return " ".join(text.splitlines()).strip()


def _render_table(rules: list[dict[str, Any]]) -> str:
    """Render firewall rules as a Markdown table using tabulate if installed, else pure Python."""
    rows = [[_escape_cell(rule.get(col, "")) for col in HEADERS] for rule in rules]
    try:
        from tabulate import tabulate  # type: ignore

        return tabulate(rows, headers=HEADERS, tablefmt="github")
    except ImportError:
        header_line = "| " + " | ".join(HEADERS) + " |"
        separator_line = "| " + " | ".join("---" for _ in HEADERS) + " |"
        body_lines = ["| " + " | ".join(row) + " |" for row in rows]
        return "\n".join([header_line, separator_line, *body_lines])


def export_firewall_markdown(input_path: Path, output_path: Path) -> Path:
    """Parse firewall_rules.yaml and generate docs/FIREWALL_RULES.md."""
    with input_path.open("r", encoding="utf-8") as f:
        policy = yaml.safe_load(f)

    boundaries = policy.get("boundaries", [])
    sections: list[str] = [
        f"# {policy.get('policy_name', 'Firewall Rule Matrices')}",
        "",
        f"- **Policy Version:** {policy.get('version', '1.0')}",
        f"- **Default Posture:** `{policy.get('default_posture', 'DENY')}`",
        f"- **Total Boundaries:** {len(boundaries)}",
        "",
    ]

    for boundary in boundaries:
        name = boundary.get("name", boundary.get("boundary_id", "Boundary"))
        enforcement = ", ".join(boundary.get("enforcement_points", []))
        rules = boundary.get("rules", [])
        sections.append(f"## {name}")
        if enforcement:
            sections.append(f"- **Enforcement Points:** {enforcement}")
        sections.append("")
        sections.append(_render_table(rules))
        sections.append("")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(sections), encoding="utf-8")
    return output_path


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    input_path = repo_root / "policies" / "firewall_rules.yaml"
    output_path = repo_root / "docs" / "FIREWALL_RULES.md"
    generated = export_firewall_markdown(input_path, output_path)
    print(f"Generated {generated}")


if __name__ == "__main__":
    main()

