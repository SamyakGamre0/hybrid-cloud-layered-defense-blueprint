"""Automated Firewall & Layered Defense Policy Validation Engine."""

from __future__ import annotations

import ipaddress
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

CIDR_PATTERN = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b")
L7_THREAT_KEYWORDS = ("sqli", "xss", "ssrf")


@dataclass(frozen=True)
class SimulatedPacket:
    """Represents a simulated enterprise network packet or attack flow."""

    scenario_id: str
    name: str
    src_ip: str
    dst_ip: str
    protocol: str
    port: int
    expected_decision: str
    payload: str = ""


@dataclass(frozen=True)
class EvaluationResult:
    """Result of evaluating a SimulatedPacket against firewall policy rules."""

    scenario: SimulatedPacket
    actual_decision: str
    matched_rule_id: str
    matched_boundary: str
    inspection_type: str
    passed: bool


def _extract_networks(field_value: str) -> list[ipaddress.IPv4Network]:
    """Extract IPv4 CIDR networks from a rule source/destination string."""
    return [ipaddress.ip_network(cidr, strict=False) for cidr in CIDR_PATTERN.findall(field_value)]


def _port_matches(rule_port: str, packet_port: int) -> tuple[bool, int]:
    """Check if packet_port matches rule_port spec; return (matched, specificity)."""
    spec = str(rule_port).strip().upper()
    if spec == "ANY":
        return True, 0

    for token in (part.strip() for part in spec.split(",")):
        if "-" in token:
            start_s, end_s = token.split("-", maxsplit=1)
            if int(start_s) <= packet_port <= int(end_s):
                return True, 1
        elif int(token) == packet_port:
            return True, 2
    return False, -1


def _protocol_matches(rule_proto: str, packet_proto: str) -> tuple[bool, int]:
    """Check protocol match; return (matched, specificity)."""
    spec = str(rule_proto).strip().upper()
    if spec == "ANY":
        return True, 0
    if spec == packet_proto.strip().upper():
        return True, 1
    return False, -1


def _rule_requires_l7_signature(rule: dict[str, Any]) -> bool:
    """Identify L7 WAF block rules targeting SQLi/XSS/SSRF payloads."""
    desc = str(rule.get("description", "")).lower()
    return (
        str(rule.get("inspection_type", "")).strip() == "L7"
        and str(rule.get("action", "")).strip().upper() in {"DENY", "DROP"}
        and any(kw in desc for kw in L7_THREAT_KEYWORDS)
    )


def _packet_has_l7_threat(payload: str) -> bool:
    """Return True if simulated packet payload contains an L7 attack signature."""
    lowered = payload.lower()
    return any(kw in lowered for kw in L7_THREAT_KEYWORDS)


def evaluate_packet(policy: dict[str, Any], packet: SimulatedPacket) -> EvaluationResult:
    """Evaluate a packet against firewall_rules.yaml using specificity-first matching."""
    src_addr = ipaddress.ip_address(packet.src_ip)
    dst_addr = ipaddress.ip_address(packet.dst_ip)
    has_l7_threat = _packet_has_l7_threat(packet.payload)

    candidates: list[tuple[tuple[int, int, int, int, int], str, dict[str, Any]]] = []

    for boundary in policy.get("boundaries", []):
        boundary_name = boundary.get("name", boundary.get("boundary_id", "Unknown"))
        for rule in boundary.get("rules", []):
            src_nets = _extract_networks(str(rule.get("source", "")))
            dst_nets = _extract_networks(str(rule.get("destination", "")))

            matching_src = [net.prefixlen for net in src_nets if src_addr in net]
            matching_dst = [net.prefixlen for net in dst_nets if dst_addr in net]
            if not matching_src or not matching_dst:
                continue

            proto_ok, proto_spec = _protocol_matches(str(rule.get("protocol", "ANY")), packet.protocol)
            port_ok, port_spec = _port_matches(str(rule.get("port", "ANY")), packet.port)
            if not proto_ok or not port_ok:
                continue

            l7_block_rule = _rule_requires_l7_signature(rule)
            if l7_block_rule and not has_l7_threat:
                continue

            action = str(rule.get("action", "DENY")).strip().upper()
            l7_priority = 1 if (l7_block_rule and has_l7_threat) else 0
            deny_priority = 1 if action in {"DENY", "DROP"} else 0
            score = (
                l7_priority,
                max(matching_src) + max(matching_dst),
                port_spec,
                proto_spec,
                deny_priority,
            )
            candidates.append((score, boundary_name, rule))

    if not candidates:
        default_action = str(policy.get("default_posture", "DENY")).upper()
        passed = default_action == packet.expected_decision
        return EvaluationResult(
            scenario=packet,
            actual_decision=default_action,
            matched_rule_id="DEFAULT-DENY",
            matched_boundary="Implicit Default Posture",
            inspection_type="Stateful",
            passed=passed,
        )

    candidates.sort(key=lambda item: item[0], reverse=True)
    _, matched_boundary, best_rule = candidates[0]
    raw_action = str(best_rule.get("action", "DENY")).upper()
    inspection_type = str(best_rule.get("inspection_type", "Stateful"))

    if _rule_requires_l7_signature(best_rule) and has_l7_threat:
        normalized_decision = "BLOCKED"
    elif raw_action in {"DENY", "DROP"}:
        normalized_decision = "DENY"
    else:
        normalized_decision = raw_action

    return EvaluationResult(
        scenario=packet,
        actual_decision=normalized_decision,
        matched_rule_id=str(best_rule.get("rule_id", "UNKNOWN")),
        matched_boundary=matched_boundary,
        inspection_type=inspection_type,
        passed=(normalized_decision == packet.expected_decision),
    )


def build_test_scenarios() -> list[SimulatedPacket]:
    """Define the 6 enterprise traffic and threat simulation scenarios."""
    return [
        SimulatedPacket(
            scenario_id="SIM-01",
            name="Legitimate HTTPS request to DMZ Web ALB",
            src_ip="203.0.113.50",
            dst_ip="10.20.1.10",
            protocol="TCP",
            port=443,
            expected_decision="ALLOW",
            payload="GET /api/v1/health HTTP/2",
        ),
        SimulatedPacket(
            scenario_id="SIM-02",
            name="Direct internet attempt to connect to Database Subnet",
            src_ip="198.51.100.77",
            dst_ip="10.20.3.20",
            protocol="TCP",
            port=5432,
            expected_decision="DENY",
        ),
        SimulatedPacket(
            scenario_id="SIM-03",
            name="Compromised DMZ server lateral movement to On-Premises LAN",
            src_ip="10.20.1.15",
            dst_ip="10.10.5.40",
            protocol="TCP",
            port=445,
            expected_decision="DENY",
        ),
        SimulatedPacket(
            scenario_id="SIM-04",
            name="App tier querying Database on port 5432",
            src_ip="10.20.2.25",
            dst_ip="10.20.3.10",
            protocol="TCP",
            port=5432,
            expected_decision="ALLOW",
        ),
        SimulatedPacket(
            scenario_id="SIM-05",
            name="Ransomware C2 beaconing on port 4444 to external IP",
            src_ip="10.20.2.30",
            dst_ip="185.220.101.4",
            protocol="TCP",
            port=4444,
            expected_decision="DENY",
        ),
        SimulatedPacket(
            scenario_id="SIM-06",
            name="Malicious payload with SQLi signature through ALB",
            src_ip="203.0.113.99",
            dst_ip="10.20.1.10",
            protocol="TCP",
            port=443,
            expected_decision="BLOCKED",
            payload="POST /login HTTP/1.1 | SQLi: ' OR 1=1 --",
        ),
    ]


def validate_policy(policy_path: Path) -> tuple[list[EvaluationResult], bool]:
    """Load YAML policy, evaluate all 6 scenarios, and return results + overall pass."""
    with policy_path.open("r", encoding="utf-8") as f:
        policy = yaml.safe_load(f)

    results = [evaluate_packet(policy, pkt) for pkt in build_test_scenarios()]
    all_passed = all(res.passed for res in results)
    return results, all_passed


def _print_report(results: list[EvaluationResult]) -> None:
    """Print a clean terminal compliance report."""
    print("=" * 104)
    print("HYBRID CLOUD LAYERED DEFENSE — POLICY VALIDATION ENGINE REPORT")
    print("=" * 104)
    header = (
        f"{'ID':<7} {'Status':<8} {'Expected':<9} {'Actual':<9} "
        f"{'Matched Rule':<12} {'Inspection':<22} {'Scenario'}"
    )
    print(header)
    print("-" * 104)
    for res in results:
        status = "PASS" if res.passed else "FAIL"
        print(
            f"{res.scenario.scenario_id:<7} {status:<8} {res.scenario.expected_decision:<9} "
            f"{res.actual_decision:<9} {res.matched_rule_id:<12} {res.inspection_type:<22} "
            f"{res.scenario.name}"
        )
    print("-" * 104)
    passed_count = sum(1 for r in results if r.passed)
    print(f"Summary: {passed_count}/{len(results)} scenarios compliant")
    print("=" * 104)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    policy_path = repo_root / "policies" / "firewall_rules.yaml"
    results, all_passed = validate_policy(policy_path)
    _print_report(results)
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())

