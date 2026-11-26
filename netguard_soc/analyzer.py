"""Syslog & SSH authentication log parser and security/availability incident detector."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field


SSH_FAIL_RE = re.compile(
    r"(?:Failed password for (?:invalid user )?\S+ from|LOGIN_FAILED.*from)\s+(\d+\.\d+\.\d+\.\d+)"
)
LINK_DOWN_RE = re.compile(
    r"%(?:LINK|LINEPROTO)-\d-UPDOWN:.*?(?:Interface|Line protocol on Interface)\s+(\S+).*?changed state to (down|up)"
)
NEIGHBOR_DROP_RE = re.compile(
    r"%(?:OSPF|BGP)-\d-ADJCH[A-Z]*:.*?(?:Nbr|neighbor)\s+(\d+\.\d+\.\d+\.\d+).*?(?:DOWN|Down|FULL to DOWN)"
)
CONFIG_CHANGE_RE = re.compile(
    r"%SYS-5-CONFIG_I:\s+Configured from\s+(.+?)\s+by\s+(\S+)"
)
ACL_DENY_RE = re.compile(
    r"%SEC-6-IPACCESSLOG\w*:\s+list\s+(\S+)\s+denied\s+\S+\s+(\d+\.\d+\.\d+\.\d+)"
)


@dataclass
class Incident:
    incident_id: str
    category: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    source_or_target: str
    count: int
    summary: str
    recommendation: str


@dataclass
class SocAnalysisResult:
    total_lines: int
    incidents: list[Incident] = field(default_factory=list)
    top_suspicious_ips: list[tuple[str, int]] = field(default_factory=list)


def analyze_logs(log_text: str, ssh_threshold: int = 3, flap_threshold: int = 2) -> SocAnalysisResult:
    """Analyze Cisco IOS Syslog and SSH auth logs for security and availability incidents."""
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]

    ssh_failures: Counter[str] = Counter()
    link_flaps: Counter[str] = Counter()
    neighbor_drops: Counter[str] = Counter()
    acl_denies: Counter[tuple[str, str]] = Counter()
    config_events: list[str] = []
    suspicious_ips: Counter[str] = Counter()

    for line in lines:
        if m := SSH_FAIL_RE.search(line):
            ip = m.group(1)
            ssh_failures[ip] += 1
            suspicious_ips[ip] += 1

        if m := LINK_DOWN_RE.search(line):
            iface = m.group(1).rstrip(",")
            link_flaps[iface] += 1

        if m := NEIGHBOR_DROP_RE.search(line):
            nbr = m.group(1)
            neighbor_drops[nbr] += 1

        if m := CONFIG_CHANGE_RE.search(line):
            src, user = m.group(1), m.group(2)
            config_events.append(f"{user} ({src})")

        if m := ACL_DENY_RE.search(line):
            acl_name, src_ip = m.group(1), m.group(2)
            acl_denies[(acl_name, src_ip)] += 1
            suspicious_ips[src_ip] += 1

    incidents: list[Incident] = []
    idx = 1

    for ip, count in ssh_failures.most_common():
        if count >= ssh_threshold:
            incidents.append(
                Incident(
                    incident_id=f"INC-{idx:03d}",
                    category="SSH Brute-Force",
                    severity="HIGH" if count < 10 else "CRITICAL",
                    source_or_target=ip,
                    count=count,
                    summary=f"{count} failed SSH/login attempts detected from {ip}.",
                    recommendation=f"Block {ip} at perimeter ACL/firewall and verify VTY access-class restrictions.",
                )
            )
            idx += 1

    for nbr, count in neighbor_drops.most_common():
        incidents.append(
            Incident(
                incident_id=f"INC-{idx:03d}",
                category="Routing Adjacency Drop",
                severity="CRITICAL",
                source_or_target=nbr,
                count=count,
                summary=f"OSPF/BGP neighbor {nbr} experienced {count} adjacency drop(s).",
                recommendation="Inspect physical/tunnel link stability, MTU mismatch, and hello/dead timers.",
            )
        )
        idx += 1

    for iface, count in link_flaps.most_common():
        if count >= flap_threshold:
            incidents.append(
                Incident(
                    incident_id=f"INC-{idx:03d}",
                    category="Interface Flapping",
                    severity="MEDIUM",
                    source_or_target=iface,
                    count=count,
                    summary=f"Interface {iface} transitioned state {count} times.",
                    recommendation="Check SFP/cable integrity, duplex settings, and STP port-fast/BPDU guard logs.",
                )
            )
            idx += 1

    for (acl_name, src_ip), count in acl_denies.most_common():
        if count >= 2:
            incidents.append(
                Incident(
                    incident_id=f"INC-{idx:03d}",
                    category="ACL Lateral/Blocked Traffic",
                    severity="HIGH",
                    source_or_target=f"{src_ip} ({acl_name})",
                    count=count,
                    summary=f"{count} packets from {src_ip} denied by ACL {acl_name}.",
                    recommendation="Investigate host for unauthorized lateral movement or misconfigured service.",
                )
            )
            idx += 1

    if config_events:
        incidents.append(
            Incident(
                incident_id=f"INC-{idx:03d}",
                category="Configuration Change Audit",
                severity="LOW",
                source_or_target=", ".join(config_events),
                count=len(config_events),
                summary=f"{len(config_events)} device configuration change event(s) logged.",
                recommendation="Cross-check against approved change tickets using cisco-config-drift.",
            )
        )

    return SocAnalysisResult(
        total_lines=len(lines),
        incidents=incidents,
        top_suspicious_ips=suspicious_ips.most_common(5),
    )
