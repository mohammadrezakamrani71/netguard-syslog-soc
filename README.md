# NetGuardSyslogSOC — Lightweight Syslog & Network Incident Analyzer

**NetGuardSyslogSOC** is a zero-dependency Python CLI tool (Mini-SOC) that parses Cisco IOS Syslog and SSH authentication logs to detect security threats and infrastructure instability—generating actionable **Markdown**, **HTML**, and **JSON** incident reports.

## Key Features

- **SSH Brute-Force Detection:** Flags repeated failed login attempts (`sshd` & Cisco `%SEC_LOGIN-4-LOGIN_FAILED`) per source IP.
- **Routing Adjacency Monitoring:** Detects OSPF/BGP neighbor drops (`%OSPF-5-ADJCHG`, `%BGP-5-ADJCHANGE`) as `CRITICAL` incidents.
- **Interface Flapping Detection:** Identifies unstable physical or logical interfaces (`%LINK-3-UPDOWN`, `%LINEPROTO-5-UPDOWN`).
- **Lateral Movement / ACL Drop Tracking:** Highlights repeated ACL denies (`%SEC-6-IPACCESSLOG*`) across segmented VLANs.
- **Configuration Change Auditing:** Logs `%SYS-5-CONFIG_I` events for correlation with `cisco-config-drift`.

## Project Structure

```text
netguard-syslog-soc/
├── main.py
├── netguard_soc/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── cli.py
│   └── reporter.py
├── samples/
│   └── network_syslog.log
├── tests/
│   └── test_soc.py
├── LICENSE
└── README.md
```

## Quick Start

Requires **Python 3.10+** (pure standard library — zero external dependencies).

```bash
python3 main.py \
  --log samples/network_syslog.log \
  --out-md soc_report.md \
  --out-html soc_report.html \
  --out-json soc_report.json
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
