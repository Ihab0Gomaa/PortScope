# PortScope risk indicator

## Purpose

PortScope uses a small, transparent heuristic to help a student review imported scan output. It is not a vulnerability scanner and it does not calculate CVSS.

## Per-row calculation

Only a port whose imported state is `open` receives a non-zero score.

```text
row score = 1 + port weight + service weight
```

The base point is applied to every open port row. A port or service without a configured weight contributes zero for that part. A non-open port row receives zero. A host's displayed total is the sum of its open-port row scores.

## Configured weights

| Port | Typical service | Weight |
|---:|---|---:|
| 21 | FTP | 3 |
| 22 | SSH | 2 |
| 23 | Telnet | 5 |
| 25 | SMTP | 2 |
| 53 | DNS | 1 |
| 80 | HTTP | 1 |
| 139 | NetBIOS | 3 |
| 445 | SMB | 3 |
| 1433 | MSSQL | 4 |
| 3306 | MySQL | 3 |
| 3389 | RDP | 4 |

| Service | Weight |
|---|---:|
| SSH | 2 |
| HTTP | 1 |
| FTP | 3 |
| Telnet | 5 |
| RDP | 4 |
| SMB | 3 |
| SMTP | 2 |
| DNS | 1 |
| MySQL | 3 |
| PostgreSQL | 3 |

## Row labels

The scan-detail table labels open-port rows using these thresholds. Non-open ports are shown as “Not scored”:

- Low: 0–5
- Medium: 6–11
- High: 12 or more

These are project-defined display bands, not industry severity levels. They do not prove a vulnerability exists, account for the host's exposure context, or replace a professional security assessment. Results depend on the information present in the imported XML.

## Host totals

A device's displayed host total is the sum of its open-port row scores. The interface shows this as a number only. The Low, Medium, and High bands above apply to individual open-port rows, not to the combined host total.

## Implementation

Weights are defined in `app/utils/risk_utils.py`. The parser in `app/utils/parse2_nmap.py` assigns the score only to open ports. Tests verify that non-open ports receive zero.
