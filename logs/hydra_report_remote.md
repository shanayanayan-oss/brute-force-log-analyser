# Brute-Force Report

| | |
|---|---|
| Log file | `/home/shen/brute-force-analyser/recent.log` |
| Generated | 2026-12-24 14:39 |
| Total failed logins | 33 |
| Suspicious IPs | 1 |
| Successful logins after failures | 1 |

## Suspicious IPs

| # | IP | Failures | Peak in 60s | Severity | Flags | Users tried |
|---|---|---|---|---|---|---|
| 1 | `10.0.2.3` | 33 | 33 | **MEDIUM** | Brute force, High volume | victim |

## Alerts

> **⚠️ ALERT:** `10.0.2.3` logged in successfully as **victim** after 32 failures (Dec 24 14:37:34)

## Detection rules

- **Brute force** (MITRE ATT&CK T1110.001): 10+ failures within 60 seconds
- **High volume**: 10+ failures in total across the log
- **Password spraying** (T1110.003): failures against 5+ different usernames
- **Severity**: HIGH at 50+ failures in the window, MEDIUM at 20+, otherwise LOW
