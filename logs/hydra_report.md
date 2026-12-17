# Brute-Force Report

| | |
|---|---|
| Log file | `logs/hydra_attack.log` |
| Generated | 2026-12-17 19:20 |
| Total failed logins | 35 |
| Suspicious IPs | 1 |
| Successful logins after failures | 1 |

## Suspicious IPs

| # | IP | Failures | Peak in 60s | Severity | Flags | Users tried |
|---|---|---|---|---|---|---|
| 1 | `127.0.0.1` | 35 | 33 | **MEDIUM** | Brute force, High volume | shen, victim |

## Alerts

> **⚠️ ALERT:** `127.0.0.1` logged in successfully as **victim** after 34 failures (Dec 17 14:04:11)

## Detection rules

- **Brute force** (MITRE ATT&CK T1110.001): 10+ failures within 60 seconds
- **High volume**: 10+ failures in total across the log
- **Password spraying** (T1110.003): failures against 5+ different usernames
- **Severity**: HIGH at 50+ failures in the window, MEDIUM at 20+, otherwise LOW
