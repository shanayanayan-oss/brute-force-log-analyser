# Brute-Force Log Analyser

## What it is
A Java command-line tool that reads a Linux `auth.log`, finds IPs making many
failed SSH logins, and raises an alert if one of them then gets in.

## How data flows
auth.log → LogParser → LoginEvent[] → Analyser → ReportGenerator → report
(Main connects the steps)

## Current files
| File | What it does | Status |
|---|---|---|
| LoginEvent.java | Holds one attempt: time, IP, username, success/fail. Rejects empty values | Written |
| LogParser.java | Reads the file, uses a regex to pick out Failed/Accepted password lines, skips the rest | Written |
| Analyser.java | Counts failures per IP, insertion sort, threshold flagging, usernames tried, success-after-failure alert | Written |
| auth.log | Test data: normal activity, several attack patterns, one bad line | Ready |

## Still to do
- [ ] Compile and run the existing code
- [ ] Main.java: take file name (and optional threshold), handle errors
- [ ] ReportGenerator.java: print the report, save to file
- [ ] Unit tests for LogParser and Analyser
- [ ] README with how to run, and sample output

## Expected result on our auth.log (threshold 10)
- 4 suspicious IPs: 185.220.101.4, 45.33.12.88, 103.21.4.9, 91.240.118.5
- 1 alert: 45.33.12.88 logged in as "ubuntu" after many failures
- No alert for 192.168.1.22 (one mistyped password, then success)

## Known gaps in the current code
- Ignores "Accepted publickey", so a key-based login after failures is missed
- Only reads "Dec 15 23:40:12" timestamps; many newer systems write ISO dates
- Only matches `sshd[...]`, not `sshd-session[...]` used by newer OpenSSH
- No time window: failures are counted across the whole file

## Work split
| Area | SWE (me) | Cyber (friend) |
|---|---|---|
| Build | Main, ReportGenerator | Fix the parser gaps above |
| Tests | Analyser tests | LogParser tests, new attack samples |
| Extension | CSV export | Time-window detection |
| Docs | Design and how to run | Threat explanation and detection rules |
| Review | Reviews friend's code | Reviews my code |

## How we both get credit
- One GitHub repo, each committing from our own account
- One branch per task, merged by pull request after the other reviews it
- README "Contributions" section listing who did what, including the existing files
- Each of us can explain the whole program, not only our part

## Order
1. Run the existing code and set up the repo (together)
2. Main + ReportGenerator, and parser tests (in parallel)
3. Analyser tests and parser fixes
4. Extensions
