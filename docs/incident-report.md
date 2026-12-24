# Incident Report: SSH Brute Force Attack (Lab Simulation)

**Author:** Shanaya Nayan
**Date of report:** 24 December 2026
**Environment:** Controlled lab (two virtual machines, authorised test)
**Classification:** Simulated incident for testing and training

> Please note: This was a planned exercise run against machines (Ubuntu VMs) we own and control. No real systems or third parties were involved.

## 1. Summary

On 24 December 2026, a test account on an Ubuntu server was targeted by an SSH brute force attack from another machine on the same private network. The attacker tried a list of common passwords against the account and succeeded, gaining access. The attack was detected by our Brute Force Log Analyser, which flagged the source address and raised an alert for the successful login.

## 2. Timeline

All times are local (Asia/Colombo), 24 December 2026.

| Time | Event |
|---|---|
| 14:36:43 | Attacker (10.0.2.3) begins SSH login attempts against the victim account on the target (10.0.2.15) |
| 14:36:43 to 14:37:36 | 33 failed password attempts recorded, four at a time |
| 14:37:34 | Successful login as "victim" using the password "sunshine" |
| 14:37:36 | Attack tool finishes, one valid password found |
| 14:39 | Log analyser run, attack and break-in detected and reported |

## 3. Technical details

- **Target:** Ubuntu 20.04 server, address 10.0.2.15, OpenSSH running on port 22
- **Account targeted:** `victim` (a test account with a deliberately weak password)
- **Attacker:** second Ubuntu VM, address 10.0.2.3, on the same private network
- **Method:** SSH password brute force using Hydra v9.0, with a wordlist of 30 common passwords, four attempts in parallel
- **Outcome:** the password was found on the final attempt and the attacker logged in successfully

## 4. Detection

The attack was detected by the Brute Force Log Analyser reading the server's `auth.log`. It reported:

- **Source address:** 10.0.2.3
- **Failed logins:** 33
- **Peak in a 60 second window:** 33
- **Severity:** MEDIUM
- **Flags:** Brute force, High volume
- **Alert:** successful login as "victim" after 32 failures

The tool correctly separated the attacker's address from normal activity and raised the break-in alert, which is the most important signal because it shows the attack may have worked.

**Evidence:** the full report generated from this attack is saved at [`logs/hydra_report_remote.md`](logs/hydra_report_remote.md).

## 5. Impact

In this lab the impact was contained, but in a real setting the same attack would mean:

- An attacker has valid credentials and shell access to the server as the `victim` account
- They could read or change files that account can access, install software, or use the server to reach other systems
- Because the login looks legitimate afterwards, further activity could go unnoticed without log monitoring

## 6. MITRE ATT&CK mapping

- **T1110.001 Brute Force, Password Guessing.** Repeated password attempts against one account.
- **T1078 Valid Accounts.** Using the cracked credentials to log in as a real account.

## 7. Recommendations

To prevent or reduce this kind of attack:

1. **Use strong passwords.** The attack only worked because the password was common. A long, unique password would not be in a wordlist.
2. **Turn on account lockout or rate limiting.** A tool like fail2ban blocks an address after a set number of failures, which stops a brute force attack early.
3. **Switch to SSH key based authentication** and disable password logins, so password guessing cannot work at all.
4. **Limit SSH exposure.** Restrict which addresses can reach the SSH port, or put it behind a VPN, so it is not open to everyone.
5. **Keep monitoring logs.** Detection like this tool provides means an attack is noticed quickly instead of days later.

## 8. What we learned

- A single weak password on one account was enough to compromise the server, which shows why password policy and lockout matter.
- Log monitoring caught the attack automatically, which is far faster than a person reading logs by hand.
- The successful login after many failures is the key alert to act on, since it separates a failed attack from one that got in.
