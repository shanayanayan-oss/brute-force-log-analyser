# Brute-Force Log Analyser
 
<br>
 
- **Authors:** Dulina Nimadith (Software Engineering), Shanaya Nayan (Cyber Security)
- **Language:** Java
 
## 1. Overview
<br>
A command-line program that reads a Linux SSH login log (auth.log), detects brute-force attacks and password spraying, and raises an alert when an attacker appears to have logged in successfully. On Ubuntu it can also run in the background and check new SSH logins as they happen.
 
<br>
 
| Class | Purpose |
|---|---|
| Main | Runs the program and connects the other classes |
| LogParser | Reads the log and turns login lines into LoginEvent objects |
| LoginEvent | Stores one attempt: time, IP, username, success or fail |
| Analyser | Counts and sorts failures per IP, finds success after failures |
| DetectionRules | Time-window brute force, password spraying and severity |
| ReportGenerator | Prints the report and saves it as Markdown |
| AlertPopup | Shows a pop-up when someone logs in after many failures |
 
<br>
 
###### How all the classes connect with each other :
LogParser turns the log file into LoginEvent objects. Analyser counts and sorts them, DetectionRules judges each IP's activity, and ReportGenerator combines both results into the report. AlertPopup shows any successful logins that Analyser found after many failures. Main passes the data between them.
 
<br>
 
## 2. Folder structure
```
brute-force-log-analyser/
├── README.md
├── .gitignore
├── .vscode/        VS Code Java settings
├── src/            Java source code
├── out/            compiled .class files (created when compiling)
├── test/           tests
├── lib/            external libraries
└── logs/           test logs and sample reports
```
 
## 3. How to compile and run
 
Requires JDK 11 or newer. Run these from the root folder.
 
<br>
 
+ -d out : put compiled .class files in the "out" folder
```
javac -encoding UTF-8 -d out src/*.java
```
 
+ -cp out : tell Java to look for the classes in "out"
```
java -cp out Main logs/auth.log
```
 
## 4. Command options
 
| Command | Result |
|---|---|
| `java -cp out Main logs/auth.log` | Prints the report in the terminal |
| `java -cp out Main logs/auth.log report.md` | Prints the report and saves it to report.md |
 
## 5. Expected results (auth.log)
 
| IP | Flags | What it shows |
|---|---|---|
| 185.220.101.4 | Brute force, High volume | Fast attack on a few usernames |
| 103.21.4.9 | Brute force, High volume, Password spray | Many different usernames |
| 45.33.12.88 | High volume | Slower attack that ends in a successful login as ubuntu |
| 91.240.118.5 | High volume | One attempt about every 10 minutes |
 
## 6. Data
 
- **Source:** `auth.log` is a test log containing normal activity, several attack patterns and an invalid line.
- **Private addresses:** 192.168.x.x entries represent normal local users.
 
## 7. Design summary
 
- **Parsing:** a regular expression picks out "Failed password" and "Accepted password" lines. Other lines are skipped.
- **Counting:** hash table (IP → number of failures).
- **Sorting:** insertion sort, most failures first.
- **Brute force:** sliding window, 10 or more failures within 60 seconds.
- **High volume:** 10 or more failures across the whole log.
- **Password spraying:** failures against 5 or more different usernames.
- **Severity:** based on peak failures in 60 seconds. HIGH at 50+, MEDIUM at 20+, otherwise LOW.
 
## 8. Security
 
### What the tool detects
 
| Rule | What it looks for | MITRE ATT&CK |
|---|---|---|
| Brute force | 10 or more failed logins from one IP within 60 seconds | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| High volume | 10 or more failed logins from one IP across the whole log | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| Password spraying | One IP failing against 5 or more different usernames | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| Break-in after failures | A successful login from an IP that already failed 10 or more times | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
 
Severity depends on the most failures inside any 60 second window. Under 20 is LOW, 20 to 49 is MEDIUM, and 50 or more is HIGH.
 
### Why we picked these numbers
 
When someone forgets their password they usually try 1 to 3 times. Attack tools try a lot more than that. In our lab test Hydra made 33 attempts in under a minute, so 10 in 60 seconds is a safe line between the two.
 
Some attackers go slowly on purpose so they don't trip time limits. That's why we also count failures across the whole log.
 
A real user might mistype their own username once or twice, but they won't try 5 different accounts. That's what password spraying looks like.
 
All of these numbers are constants in `DetectionRules.java` so they're easy to change.
 
### Lab test
 
We didn't want to only test on fake data, so we attacked our own VM and ran the tool on the real log.
 
We set up an Ubuntu 20.04 VM in VirtualBox with SSH running and made a test account called `victim` with a weak password. Then we used Hydra v9.0 to guess its password from a list of 30 common ones, 4 attempts at a time. Ubuntu recorded 33 failed logins between 14:03:16 and 14:04:11, and then Hydra got in.
 
This is what our tool printed for that log:
 
```
=== Brute-Force Report ===
Log file: logs/hydra_attack.log
Total failed logins: 35
Suspicious IPs: 1
 
1. 127.0.0.1          35 failures  [MEDIUM]
   Peak: 33 in 60s  |  Flags: Brute force, High volume
   Users tried: shen, victim
 
[!] ALERT: 127.0.0.1 logged in successfully as "victim" after 34 failures (Dec 17 14:04:11)
```
 
The raw log is in [`logs/hydra_attack.log`](logs/hydra_attack.log) and the full report is in [`logs/hydra_report.md`](logs/hydra_report.md).
 
Things we noticed:
 
* It caught the attack and the break-in.
* The log had 33 failures even though Hydra only made 29 wrong guesses. Hydra retries when a connection drops, and the server logs every attempt it gets.
* Two of our own test logins came from the same IP earlier, so they got counted with the attack. That's why the total is 35.
* One line in the log was full of null bytes. The parser skipped it and kept going.
* Lines from `sudo` that mention "Failed password" aren't real login attempts, and the parser ignored them like it should.
 
### Cross-machine test
 
We also ran it as a proper attack between two separate machines, not just the VM attacking itself. We set up a second Ubuntu VM as the attacker and put both on a private network. The attacker (10.0.2.3) brute forced the victim account on the target VM over SSH, and the monitor on the target caught it.
 
This run was cleaner because the attacker had its own address, so only "victim" showed under users tried and the numbers weren't mixed in with our own logins. The report is in [`logs/hydra_report_remote.md`](logs/hydra_report_remote.md).
 
### How to read the report
 
The report has three parts.
 
**Summary** (the first table) gives a quick overview:
* Total failed logins: how many failed SSH logins were in the log
* Suspicious IPs: how many addresses got flagged
* Successful logins after failures: how many possible break-ins were found
 
**Suspicious IPs** (the main table) has one row per flagged address:
* IP: where the attempts came from
* Failures: total failed logins from that address
* Peak in 60s: the most failures it made inside any 60 second window, so how fast it was hammering the login
* Severity: how serious it is (LOW, MEDIUM or HIGH), based on that peak
* Flags: which rules it tripped (Brute force, High volume, Password spray)
* Users tried: the accounts it went after
 
**Alerts** is the part that matters most. A line appears here when an address logged in successfully after many failures, meaning the attack may have worked. It names the address, the account, and how many failures came before the login.
 
### Testing responsibly
 
We only ran attacks against our own virtual machine, and the test account gets deleted afterwards. Don't use tools like Hydra on systems you don't own or don't have permission to test.
 
## 9. Automatic monitoring (Ubuntu)
 
The analyser can run in the background so nobody has to start it by hand.
 
### How it works
 
1. `watch.sh` follows the system journal and waits for a new SSH login line.
2. When one appears, it waits about 5 seconds so a burst of attempts is handled together.
3. It runs `run.sh`, which copies the last 20 minutes of SSH entries into `recent.log`.
4. `Main` analyses `recent.log` and saves `report.md`.
5. A pop-up appears if a login succeeded after 10 or more failures from the same IP.
 
The first version used `cron` to run every 10 minutes, so an attack could go unnoticed for up to 10 minutes. The watcher that replaced it reacts within seconds.
 
### Setup
 
Needs an Ubuntu desktop and a user with `sudo` rights.
 
**Step 1: Install the tools, then restart the computer.**
 
```bash
sudo apt update
sudo apt install -y default-jdk openssh-server
sudo usermod -aG adm $USER
```
 
**Step 2: Compile (from the project root).**
 
```bash
mkdir -p ~/brute-force-analyser/out
javac -encoding UTF-8 -d ~/brute-force-analyser/out src/*.java
```
 
**Step 3: Create the analysis script.**
 
```bash
cat > ~/brute-force-analyser/run.sh <<'EOF'
#!/bin/bash
APP="$HOME/brute-force-analyser"
 
# lets a background script show the pop-up on the desktop
export DISPLAY=:0
XAUTH=$(ls /run/user/$(id -u)/.mutter-Xwaylandauth.* 2>/dev/null | head -n 1)
export XAUTHORITY="${XAUTH:-$HOME/.Xauthority}"
 
LC_ALL=C journalctl -t sshd -t sshd-session --since "20 min ago" --no-pager \
  | sed 's/sshd-session\[/sshd[/' > "$APP/recent.log"
 
java -cp "$APP/out" Main "$APP/recent.log" "$APP/report.md" >> "$APP/analyser.log" 2>&1
EOF
```
 
**Step 4: Create the watcher.**
 
```bash
cat > ~/brute-force-analyser/watch.sh <<'EOF'
#!/bin/bash
journalctl -f -n 0 -o cat -t sshd -t sshd-session |
while read -r line; do
  case "$line" in
    *"Failed password"*|*"Accepted password"*)
      end=$((SECONDS+5))   # group a burst for about 5 seconds
      while (( SECONDS < end )) && read -r -t 1 _; do :; done
      bash "$HOME/brute-force-analyser/run.sh"
      ;;
  esac
done
EOF
```
 
**Step 5: Start it now and automatically at each login (run once).**
 
```bash
mkdir -p ~/.config/autostart
cat > ~/.config/autostart/bruteforce-watch.desktop <<EOF
[Desktop Entry]
Type=Application
Name=Brute-force watcher
Exec=flock -n /tmp/bfwatch.lock bash $HOME/brute-force-analyser/watch.sh
EOF
nohup flock -n /tmp/bfwatch.lock bash ~/brute-force-analyser/watch.sh >/dev/null 2>&1 &
```
 
### Test it
 
These commands only write fake entries to the system log. Nobody actually logs in.
 
```bash
for i in {1..12}; do logger -t sshd "Failed password for root from 10.9.9.9 port 22 ssh2"; done
logger -t sshd "Accepted password for root from 10.9.9.9 port 22 ssh2"
```
 
A pop-up should appear after a few seconds. We also tested the automation with a real Hydra attack on the VM, and it worked.
 

 
## 10. Use of generative AI
 
 
| Part | What happened |
|---|---|
| Goal | Run the analyser automatically on Ubuntu, without starting it by hand |
| AI helped with | The shell scripts, the setup steps, and changing from a 10-minute `cron` job to a watcher that reacts to new SSH login lines |
| Dulina did | Decided how it should behave and set it up on the VM |
| Testing | Shanaya attacked the VM with Hydra and it worked |
 
## 11. Contributions
 
| Name | Work done |
|---|---|
| Dulina Nimadith | • Wrote LogParser (reads SSH login lines with a regular expression)<br>• Wrote LoginEvent (stores one login attempt)<br>• Wrote Analyser (counts failures with a hash table, insertion sort, finds success after failures)<br>• Wrote Main (connects the classes) and AlertPopup (security pop-up)<br>• Built the automatic monitoring on Ubuntu with help from generative AI |
| Shanaya Nayan | Wrote DetectionRules (the detection logic: sliding window brute force, password spraying, severity) and ReportGenerator (terminal and Markdown reports). Wrote the unit tests for DetectionRules and LogParser. Set up the Ubuntu VM lab (SSH, Hydra, test account), ran the attacks and tested the tool on the real logs, including the two VM cross-machine test. Wrote the Security section of the README with the MITRE ATT&CK mapping. Set up branch protection and reviewed code. |
 
## 12. Known limitations
 
* "Accepted publickey" logins are not detected.
* Only timestamps like "Dec 15 23:40:12" are supported, not ISO dates.
* The parser skips `sshd-session` lines (newer OpenSSH). `run.sh` renames them to `sshd` first, so this only affects manual runs.
* "message repeated" lines aren't counted, so failures hidden inside them are missed.
* Severity only reflects speed, so a slow attack that succeeds is still rated LOW.
* It groups by IP. An attack from lots of different IPs (like a botnet) can stay under the limits, and people sharing one IP get counted together.
* It only detects. It doesn't block anyone the way fail2ban does.
* It trusts the log, so someone with root access could edit `auth.log` and hide what they did.
* Timestamps have no year. Dec 31 to Jan 1 is handled, but a log longer than a year isn't.
* The automatic monitor only checks the last 20 minutes, so slower attacks can be missed.
* The same alert can appear again while the successful login is still inside that 20 minutes.
* While a pop-up is open, new attempts aren't analysed until you click OK.
* The monitor only runs while the user is logged in.
 