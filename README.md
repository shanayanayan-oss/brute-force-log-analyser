# Brute-Force Log Analyser

<dr>

- **Authors:** [Your name] (Software Engineering), [Friend's name] (Cyber Security)
- **Language:** Java

## 1. Overview
<br>
A command-line program that reads a Linux SSH login log (auth.log), detects brute-force attacks and password spraying, and raises an alert when an attacker appears to have logged in successfully.

<br>

| Class | Purpose |
|---|---|
| Main | Runs the program and connects the other classes |
| LogParser | Reads the log and turns login lines into LoginEvent objects |
| LoginEvent | Stores one attempt: time, IP, username, success or fail |
| Analyser | Counts and sorts failures per IP, finds success after failures |
| DetectionRules | Time-window brute force, password spraying and severity |
| ReportGenerator | Prints the report and saves it as Markdown |

<br>

###### How all the classes connect with each other :
LogParser turns the log file into LoginEvent objects. Analyser counts and sorts them, DetectionRules judges each IP's activity, and ReportGenerator combines both results into the report. Main passes the data between them.

<br>

## 2. Folder structure
```
brute-force-log-analyser/
├── README.md
├── .gitignore
├── auth.log        test log file
├── src/            Java source code
├── out/            compiled .class files (created when compiling)
├── test/           tests
├── lib/            external libraries
└── logs/           [describe what goes here]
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
java -cp out Main auth.log
```

## 4. Command options

| Command | Result |
|---|---|
| `java -cp out Main auth.log` | Prints the report in the terminal |
| `java -cp out Main auth.log report.md` | Prints the report and saves it to report.md |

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

## 8. Contributions

| Name | Work done |
|---|---|
| Dulina Nimadith |  ADDDD at the end  |
| Shanaya Nayan |  ADDDDDD at the end  |

## 9. Known limitations

- "Accepted publickey" logins are not detected.
- Only timestamps like "Dec 15 23:40:12" are supported, not ISO dates.
- Lines from `sshd-session` (newer OpenSSH) are skipped.
- Severity only reflects speed, so a slow attack that succeeds is still rated LOW.