# SSHAudit — Complete Project Documentation

## SSH Server Security Auditor

**Student:** M Muneeb
**Track:** Network Defense
**Instructor:** Abdul Mannan
**Institute:** PNY Trainings — Cyber Security Department
**Project type:** Final project — Build Your Own Security Tool
**Language:** Python 3
**Main library:** paramiko
**GitHub:** https://github.com/cyberwithmuneeb/SSHAudit
**Deadline:** Wednesday, 16 December 2026

---

## Table of Contents

1. Introduction
2. The Problem
3. Project Objectives
4. Scope and Lab Rules
5. Tools and Technologies
6. System Architecture
7. How SSHAudit Works — Step by Step
8. Features
9. Weak Algorithms Explained in Simple Words
10. Installation Guide
11. How to Use SSHAudit
12. Demo Guide — Step by Step
13. Test Results
14. Report Format
15. Testing of the Tool
16. SSH Hardening Guide (How to Fix the Problems)
17. Limitations
18. Future Work
19. Conclusion
20. Project Files
21. Appendix A — Command Cheat Sheet
22. Appendix B — Viva Questions and Answers

---

## 1. Introduction

SSHAudit is a security tool that I built myself in Python. It checks an SSH
server and reports every weak setting it finds.

SSH (Secure Shell) is used to log in to Linux servers from far away. It is
like the front door of a server. If this front door is weak, an attacker
will test it first.

SSHAudit connects to a lab SSH server and checks:

- The server banner and version
- Key exchange algorithms
- Host key algorithms
- Cipher (encryption) algorithms
- MAC (message integrity) algorithms
- Which login methods are allowed
- Is password login still ON?
- Is root login still allowed?
- Host key type and size

For every check, SSHAudit gives a clear result:

- **PASS** — this setting is good.
- **FAIL** — this setting is weak. Fix it.
- **WARN** — this setting is not critical, but you should review it.

With every result, the tool also gives **evidence** (what it actually saw)
and a **fix** (what to change). At the end, it saves the full report in a
file. The report can be saved as a text file and also as a JSON file.

This is a defensive tool. It only audits servers that I own, in my own lab.
It never tries passwords. It never attacks any server.

## 2. The Problem

Many servers still use old and weak SSH settings. For example:

- Old key exchange like `diffie-hellman-group1-sha1`
- Weak ciphers like `3des-cbc` and `arcfour`
- Weak MACs like `hmac-md5`
- Old signature algorithm `ssh-rsa` (based on SHA-1)
- Password login still ON
- Root login still allowed

These weak settings are dangerous because:

1. **Weak algorithms can be broken.** SHA-1 and MD5 are old and broken
   hash functions. 3DES and RC4 (arcfour) are old and weak ciphers.
2. **An attacker can force a downgrade.** Even if a server also offers
   strong algorithms, an attacker on the network may try to force the
   connection to use the weakest one.
3. **Passwords can be guessed.** If password login is ON, attackers run
   automated tools that try thousands of passwords every day.
4. **Root is the most powerful account.** Every attacker knows the
   username "root". If root can log in with a password, the attacker only
   needs to guess one password to take full control of the server.

Checking all these settings by hand is slow and easy to forget. SSHAudit
does this checking automatically, in a few seconds, and gives a clear
report.

## 3. Project Objectives

The main objectives of this project are:

1. Build my own SSH security auditor in Python, using the paramiko library.
2. Connect to a lab SSH server and record its banner and version.
3. List all algorithms the server offers: key exchange, host key, cipher
   and MAC algorithms.
4. Flag weak algorithms: `diffie-hellman-group1-sha1`, `3des-cbc`,
   `arcfour`, `hmac-md5` and `ssh-rsa` with SHA-1.
5. Report which authentication methods the server allows (password,
   publickey, keyboard-interactive).
6. Check if password authentication and root login are enabled.
7. Save a report file with a verdict and evidence for every check.
8. Test the tool step by step on lab servers with planted weak settings.
9. Publish the finished tool on GitHub as a portfolio piece.

Stretch objectives (extra features):

- Report the host key type and size, and flag RSA keys under 2048 bits.
- Scan a list of lab servers from a file and make one combined report.
- Re-test mode: run the audit again after fixing, and show only what
  changed.

All main objectives and all stretch objectives are completed in this
project.

## 4. Scope and Lab Rules

### 4.1 What the tool does

- It audits SSH servers that I own, in my own lab.
- It reads information that the server itself sends during the SSH
  handshake, before any login.
- It asks the server which login methods are allowed, using SSH "none"
  authentication. No password is ever sent.

### 4.2 What the tool does NOT do

- It does not try or guess passwords.
- It does not brute-force.
- It does not log in with real credentials.
- It does not exploit any vulnerability.
- It does not scan other people's servers.

### 4.3 Safety rule built into the tool

SSHAudit refuses to audit a public (non-private) IP address. It only
audits private and loopback addresses, like `127.0.0.1` and `192.168.x.x`,
which are lab addresses. For a public address, the user must pass the
`--i-own-this-server` flag to confirm written permission.

### 4.4 Legal note

Build and test SSHAudit only on systems you own or have written permission
to test, inside an isolated lab environment. Never test systems belonging
to others without explicit written authorization. Unauthorized access to
computer systems is a criminal offence under the Prevention of Electronic
Crimes Act, 2016 (Pakistan).

## 5. Tools and Technologies

| Tool / Technology | Use in this project |
|---|---|
| Python 3 | Main programming language of the tool |
| paramiko | Python SSH library. Used for host key reading and authentication method checking |
| socket (Python built-in) | Opens a network connection and reads the SSH banner and handshake packet |
| argparse (Python built-in) | Command-line arguments: host, port, output file, and other options |
| struct (Python built-in) | Reads the binary SSH packet format |
| json (Python built-in) | Saves the report in JSON format |
| unittest (Python built-in) | Unit tests for the weak-algorithm rules |
| GitHub | Publishing the finished tool as a portfolio piece |
| Lab SSH servers | Demo servers on my own machine (127.0.0.1) with planted weak and hardened settings |

Why Python? Python is easy to read, and I am learning Python with my cyber
security studies. A security tool written in clear Python is also easy for
other people to understand and improve.

Why paramiko? Paramiko is the most common SSH library for Python. It
understands the SSH protocol, so I do not need to write the full protocol
myself.

## 6. System Architecture

SSHAudit has a simple and clear design. It works in small functions. Each
function does one job.

```
User runs command
      |
      v
+-------------------+      +------------------------------+
|  Command line     |----->|  Safety check                |
|  (argparse)       |      |  Private/lab address only    |
+-------------------+      +------------------------------+
                                      |
                                      v
                           +------------------------------+
                           |  Step 1: Socket connection   |
                           |  Read SSH banner             |
                           |  Parse KEXINIT packet        |
                           |  (algorithm lists)           |
                           +------------------------------+
                                      |
                                      v
                           +------------------------------+
                           |  Step 2: Paramiko connection |
                           |  Read host key + size        |
                           |  Ask allowed login methods   |
                           |  Ask root login methods      |
                           +------------------------------+
                                      |
                                      v
                           +------------------------------+
                           |  Step 3: Checks engine       |
                           |  Compare with weak lists     |
                           |  PASS / FAIL / WARN verdicts |
                           +------------------------------+
                                      |
                                      v
                           +------------------------------+
                           |  Step 4: Report              |
                           |  Screen + text file + JSON   |
                           |  Optional re-test compare    |
                           +------------------------------+
```

Main functions in `ssh_audit.py`:

| Function | Job |
|---|---|
| `find_weak()` | Checks one algorithm list against the weak rules |
| `grab_banner_and_algorithms()` | Reads the banner and parses the KEXINIT packet |
| `probe_auth()` | Asks the server which login methods are allowed |
| `paramiko_probe()` | Uses paramiko for host key and login method checks |
| `build_checks()` | Makes all PASS/FAIL/WARN checks with evidence and fixes |
| `overall_verdict()` | Decides the final overall result |
| `audit_host()` | Audits one server from start to finish |
| `render_text()` | Makes the readable text report |
| `compare_reports()` | Re-test mode: shows only what changed |
| `is_private_or_loopback()` | Safety check for lab-only addresses |
| `read_hosts_file()` | Reads a list of lab servers from a file |
| `main()` | Command-line interface |

## 7. How SSHAudit Works — Step by Step

### Step 1 — Safety check

First, the tool checks the target address. If it is not a private or
loopback (lab) address, the tool stops and refuses, unless the user
confirms written permission with `--i-own-this-server`.

### Step 2 — Grab the banner

The tool opens a socket connection to the lab server, for example
`127.0.0.1` port `2222`. The server first sends a banner line, like:

```
SSH-2.0-OpenSSH_9.6
```

This tells us the SSH version and the server software version. If the
banner starts with `SSH-1`, the tool gives FAIL, because SSH-1 is very old
and unsafe.

### Step 3 — Read the algorithm lists (KEXINIT)

After the banner, the server sends its first binary packet. This packet is
called **SSH_MSG_KEXINIT** (message number 20). Inside this packet, the
server lists every algorithm it offers:

- Key exchange algorithms
- Host key algorithms
- Cipher algorithms (both directions)
- MAC algorithms (both directions)
- Compression algorithms

SSHAudit parses this packet itself. This is important: the lists come
straight from the real handshake, not from guessing a config file. This is
exactly what an attacker would also see.

### Step 4 — Flag weak algorithms

The tool compares every offered algorithm with its weak lists:

- Weak key exchange: `diffie-hellman-group1-sha1`,
  `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`,
  and any key exchange using SHA-1 or MD5.
- Weak host key algorithms: `ssh-rsa` (SHA-1 signatures) and `ssh-dss`.
- Weak ciphers: `3des-cbc`, `arcfour`, `arcfour128`, `arcfour256`,
  `des-cbc`, `blowfish-cbc`, `cast128-cbc`, and any cipher using MD5.
  Other CBC ciphers, like `aes128-cbc`, give a WARN.
- Weak MACs: `hmac-md5`, `hmac-md5-96`, `hmac-sha1`, `hmac-sha1-96`.

If a weak algorithm is offered, that check is FAIL. The evidence shows
which weak algorithms were found and the full offered list.

### Step 5 — Host key check (paramiko)

Next, the tool makes a paramiko connection and reads the server host key.
It reports:

- Host key type, for example `ssh-ed25519` or RSA
- Key size in bits, for example 3072 bits
- SHA-256 fingerprint of the key

If the server offers `ssh-rsa` (SHA-1) or `ssh-dss` signatures, or the RSA
key is smaller than 2048 bits, this check is FAIL.

Note: an RSA host key itself is not weak. The weakness is the old SHA-1
signature algorithm `ssh-rsa`. The modern and safe options are
`rsa-sha2-256` and `rsa-sha2-512`. SSHAudit checks the offered signature
list, so it does not give a false FAIL for a good RSA key.

### Step 6 — Authentication methods check (paramiko)

The tool asks the server: "Which login methods do you allow for this
user?" It uses SSH **"none" authentication** for this. This is a normal
part of the SSH protocol. No password is sent, and no login is done.

The server answers with a list, for example:

```
password, publickey
```

or only:

```
publickey
```

If the server accepts "none" authentication, it means no credentials are
needed at all. That is a critical FAIL.

### Step 7 — Password authentication check

If `password` or `keyboard-interactive` is in the allowed list, password
login is ON. This check is FAIL, because passwords can be guessed and
brute-forced. The safe setting is public-key login only.

### Step 8 — Root login check

The tool asks the same question for the user `root`, using a fresh
connection. (A fresh connection is needed because many servers reject
changing the username in the middle of one connection.)

- Root password login offered → **FAIL**
- Root key login only offered → **WARN**
- Root not offered at all → **PASS**

This is a remote probe. It shows what the server offers. The final
confirmation is the `PermitRootLogin` setting in the server's
`sshd_config` file. SSHAudit says this honestly in its evidence. It does
not over-claim.

### Step 9 — Report

Finally, the tool prints the report on the screen and saves it:

- Text report with `--output report.txt`
- JSON report with `--json report.json`

Every check has a verdict, evidence and a fix. At the end there is one
overall verdict:

- **FAIL** — weak settings found. Fix the FAIL items.
- **WARN** — no critical weakness. Review the WARN items.
- **PASS** — no weak settings found.

Exit codes: `0` means no FAIL, `1` means weak settings found, and `2`
means the audit could not be done.

### Step 10 — Extra modes

- **Hosts file mode:** `--hosts-file sample_hosts.txt` audits many lab
  servers and makes one combined report.
- **Re-test mode:** `--compare old_report.json` compares the new audit
  with the old report and shows only the verdicts that changed. This
  proves that a fix worked.

## 8. Features

### 8.1 Must-have features (all completed)

| No. | Feature | Status |
|---|---|---|
| 1 | Connect to a lab SSH server and record banner and version | Done |
| 2 | List key exchange, host key, cipher and MAC algorithms | Done |
| 3 | Flag weak algorithms: group1-sha1, 3des-cbc, arcfour, hmac-md5, ssh-rsa | Done |
| 4 | Report allowed authentication methods | Done |
| 5 | Check password authentication and root login | Done |
| 6 | Save a report file with verdict and evidence for every check | Done |

### 8.2 Stretch features (all completed)

| No. | Feature | Status |
|---|---|---|
| 1 | Host key strength: type, size, fingerprint; flag RSA under 2048 bits | Done |
| 2 | Scan a list of lab servers from a file; one combined report | Done |
| 3 | Re-test mode: show only what changed | Done |

### 8.3 Extra safety and quality features

- Lab-only safety check for public IP addresses.
- No password is ever tried.
- Clear exit codes for scripts and automation.
- Unit tests for the weak-algorithm rules.
- A loopback-only demo lab server for safe testing.
- Honest evidence, including the limits of a remote probe.

## 9. Weak Algorithms Explained in Simple Words

| Algorithm | Type | Why it is weak | Use instead |
|---|---|---|---|
| diffie-hellman-group1-sha1 | Key exchange | Only 1024-bit group and SHA-1 hash. Both are too weak today | curve25519-sha256, group14-sha256 or stronger |
| diffie-hellman-group14-sha1 | Key exchange | Uses SHA-1, which is broken | group14-sha256 |
| ssh-rsa | Host key signature | RSA signature with SHA-1 | rsa-sha2-256, rsa-sha2-512, or Ed25519 |
| ssh-dss | Host key signature | DSA with 1024-bit key. Obsolete | Ed25519 or RSA 3072+ bits |
| 3des-cbc | Cipher | Old cipher with small block size and CBC mode | aes256-gcm, aes256-ctr, chacha20-poly1305 |
| arcfour (RC4) | Cipher | RC4 keystream is biased. It leaks information | aes256-gcm or chacha20-poly1305 |
| aes128-cbc (WARN) | Cipher | CBC mode is old. CTR and GCM modes are better | aes128-gcm, aes256-ctr |
| hmac-md5 | MAC | MD5 hash is collision-broken | hmac-sha2-256, hmac-sha2-512 |
| hmac-sha1 | MAC | SHA-1 hash is broken | hmac-sha2-256-etm, hmac-sha2-512-etm |

Simple rule: **SHA-1 and MD5 are finished. Do not use them. Password
login and root login should be OFF. Use public keys.**

## 10. Installation Guide

You need Python 3 on your computer.

Step 1 — Download the project from GitHub (green **Code** button →
**Download ZIP**) or use the project ZIP file. Extract it.

Step 2 — Open a terminal in the project folder.

On Windows: open the folder, click in the address bar, type `cmd`, and
press Enter.

Step 3 — Install the required library:

```
pip install -r requirements.txt
```

This installs paramiko. That is the only extra library needed.

Optional, but clean: use a virtual environment.

```
python -m venv venv
venv\Scripts\activate        (Windows)
source venv/bin/activate     (Linux / macOS)
pip install -r requirements.txt
```

## 11. How to Use SSHAudit

### 11.1 Audit one lab server

```
python ssh_audit.py 192.168.1.50 --port 22 --output report.txt --json report.json
```

### 11.2 Audit many lab servers (combined report)

First make a file `sample_hosts.txt` with one lab server per line:

```
127.0.0.1:2222
127.0.0.1:2223
```

Then run:

```
python ssh_audit.py --hosts-file sample_hosts.txt --output report.txt --json report.json
```

### 11.3 Re-test mode (after fixing)

```
python ssh_audit.py 192.168.1.50 --compare report.json --output retest.txt
```

This shows only the checks whose verdict changed, for example
`Root login: FAIL -> PASS`.

### 11.4 All options

| Option | Meaning | Default |
|---|---|---|
| `host` | Lab SSH server hostname or IP | — |
| `--port` | SSH port | 22 |
| `--username` | User to ask login methods for. No password is sent | audit |
| `--timeout` | Timeout in seconds | 5 |
| `--output` | Save the text report to this file | — |
| `--json` | Also save a JSON report to this file | — |
| `--hosts-file` | File with one lab host per line | — |
| `--compare` | Old JSON report for re-test mode | — |
| `--i-own-this-server` | Confirm written permission for a public target | off |

## 12. Demo Guide — Step by Step

The project includes `lab_server.py`, a demo SSH server that only listens
on `127.0.0.1` (my own machine). It is safe. It never accepts real
logins. It is only for testing SSHAudit.

### Demo A — Weak server vs hardened server

Terminal 1 — start the weak demo server. It offers weak ciphers and MACs,
password login is ON, and root password login is offered:

```
python lab_server.py --port 2222 --weak --auth password,publickey --root-auth password,publickey
```

Terminal 2 — start the hardened demo server. Strong algorithms only,
key-only login, root not offered:

```
python lab_server.py --port 2223 --auth publickey --root-auth none
```

Terminal 3 — audit both servers in one combined report:

```
python ssh_audit.py --hosts-file sample_hosts.txt --output sample_report.txt --json sample_report.json
```

Expected result: the weak server FAILs. The hardened server PASSes every
check.

### Demo B — Re-test mode

1. Audit the weak server and save the JSON report.
2. Stop the weak server. Start the hardened server on the same port.
3. Audit again with `--compare`.
4. SSHAudit shows only the changes: FAIL → PASS.

This proves the fix worked. The file `retest_demo.txt` shows a real
example of this.

### Demo C — Unit tests

```
python -m unittest discover -s tests -v
```

Expected result: 6 tests, all OK.

### Note about planting weak settings

Modern paramiko cannot offer `arcfour`, `diffie-hellman-group1-sha1` or
`ssh-rsa`, so the demo server cannot plant those three. Their detection
rules are proven by the unit tests. They can also be planted on a real
OpenSSH lab VM. Example weak settings for a lab VM only
(`/etc/ssh/sshd_config`, then restart SSH):

```
KexAlgorithms +diffie-hellman-group1-sha1
Ciphers +3des-cbc,arcfour256
MACs +hmac-md5
HostKeyAlgorithms +ssh-rsa
PasswordAuthentication yes
PermitRootLogin yes
```

Never use these weak settings on a real server. Lab VM only.

## 13. Test Results

These are real results from my lab testing. They are saved in
`sample_report.txt`, `sample_report.json` and `retest_demo.txt`.

### 13.1 Weak demo server (127.0.0.1:2222)

| Check | Verdict | Evidence |
|---|---|---|
| SSH protocol version | PASS | Banner: SSH-2.0-paramiko |
| Key exchange algorithms | PASS | Strong list offered |
| Host key algorithms | PASS | rsa-sha2-512, rsa-sha2-256 |
| Cipher algorithms | FAIL | Weak offered: 3des-cbc |
| MAC algorithms | FAIL | Weak offered: hmac-md5, hmac-sha1 |
| Host key strength | PASS | RSA, 3072 bits, fingerprint shown |
| Authentication methods | PASS | Allowed: password, publickey |
| Password authentication | FAIL | Password login is offered |
| Root login | FAIL | Root password login is offered |
| **Overall** | **FAIL** | Weak settings found |

Every planted weakness was found with the correct verdict.

### 13.2 Hardened demo server (127.0.0.1:2223)

| Check | Verdict |
|---|---|
| SSH protocol version | PASS |
| Key exchange algorithms | PASS |
| Host key algorithms | PASS |
| Cipher algorithms | PASS |
| MAC algorithms | PASS |
| Host key strength | PASS |
| Authentication methods | PASS |
| Password authentication | PASS |
| Root login | PASS |
| **Overall** | **PASS** |

### 13.3 Re-test mode result

The same port was first weak, then hardened. Re-test mode showed only the
changes:

```
127.0.0.1:2224 | Cipher algorithms: FAIL -> PASS
127.0.0.1:2224 | MAC algorithms: FAIL -> PASS
127.0.0.1:2224 | Password authentication: FAIL -> PASS
127.0.0.1:2224 | Root login: FAIL -> PASS
127.0.0.1:2224 | OVERALL: FAIL -> PASS
```

### 13.4 Unit tests

6 unit tests check the weak-algorithm rules and the verdict logic,
including `diffie-hellman-group1-sha1`, `3des-cbc`, `arcfour`, `hmac-md5`
and `ssh-rsa`. All 6 tests pass.

## 14. Report Format

### 14.1 Text report

The text report is easy for a human to read:

```
========================================================================
SSHAudit 1.0.0 - SSH Server Security Report
Lab-only audit: servers owned by the auditor / written permission.
========================================================================

Target      : 127.0.0.1:2222
Audited (UTC): 2026-12-15T17:05:11+00:00
Banner      : SSH-2.0-paramiko_5.1.0

[FAIL] Cipher algorithms
       Evidence: Weak offered: 3des-cbc | All offered: 3des-cbc, aes256-ctr
       Fix     : Remove 3des-cbc, arcfour and CBC ciphers; keep
                 aes*-gcm, aes*-ctr or chacha20-poly1305.

[FAIL] Root login
       Evidence: Root password login is offered (password, publickey).
       Fix     : Set 'PermitRootLogin no' and use a normal user + sudo.

OVERALL: FAIL - weak settings found, fix the FAIL items above
```

### 14.2 JSON report

The JSON report is for computers and scripts. It contains the target,
time, banner, full algorithm lists, host key details, authentication
results, all checks with verdicts, evidence and fixes, and the overall
verdict. Re-test mode reads this JSON file.

## 15. Testing of the Tool

I built the tool one small step at a time and tested every step before
moving to the next step. A step that is not tested is not finished.

| Build step | Test | Result |
|---|---|---|
| 1. Grab the banner | Banner matched the lab server version | Pass |
| 2. List the algorithms | Lists matched the server settings | Pass |
| 3. Flag one weak algorithm | Weak flag appeared when planted, disappeared when removed | Pass |
| 4. Check the ciphers | 3des-cbc flagged; clean server passed | Pass |
| 5. Authentication methods | Password ON showed ON; password OFF showed OFF; root checked | Pass |
| 6. CLI and report | Two lab servers audited; both reports complete | Pass |
| 7. Full run | Every planted weakness appeared with the right verdict | Pass |

Testing also found real bugs, which I fixed:

1. **Username change bug:** Some servers reject changing the username in
   one connection. Fix: the root probe uses a fresh connection.
2. **False host key FAIL:** Paramiko reports every RSA key type as
   `ssh-rsa`, even for a good key. Fix: judge by the offered signature
   list, not only by the key type name.
3. **Empty method list bug:** A server that offers no methods for root
   could return an empty string. Fix: filter empty values before deciding
   the verdict.

These bugs show why step-by-step testing is important.

## 16. SSH Hardening Guide (How to Fix the Problems)

If SSHAudit gives FAIL, fix the server like this. Edit
`/etc/ssh/sshd_config` on the server:

```
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
```

Then restart SSH:

```
sudo systemctl restart ssh
```

Then run SSHAudit again in re-test mode and keep the PASS report as proof.

**Defensive lesson:** Disable weak algorithms and password authentication.
Allow key-only login for a normal user, never root. Weak algorithms can be
broken or downgraded, and password login can be brute-forced from
anywhere. SSH is internet-facing on most servers, so it must be strong.

Important: Before turning password login OFF, first make sure your public
key login works. Keep one session open while you test, so you do not lock
yourself out.

## 17. Limitations

Honest limitations of this tool:

1. **Remote probe limit:** SSHAudit shows what the server offers. The
   final truth for root login is `PermitRootLogin` in `sshd_config` on
   the server. The report says this clearly.
2. **Demo server limit:** Modern paramiko cannot offer arcfour, group1-sha1
   or ssh-rsa, so the demo server cannot plant them. Unit tests and an
   OpenSSH lab VM cover those rules.
3. **One protocol:** The tool audits SSH only. It does not check other
   services like HTTP, FTP or databases.
4. **No config file reading:** The tool does not log in and does not read
   the server config file. This is by design, for safety.
5. **Algorithm lists only:** If a server offers only strong algorithms,
   the tool passes it. It does not test for SSH software bugs or CVEs.

## 18. Future Work

In the future, SSHAudit can be improved with:

- A score out of 100 for each server.
- HTML report with colors for easy sharing.
- Checking more SSH settings, like idle timeout and maximum login tries,
  where the server reveals them.
- Support for checking a full network range of lab servers.
- A small database to save audit history and show progress over time.
- Email or message alerts when a new FAIL appears.

## 19. Conclusion

SSHAudit is my own SSH server security auditor, built in Python with
paramiko. It connects to a lab SSH server, reads the banner and the real
algorithm lists from the handshake, flags weak algorithms, checks
password and root login, checks host key strength, and saves a clear
PASS/FAIL report with evidence and fixes.

All six must-have features and all three stretch features are complete.
The tool was tested step by step: the weak lab server FAILs, the hardened
lab server PASSes, re-test mode proves the fix, and 6 unit tests pass.

The finished tool is published on GitHub:
https://github.com/cyberwithmuneeb/SSHAudit

Anyone can quote an SSH hardening checklist. This project proves I can
build the auditor that checks it. That is the skill I want to show for
network defense jobs.

## 20. Project Files

| File | Purpose |
|---|---|
| `ssh_audit.py` | The main SSHAudit tool |
| `lab_server.py` | Loopback-only demo lab server with planted settings |
| `README.md` | Quick guide: what it does, how to install, how to run |
| `DOCUMENTATION.md` | This complete documentation |
| `DEMO_WRITEUP.md` | 60-second demo script and one finding explained |
| `sample_hosts.txt` | Example list of lab servers |
| `sample_report.txt` | Real sample report: weak FAIL and hardened PASS |
| `sample_report.json` | Same sample report in JSON format |
| `retest_demo.txt` | Real re-test mode example: FAIL to PASS |
| `requirements.txt` | Required library: paramiko |
| `tests/test_ssh_audit.py` | Unit tests |
| `.gitignore` | Files Git should ignore |

## 21. Appendix A — Command Cheat Sheet

Install:

```
pip install -r requirements.txt
```

Start weak demo server:

```
python lab_server.py --port 2222 --weak --auth password,publickey --root-auth password,publickey
```

Start hardened demo server:

```
python lab_server.py --port 2223 --auth publickey --root-auth none
```

Audit one server:

```
python ssh_audit.py 127.0.0.1 --port 2222 --output report.txt --json report.json
```

Audit many lab servers:

```
python ssh_audit.py --hosts-file sample_hosts.txt --output report.txt --json report.json
```

Re-test after fixing:

```
python ssh_audit.py 127.0.0.1 --port 2222 --compare report.json --output retest.txt
```

Run unit tests:

```
python -m unittest discover -s tests -v
```

## 22. Appendix B — Viva Questions and Answers

**Q1. What is SSH?**
SSH (Secure Shell) is a protocol to log in to a remote computer securely.
It encrypts the connection.

**Q2. What does SSHAudit do?**
It audits an SSH server that I own and reports weak settings: weak
algorithms, password login and root login, with PASS/FAIL verdicts,
evidence and fixes.

**Q3. How does SSHAudit get the algorithm lists?**
It parses the server's KEXINIT packet, the first handshake packet where
the server lists every algorithm it offers.

**Q4. Why is diffie-hellman-group1-sha1 weak?**
It uses a small 1024-bit group and the broken SHA-1 hash.

**Q5. Why is password login dangerous?**
Attackers can brute-force passwords with automated tools. Public keys are
much stronger.

**Q6. Why is root login dangerous?**
Root is the most powerful account and every attacker knows its name. One
guessed password means full server takeover.

**Q7. Does SSHAudit try passwords?**
No. It only asks the server which login methods are allowed, using SSH
"none" authentication. No password is sent.

**Q8. Why did you use paramiko?**
Paramiko is the standard Python SSH library. I used it for the host key
check and the authentication method check.

**Q9. What is re-test mode?**
After fixing the server, re-test mode compares the new audit with the old
report and shows only what changed, for example FAIL to PASS.

**Q10. Is this tool legal to use?**
Yes, on my own lab servers or with written permission. The tool refuses
public addresses by default. Testing other people's systems without
permission is illegal under the Prevention of Electronic Crimes Act,
2016 (Pakistan).

---

**End of documentation.**
SSHAudit — M Muneeb, Network Defense, PNY Trainings.
GitHub: https://github.com/cyberwithmuneeb/SSHAudit
