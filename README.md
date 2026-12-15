# SSHAudit — Your Own SSH Server Security Auditor

**Student:** M Muneeb · **Track:** Network Defense · **Instructor:** Abdul Mannan (PNY Trainings, Cyber Security Department)

SSHAudit is a Python command-line tool that audits an SSH server **you own**
(or have written permission to test) and reports every weak setting it finds:
old key exchange, weak ciphers/MACs, password login still on, and root login
still offered. Every check gets a **PASS / FAIL / WARN** verdict with evidence
and a fix, and the report is saved to a file.

SSH is the front door to nearly every Linux server. SSHAudit checks whether
that front door is actually locked.

> **Lab-only rule:** Audit only SSH servers you own, in your own lab
> (your VMs / your machine). Never scan or connect to servers that belong to
> someone else. Unauthorized access is a criminal offence under the
> Prevention of Electronic Crimes Act, 2016 (Pakistan). SSHAudit enforces
> this: it refuses non-private (public) targets unless you pass
> `--i-own-this-server` to confirm written permission. It never tries
> passwords and never brute-forces — the only auth probe is SSH "none"
> authentication, which asks the server which methods it allows.

## What it checks

| Check | Weak settings flagged |
|---|---|
| SSH protocol version | SSH-1 banner |
| Key exchange | `diffie-hellman-group1-sha1`, `group14-sha1`, `group-exchange-sha1`, any SHA-1/MD5 kex |
| Host key algorithms | `ssh-rsa` (SHA-1 signatures), `ssh-dss` |
| Ciphers | `3des-cbc`, `arcfour*`, `des/blowfish/cast128-cbc`, MD5 ciphers (other CBC = WARN) |
| MACs | `hmac-md5`, `hmac-md5-96`, `hmac-sha1`, `hmac-sha1-96` |
| Host key strength *(stretch)* | Key type + size + SHA-256 fingerprint; RSA < 2048 bits flagged |
| Authentication methods | Lists what the server allows (`password`, `publickey`, `keyboard-interactive`, …); "none" auth accepted = critical FAIL |
| Password authentication | FAIL if password/keyboard-interactive login is offered |
| Root login | FAIL if root password login is offered, WARN if root key login is offered, PASS if root is not offered (confirm `PermitRootLogin` in `sshd_config`) |

Stretch features included: host-key strength, scanning a list of lab servers
from a file into one combined report, and re-test mode that shows only what
changed since the previous audit.

## How it works

1. Open a socket to the lab server and read the SSH banner.
2. Parse the server's `SSH_MSG_KEXINIT` packet — the handshake message that
   lists every key-exchange, host-key, cipher and MAC algorithm the server
   offers (taken straight from the wire, not guessed).
3. Compare each offered algorithm against the weak list.
4. With **paramiko**, read the host key and ask the server which
   authentication methods it allows (for a normal user, then for `root`,
   on a fresh connection).
5. Print a verdict + evidence + fix per check and save the report
   (text and/or JSON).

## Install

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Run

```bash
# Audit one lab server, save text + JSON reports
python3 ssh_audit.py 192.168.1.50 --port 22 --output report.txt --json report.json

# Audit several lab servers (one host[:port] per line) into one report
python3 ssh_audit.py --hosts-file sample_hosts.txt --output report.txt --json report.json

# Re-test mode: after hardening, show only what changed
python3 ssh_audit.py 192.168.1.50 --compare report.json --output retest.txt
```

Exit codes: `0` = no FAIL, `1` = weak settings found, `2` = could not audit.

## Demo (no VM needed)

`lab_server.py` is a loopback-only (127.0.0.1) demo SSH server with planted
settings, so the tool can be tested end-to-end on your own machine:

```bash
# Terminal 1 — weak server: 3des-cbc + hmac-md5 offered, password + root login on
python3 lab_server.py --port 2222 --weak --auth password,publickey --root-auth password,publickey

# Terminal 2 — hardened server: strong algorithms, key-only, root not offered
python3 lab_server.py --port 2223 --auth publickey --root-auth none

# Terminal 3 — audit both
python3 ssh_audit.py --hosts-file sample_hosts.txt --output sample_report.txt --json sample_report.json
```

Expected result (see `sample_report.txt`): the weak server **FAILs** on
ciphers, MACs, password authentication and root login; the hardened server
**PASSes** every check. `retest_demo.txt` shows re-test mode catching the
same server going FAIL → PASS after hardening.

> Honest limitation: modern paramiko cannot *offer* `arcfour`,
> `diffie-hellman-group1-sha1` or `ssh-rsa`, so the demo server cannot plant
> those three. Their detection rules are covered by the unit tests, and they
> can be planted on a real OpenSSH lab VM (see below).

## Testing

```bash
python3 -m unittest discover -s tests -v   # 6 tests: weak rules + verdicts
```

Each build step was tested before moving on: banner → algorithm list →
weak flag → ciphers → auth methods (password on/off) → CLI + report on two
servers → full run against planted weaknesses.

### Planting weaknesses on an OpenSSH lab VM (optional)

In your own VM's `/etc/ssh/sshd_config`, then `sudo systemctl restart ssh`:

```
# Weak demo settings (lab VM only - never on a real server)
KexAlgorithms +diffie-hellman-group1-sha1
Ciphers +3des-cbc,arcfour256
MACs +hmac-md5
HostKeyAlgorithms +ssh-rsa
PasswordAuthentication yes
PermitRootLogin yes
```

## Hardening (the fix SSHAudit recommends)

```
# /etc/ssh/sshd_config - hardened profile
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
```

## Defensive lesson

**Rule:** disable weak algorithms and password authentication; allow
key-only login for a normal user, never root. **Why:** weak algorithms
(SHA-1/MD5/3DES/RC4) can be broken or downgraded by an attacker on the
network path, and password login can be guessed or brute-forced from
anywhere — SSH is internet-facing on most servers. **Enforce:** set the
hardened `sshd_config` above, restart SSH, then re-run SSHAudit in
re-test mode and keep the PASS report as evidence.

## Files

- `ssh_audit.py` — the tool (small functions, clear names, short comments)
- `lab_server.py` — loopback-only demo server with planted settings
- `tests/test_ssh_audit.py` — unit tests
- `sample_hosts.txt`, `sample_report.txt`, `sample_report.json` — real sample run
- `retest_demo.txt` — re-test mode demo (FAIL → PASS)
- `DOCUMENTATION.md` / `SSHAudit-Documentation.pdf` — complete professional documentation in simple English (20 pages)
- `SSHAudit-Presentation.pptx` / `.pdf` — 15-slide project presentation in Roman Urdu, with speaker notes
- `DEMO_WRITEUP.md` — short demo script + one finding explained
- `requirements.txt` — `paramiko`
