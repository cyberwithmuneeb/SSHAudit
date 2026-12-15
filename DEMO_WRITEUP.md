# SSHAudit — Demo & Write-Up

**Student:** M Muneeb · **Track:** Network Defense · **Instructor:** Abdul Mannan
**Tool:** SSHAudit — SSH Server Security Auditor (Python + paramiko)

## 60-second demo script

1. **Weak lab server** (my own machine, 127.0.0.1 only):
   `python3 lab_server.py --port 2222 --weak --auth password,publickey --root-auth password,publickey`
2. **Hardened lab server:**
   `python3 lab_server.py --port 2223 --auth publickey --root-auth none`
3. **Audit both in one combined report:**
   `python3 ssh_audit.py --hosts-file sample_hosts.txt --output sample_report.txt --json sample_report.json`
4. **Show the report:** weak server = FAIL (ciphers, MACs, password auth,
   root login); hardened server = PASS on every check.
5. **Re-test mode:** harden the weak server and re-run with
   `--compare` — only the changed verdicts are shown, FAIL → PASS
   (see `retest_demo.txt`).

## One finding explained: root password login

The weak server's report says:

```
[FAIL] Root login
       Evidence: Root password login is offered (password, publickey).
       Fix     : Set 'PermitRootLogin no' (or prohibit-password) and use a
                 normal user + sudo.
```

**Why it matters:** `root` is the most powerful account on a Linux server,
and its username is known to every attacker. If root can log in with a
password, an attacker only has to guess *one* password — no valid username
needed — and automated brute-force tools try thousands of passwords against
SSH every day. One weak or reused root password means full server takeover.

**How I detected it:** SSHAudit never tries a password. It uses SSH "none"
authentication, which simply asks the server "which login methods do you
allow for user `root`?" The server answered `password, publickey`, proving
root password login is offered. The same probe for a normal user shows
whether password authentication is on at all.

**The fix:** in `/etc/ssh/sshd_config` set `PermitRootLogin no`,
`PasswordAuthentication no`, and log in as a normal user with a public key,
using `sudo` for admin work. Then re-run SSHAudit — the re-test report
proves the fix (Root login: FAIL → PASS).

## What I learned

- The SSH handshake itself reveals the server's security posture: the
  banner and the KEXINIT algorithm lists are sent before any login, so an
  auditor can check them without credentials.
- Offering a weak algorithm is a risk even if strong ones are also offered,
  because an attacker can try to force a downgrade to the weakest option.
- Honest reporting matters: a remote probe shows what the server *offers*;
  the final confirmation is `PermitRootLogin` in `sshd_config` on the
  server itself. SSHAudit says so in its evidence instead of over-claiming.
- Testing each step before building the next one caught real bugs early
  (for example, servers rejecting a username change mid-connection, which
  is why the root probe uses a fresh connection).

## Lab-only statement

All testing was done on my own machine / lab servers only (127.0.0.1 demo
servers and unit tests). No third-party server was scanned or connected to.
