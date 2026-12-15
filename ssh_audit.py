#!/usr/bin/env python3
"""
SSHAudit - SSH Server Security Auditor
======================================
A defensive, lab-only auditing tool. It connects to an SSH server that
YOU own (or have written permission to test), reads the banner and the
algorithms the server offers during the SSH handshake, flags weak
algorithms, reports which authentication methods are allowed, and saves
a report with a verdict and evidence for every check.

It never tries passwords, never brute-forces, and never logs in with
real credentials. The only authentication probe is SSH "none" auth,
which simply asks the server which methods it allows.

Author : M Muneeb (PNY Trainings - Cyber Security, Network Defense)
Usage  : python3 ssh_audit.py 192.168.1.50 --port 22 --output report.txt
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import struct
import sys
from datetime import datetime, timezone

try:
    import paramiko
except ImportError:  # pragma: no cover
    sys.exit("paramiko is required. Install it with:  pip install -r requirements.txt")

VERSION = "1.0.0"
CLIENT_BANNER = f"SSH-2.0-SSHAudit_{VERSION}\r\n"

# ---------------------------------------------------------------------------
# Weak-algorithm rules (the core knowledge of this tool)
# ---------------------------------------------------------------------------
WEAK_KEX = {
    "diffie-hellman-group1-sha1",          # 1024-bit DH + SHA-1: broken
    "diffie-hellman-group14-sha1",         # SHA-1 based
    "diffie-hellman-group-exchange-sha1",  # SHA-1 based
}
WEAK_HOST_KEYS = {
    "ssh-rsa",   # RSA signatures with SHA-1
    "ssh-dss",   # DSA: 1024-bit, obsolete
}
WEAK_CIPHERS = {
    "3des-cbc", "des-cbc", "blowfish-cbc", "cast128-cbc",
    "arcfour", "arcfour128", "arcfour256",  # RC4: biased keystream
    "none",
}
WEAK_MACS = {
    "hmac-md5", "hmac-md5-96",      # MD5 is collision-broken
    "hmac-sha1", "hmac-sha1-96",    # SHA-1 based, truncated variants worse
    "none",
}


def find_weak(category: str, offered: list[str]) -> tuple[list[str], list[str]]:
    """Return (weak, warnings) for one algorithm category."""
    weak, warnings = [], []
    for algo in offered:
        low = algo.lower()
        if category == "kex" and (low in WEAK_KEX or "sha1" in low or "md5" in low):
            weak.append(algo)
        elif category == "host_key" and low in WEAK_HOST_KEYS:
            weak.append(algo)
        elif category == "cipher":
            if low in WEAK_CIPHERS or "md5" in low or "arcfour" in low:
                weak.append(algo)
            elif low.endswith("-cbc"):
                warnings.append(algo)  # CBC mode: prefer CTR/GCM/ChaCha20
        elif category == "mac" and (low in WEAK_MACS or "md5" in low):
            weak.append(algo)
    return weak, warnings


# ---------------------------------------------------------------------------
# Step 1 - Grab the banner and parse the server's KEXINIT offer
# ---------------------------------------------------------------------------
def _read_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("Server closed the connection early.")
        data += chunk
    return data


def _read_name_list(payload: bytes, offset: int) -> tuple[list[str], int]:
    """Read one SSH name-list (uint32 length + comma-separated names)."""
    (length,) = struct.unpack(">I", payload[offset:offset + 4])
    offset += 4
    raw = payload[offset:offset + length].decode("ascii", "replace")
    return ([n for n in raw.split(",") if n], offset + length)


def grab_banner_and_algorithms(host: str, port: int, timeout: float) -> dict:
    """
    Open a socket, read the SSH banner, then parse the server's first
    binary packet (SSH_MSG_KEXINIT, message 20). That packet lists every
    algorithm the server offers - exactly what an auditor needs, taken
    straight from the handshake instead of guessing from a config file.
    """
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        banner = ""
        buffer = b""
        while not banner.startswith("SSH-"):
            chunk = sock.recv(1024)
            if not chunk:
                raise ConnectionError("No SSH banner received - is this an SSH server?")
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                text = line.decode("ascii", "replace").strip()
                if text.startswith("SSH-"):
                    banner = text
                    break
            if len(buffer) > 8192:
                raise ConnectionError("Banner too long; aborting.")

        sock.sendall(CLIENT_BANNER.encode())

        # Binary packet: uint32 length, byte padding_length, payload, padding.
        # Any bytes already read past the banner line belong to this packet.
        header = buffer
        while len(header) < 4:
            header += sock.recv(4 - len(header))
        (packet_length,) = struct.unpack(">I", header[:4])
        if packet_length > 35000:
            raise ConnectionError(f"Unreasonable packet length: {packet_length}")
        rest = header[4:]
        while len(rest) < packet_length:
            rest += sock.recv(packet_length - len(rest))
        padding_length = rest[0]
        payload = rest[1:packet_length - padding_length]

    if not payload or payload[0] != 20:  # 20 = SSH_MSG_KEXINIT
        raise ConnectionError("First packet was not KEXINIT; cannot list algorithms.")

    offset = 1 + 16  # message byte + 16-byte cookie
    lists = []
    for _ in range(10):  # kex, host key, cipher c2s/s2c, mac c2s/s2c, comp x2, lang x2
        names, offset = _read_name_list(payload, offset)
        lists.append(names)

    return {
        "banner": banner,
        "algorithms": {
            "kex": lists[0],
            "host_key": lists[1],
            "ciphers": sorted(set(lists[2]) | set(lists[3])),
            "macs": sorted(set(lists[4]) | set(lists[5])),
            "compression": sorted(set(lists[6]) | set(lists[7])),
        },
    }


# ---------------------------------------------------------------------------
# Steps 5 + stretch - Authentication methods, root login, host key (paramiko)
# ---------------------------------------------------------------------------
def probe_auth(transport: "paramiko.Transport", username: str) -> dict:
    """
    Ask the server which auth methods it allows for `username` using
    SSH "none" authentication. No password is ever sent.
    """
    try:
        transport.auth_none(username)
        # None-auth succeeded: the server needs NO credentials at all.
        return {"username": username, "allowed": ["none"], "none_auth_accepted": True}
    except paramiko.BadAuthenticationType as exc:
        allowed = [m for m in exc.allowed_types if m]  # drop empty strings
        return {"username": username, "allowed": allowed,
                "none_auth_accepted": False}
    except paramiko.AuthenticationException as exc:
        return {"username": username, "allowed": [], "none_auth_accepted": False,
                "error": str(exc)}
    except Exception as exc:  # connection dropped, etc.
        return {"username": username, "allowed": [], "none_auth_accepted": False,
                "error": f"{type(exc).__name__}: {exc}"}


def _open_transport(host: str, port: int, timeout: float) -> "paramiko.Transport":
    sock = socket.create_connection((host, port), timeout=timeout)
    transport = paramiko.Transport(sock)
    transport.banner_timeout = timeout
    transport.start_client(timeout=timeout)
    return transport


def paramiko_probe(host: str, port: int, timeout: float, username: str) -> dict:
    """
    Use paramiko for the host key and the authentication-method checks.
    A fresh connection is used for the root probe: many servers reject
    changing the username mid-connection.
    """
    result: dict = {"host_key": None, "auth": None, "root_auth": None, "error": None}
    try:
        transport = _open_transport(host, port, timeout)
        try:
            key = transport.get_remote_server_key()
            try:
                bits = key.get_bits()
            except Exception:
                bits = {"ssh-ed25519": 256, "ecdsa-sha2-nistp256": 256,
                        "ecdsa-sha2-nistp384": 384,
                        "ecdsa-sha2-nistp521": 521}.get(key.get_name())
            result["host_key"] = {"type": key.get_name(), "bits": bits,
                                  "fingerprint_sha256": _fingerprint(key)}
            result["auth"] = probe_auth(transport, username)
        finally:
            transport.close()

        if username == "root":
            result["root_auth"] = result["auth"]
        else:
            root_transport = _open_transport(host, port, timeout)
            try:
                result["root_auth"] = probe_auth(root_transport, "root")
            finally:
                root_transport.close()
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def _fingerprint(key: "paramiko.PKey") -> str:
    import base64
    import hashlib
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


# ---------------------------------------------------------------------------
# Build checks with verdicts (PASS / FAIL / WARN) and evidence
# ---------------------------------------------------------------------------
def check(name: str, verdict: str, evidence: str, recommendation: str = "") -> dict:
    return {"name": name, "verdict": verdict, "evidence": evidence,
            "recommendation": recommendation}


def build_checks(data: dict) -> list[dict]:
    checks = []
    banner = data["banner"]
    algos = data["algorithms"]

    if banner.startswith("SSH-1"):
        checks.append(check("SSH protocol version", "FAIL",
                            f"Banner: {banner}",
                            "SSH-1 is obsolete. Use SSH-2 only (Protocol 2)."))
    else:
        checks.append(check("SSH protocol version", "PASS", f"Banner: {banner}"))

    labels = {"kex": "Key exchange algorithms", "host_key": "Host key algorithms",
              "cipher": "Cipher algorithms", "mac": "MAC algorithms"}
    keys = {"kex": "kex", "host_key": "host_key", "cipher": "ciphers", "mac": "macs"}
    advice = {
        "kex": "Remove SHA-1/group1 key exchange; keep curve25519 / group14-sha256 or stronger.",
        "host_key": "Remove ssh-rsa (SHA-1) and ssh-dss; use rsa-sha2-256/512, ECDSA or Ed25519.",
        "cipher": "Remove 3des-cbc, arcfour and CBC ciphers; keep aes*-gcm, aes*-ctr or chacha20-poly1305.",
        "mac": "Remove hmac-md5 / hmac-sha1; keep hmac-sha2-256/512 (prefer -etm variants).",
    }
    for category in ("kex", "host_key", "cipher", "mac"):
        offered = algos[keys[category]]
        weak, warnings = find_weak(category, offered)
        if weak:
            checks.append(check(labels[category], "FAIL",
                                f"Weak offered: {', '.join(weak)} | All offered: {', '.join(offered)}",
                                advice[category]))
        elif warnings:
            checks.append(check(labels[category], "WARN",
                                f"CBC ciphers offered: {', '.join(warnings)} | All offered: {', '.join(offered)}",
                                advice[category]))
        else:
            checks.append(check(labels[category], "PASS",
                                f"Offered: {', '.join(offered) or '(none listed)'}"))

    # Host key strength (stretch feature)
    host_key = data.get("host_key")
    if host_key:
        bits = host_key.get("bits")
        evidence = (f"Type: {host_key['type']}, size: {bits or 'unknown'} bits, "
                    f"fingerprint: {host_key['fingerprint_sha256']}")
        # An RSA host key itself is fine; the weakness is offering the
        # SHA-1 signature algorithm 'ssh-rsa'. Paramiko reports every RSA
        # key's type as 'ssh-rsa', so judge by the offered signature list.
        offered_sigs = algos.get("host_key", [])
        if host_key["type"] == "ssh-dss" or "ssh-rsa" in offered_sigs or "ssh-dss" in offered_sigs:
            checks.append(check("Host key strength", "FAIL",
                                evidence + f" | Signature algorithms offered: {', '.join(offered_sigs)}",
                                "Disable ssh-rsa (SHA-1)/ssh-dss signatures; keep rsa-sha2-256/512 "
                                "or replace with Ed25519."))
        elif bits and bits < 2048 and "rsa" in host_key["type"]:
            checks.append(check("Host key strength", "FAIL", evidence,
                                "RSA host key under 2048 bits. Regenerate at 3072+ bits."))
        else:
            checks.append(check("Host key strength", "PASS", evidence))
    else:
        checks.append(check("Host key strength", "WARN",
                            f"Could not read host key: {data.get('paramiko_error') or 'unknown error'}"))

    # Authentication methods + password authentication
    auth = data.get("auth") or {}
    allowed = auth.get("allowed", [])
    if auth.get("none_auth_accepted"):
        checks.append(check("Authentication methods", "FAIL",
                            f"Server accepted 'none' auth for '{auth.get('username')}' - no credentials needed!",
                            "Disable none/empty-password authentication immediately."))
    elif allowed:
        checks.append(check("Authentication methods", "PASS",
                            f"Allowed for '{auth.get('username')}': {', '.join(allowed)}"))
    else:
        checks.append(check("Authentication methods", "WARN",
                            f"No methods reported ({auth.get('error', 'no detail')}). "
                            "The server may require a specific user or key first."))

    password_on = any(m in allowed for m in ("password", "keyboard-interactive"))
    if auth.get("none_auth_accepted"):
        checks.append(check("Password authentication", "FAIL",
                            "No authentication required at all (none auth accepted).",
                            "Set PasswordAuthentication no and use public keys."))
    elif password_on:
        checks.append(check("Password authentication", "FAIL",
                            f"Password-based login is offered ({', '.join(allowed)}). "
                            "Passwords can be guessed/brute-forced.",
                            "Set 'PasswordAuthentication no' and 'KbdInteractiveAuthentication no'; "
                            "use public-key login."))
    elif allowed:
        checks.append(check("Password authentication", "PASS",
                            f"Only key-based methods offered: {', '.join(allowed)}"))
    else:
        checks.append(check("Password authentication", "WARN",
                            "Could not confirm from the server response; verify sshd_config."))

    # Root login (remote probe: what the server offers for user 'root')
    root = data.get("root_auth") or {}
    root_allowed = root.get("allowed", [])
    note = ("Remote probe only - confirm 'PermitRootLogin' in sshd_config on the server.")
    if root.get("none_auth_accepted"):
        checks.append(check("Root login", "FAIL",
                            "Root accepted 'none' auth - root needs no credentials!", 
                            "Set 'PermitRootLogin no' immediately. " + note))
    elif any(m in root_allowed for m in ("password", "keyboard-interactive")):
        checks.append(check("Root login", "FAIL",
                            f"Root password login is offered ({', '.join(root_allowed)}).",
                            "Set 'PermitRootLogin no' (or prohibit-password) and use a normal "
                            "user + sudo. " + note))
    elif root_allowed:
        checks.append(check("Root login", "WARN",
                            f"Root login offered with: {', '.join(root_allowed)} (key-based only).",
                            "Prefer 'PermitRootLogin no'; if root keys are required, use "
                            "prohibit-password with a restricted key. " + note))
    else:
        checks.append(check("Root login", "PASS",
                            "Server offered no authentication methods for root. " + note))

    return checks


def overall_verdict(checks: list[dict]) -> str:
    verdicts = {c["verdict"] for c in checks}
    if "FAIL" in verdicts:
        return "FAIL - weak settings found, fix the FAIL items above"
    if "WARN" in verdicts:
        return "WARN - no critical weakness, review the WARN items"
    return "PASS - no weak settings found"


# ---------------------------------------------------------------------------
# Audit one host / many hosts, report rendering, re-test comparison
# ---------------------------------------------------------------------------
def audit_host(host: str, port: int, timeout: float, username: str) -> dict:
    handshake = grab_banner_and_algorithms(host, port, timeout)
    probe = paramiko_probe(host, port, timeout, username)
    data = {
        "tool": f"SSHAudit {VERSION}",
        "target": f"{host}:{port}",
        "audited_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "banner": handshake["banner"],
        "algorithms": handshake["algorithms"],
        "host_key": probe["host_key"],
        "auth": probe["auth"],
        "root_auth": probe["root_auth"],
        "paramiko_error": probe["error"],
        "scope": "Lab server owned by the auditor / tested with written permission.",
    }
    data["checks"] = build_checks(data)
    data["overall"] = overall_verdict(data["checks"])
    return data


def render_text(results: list[dict]) -> str:
    lines = ["=" * 72, f"SSHAudit {VERSION} - SSH Server Security Report",
             "Lab-only audit: servers owned by the auditor / written permission.",
             "=" * 72]
    for data in results:
        lines += ["", f"Target      : {data['target']}",
                  f"Audited (UTC): {data['audited_at_utc']}",
                  f"Banner      : {data['banner']}", ""]
        for item in data["checks"]:
            lines.append(f"[{item['verdict']:<4}] {item['name']}")
            lines.append(f"       Evidence: {item['evidence']}")
            if item["recommendation"]:
                lines.append(f"       Fix     : {item['recommendation']}")
        lines += ["", f"OVERALL: {data['overall']}", "-" * 72]
    return "\n".join(lines) + "\n"


def compare_reports(old: list[dict], new: list[dict]) -> str:
    """Re-test mode (stretch): show only what changed since the last audit."""
    lines = ["", "Re-test comparison (changes only)", "-" * 72]
    old_by_target = {r["target"]: r for r in old}
    changed = False
    for current in new:
        previous = old_by_target.get(current["target"])
        if not previous:
            lines.append(f"{current['target']}: new target (no previous report)")
            changed = True
            continue
        old_checks = {c["name"]: c["verdict"] for c in previous["checks"]}
        for item in current["checks"]:
            before = old_checks.get(item["name"], "(not checked)")
            if before != item["verdict"]:
                lines.append(f"{current['target']} | {item['name']}: {before} -> {item['verdict']}")
                changed = True
        if previous["overall"] != current["overall"]:
            lines.append(f"{current['target']} | OVERALL: {previous['overall']} -> {current['overall']}")
            changed = True
    if not changed:
        lines.append("No verdict changes since the previous report.")
    return "\n".join(lines) + "\n"


def is_private_or_loopback(host: str) -> bool:
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        return False
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not (ip.is_private or ip.is_loopback or ip.is_link_local):
            return False
    return bool(addresses)


def read_hosts_file(path: str, default_port: int) -> list[tuple[str, int]]:
    hosts = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if ":" in line and not line.startswith("["):
                host, _, port = line.rpartition(":")
                hosts.append((host.strip(), int(port)))
            else:
                hosts.append((line, default_port))
    return hosts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SSHAudit - audit YOUR OWN lab SSH server for weak settings.")
    parser.add_argument("host", nargs="?", help="Lab SSH server hostname or IP")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default 22)")
    parser.add_argument("--username", default="audit",
                        help="User to ask auth methods for (default: audit; no password is sent)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Timeout seconds (default 5)")
    parser.add_argument("--output", help="Save the text report to this file")
    parser.add_argument("--json", dest="json_output", help="Also save a JSON report to this file")
    parser.add_argument("--hosts-file", help="File with one lab host[:port] per line (combined report)")
    parser.add_argument("--compare", help="Previous JSON report; show only verdict changes (re-test)")
    parser.add_argument("--i-own-this-server", action="store_true",
                        help="Confirm written permission for a non-private (public) target")
    args = parser.parse_args(argv)

    if args.hosts_file:
        targets = read_hosts_file(args.hosts_file, args.port)
    elif args.host:
        targets = [(args.host, args.port)]
    else:
        parser.error("Give a host or --hosts-file.")

    results, errors = [], []
    for host, port in targets:
        if not is_private_or_loopback(host) and not args.i_own_this_server:
            errors.append(f"{host}:{port}: refused - not a private/lab address. "
                          "Only audit servers you own; pass --i-own-this-server "
                          "only with written permission.")
            continue
        try:
            results.append(audit_host(host, port, args.timeout, args.username))
        except Exception as exc:
            errors.append(f"{host}:{port}: {type(exc).__name__}: {exc}")

    report = render_text(results) if results else ""
    if args.compare and results:
        with open(args.compare, encoding="utf-8") as handle:
            old = json.load(handle)
        report += compare_reports(old if isinstance(old, list) else [old], results)
    if errors:
        report += "\nErrors\n" + "-" * 72 + "\n" + "\n".join(errors) + "\n"

    print(report, end="")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report)
        print(f"Report saved to {args.output}")
    if args.json_output and results:
        with open(args.json_output, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2)
        print(f"JSON report saved to {args.json_output}")

    if errors and not results:
        return 2
    if any(r["overall"].startswith("FAIL") for r in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
