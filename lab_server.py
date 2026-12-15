#!/usr/bin/env python3
"""
Local lab SSH server for testing SSHAudit - binds to 127.0.0.1 ONLY.

This is NOT a real SSH server for production use. It exists so the
auditor can be tested end-to-end on your own machine with planted
settings, exactly as the project brief requires:

  # Weak demo server: password auth on, root password login offered
  python3 lab_server.py --port 2222 --auth password,publickey --root-auth password,publickey

  # Hardened demo server: key-only, root not offered
  python3 lab_server.py --port 2223 --auth publickey --root-auth none

Then audit it:
  python3 ssh_audit.py 127.0.0.1 --port 2222 --output report.txt
Stop it with Ctrl+C. It never accepts real logins for a shell.
"""

from __future__ import annotations

import argparse
import socket
import threading

import paramiko


class LabServer(paramiko.ServerInterface):
    def __init__(self, auth: str, root_auth: str):
        self.auth = auth
        self.root_auth = root_auth

    def get_allowed_auths(self, username: str) -> str:
        allowed = self.root_auth if username == "root" else self.auth
        return "" if allowed == "none" else allowed

    def check_auth_none(self, username: str) -> int:
        # Always fail none-auth so paramiko reports the allowed methods.
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username: str, password: str) -> int:
        return paramiko.AUTH_FAILED  # demo server: no real logins

    def check_auth_publickey(self, username: str, key) -> int:
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


def handle_client(client: socket.socket, host_key, auth: str, root_auth: str,
                  weak: bool) -> None:
    transport = paramiko.Transport(client)
    try:
        options = transport.get_security_options()
        if weak:
            # Plant weak offers so the auditor must flag them (lab demo only).
            # Note: modern paramiko cannot offer arcfour/group1-sha1; those
            # rules are covered by the unit tests and by OpenSSH lab VMs.
            options.ciphers = ("aes256-ctr", "3des-cbc")
            options.digests = ("hmac-sha2-256", "hmac-md5", "hmac-sha1")
        else:
            # Hardened profile: strong algorithms only.
            options.kex = ("curve25519-sha256@libssh.org",
                           "diffie-hellman-group14-sha256")
            options.key_types = ("rsa-sha2-512", "rsa-sha2-256")
            options.ciphers = ("aes256-gcm@openssh.com", "aes128-gcm@openssh.com",
                               "aes256-ctr")
            options.digests = ("hmac-sha2-256-etm@openssh.com",
                               "hmac-sha2-512-etm@openssh.com")
        transport.add_server_key(host_key)
        transport.start_server(server=LabServer(auth, root_auth))
        transport.join(timeout=30)
    except Exception:
        pass
    finally:
        transport.close()
        client.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="SSHAudit local lab server (127.0.0.1 only)")
    parser.add_argument("--port", type=int, default=2222)
    parser.add_argument("--auth", default="password,publickey",
                        help="Methods offered to normal users, or 'none'")
    parser.add_argument("--root-auth", default="password,publickey",
                        help="Methods offered to root, or 'none'")
    parser.add_argument("--weak", action="store_true",
                        help="Also offer weak ciphers/MACs (3des-cbc, hmac-md5, hmac-sha1)")
    parser.add_argument("--host-key-bits", type=int, default=3072)
    args = parser.parse_args()

    host_key = paramiko.RSAKey.generate(args.host_key_bits)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", args.port))  # loopback only - never exposed
    server.listen(5)
    print(f"Lab SSH server on 127.0.0.1:{args.port} "
          f"(auth={args.auth}, root-auth={args.root_auth}, weak={args.weak})")
    print("Ctrl+C to stop.")
    try:
        while True:
            client, _ = server.accept()
            threading.Thread(target=handle_client,
                             args=(client, host_key, args.auth, args.root_auth, args.weak),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
