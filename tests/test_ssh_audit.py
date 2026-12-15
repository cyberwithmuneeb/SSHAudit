"""Unit tests for SSHAudit's weak-algorithm rules and verdict logic.

Run:  python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ssh_audit as audit  # noqa: E402


class WeakAlgorithmTests(unittest.TestCase):
    def test_weak_kex_flagged(self):
        weak, _ = audit.find_weak("kex", ["curve25519-sha256",
                                          "diffie-hellman-group1-sha1"])
        self.assertEqual(weak, ["diffie-hellman-group1-sha1"])

    def test_weak_ciphers_flagged(self):
        weak, warnings = audit.find_weak(
            "cipher", ["aes256-gcm@openssh.com", "3des-cbc", "arcfour", "aes128-cbc"])
        self.assertEqual(sorted(weak), ["3des-cbc", "arcfour"])
        self.assertEqual(warnings, ["aes128-cbc"])

    def test_weak_mac_and_host_key_flagged(self):
        self.assertEqual(audit.find_weak("mac", ["hmac-md5", "hmac-sha2-256"])[0],
                         ["hmac-md5"])
        self.assertEqual(audit.find_weak("host_key", ["ssh-rsa", "ssh-ed25519"])[0],
                         ["ssh-rsa"])

    def test_clean_lists_pass(self):
        for category, offered in [
            ("kex", ["curve25519-sha256", "diffie-hellman-group14-sha256"]),
            ("cipher", ["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"]),
            ("mac", ["hmac-sha2-256-etm@openssh.com"]),
            ("host_key", ["ssh-ed25519", "rsa-sha2-512"]),
        ]:
            self.assertEqual(audit.find_weak(category, offered), ([], []))


def fake_data(password_on=True, root_password=True):
    return {
        "banner": "SSH-2.0-OpenSSH_9.6",
        "algorithms": {
            "kex": ["curve25519-sha256", "diffie-hellman-group1-sha1"],
            "host_key": ["ssh-ed25519", "rsa-sha2-512"],
            "ciphers": ["aes256-gcm@openssh.com", "3des-cbc"],
            "macs": ["hmac-sha2-256", "hmac-md5"],
            "compression": ["none"],
        },
        "host_key": {"type": "ssh-ed25519", "bits": 256,
                     "fingerprint_sha256": "SHA256:test"},
        "auth": {"username": "audit", "none_auth_accepted": False,
                 "allowed": ["password", "publickey"] if password_on else ["publickey"]},
        "root_auth": {"username": "root", "none_auth_accepted": False,
                      "allowed": ["password", "publickey"] if root_password else []},
        "paramiko_error": None,
    }


class VerdictTests(unittest.TestCase):
    def verdicts(self, data):
        return {c["name"]: c["verdict"] for c in audit.build_checks(data)}

    def test_planted_weaknesses_fail(self):
        v = self.verdicts(fake_data())
        self.assertEqual(v["Key exchange algorithms"], "FAIL")
        self.assertEqual(v["Cipher algorithms"], "FAIL")
        self.assertEqual(v["MAC algorithms"], "FAIL")
        self.assertEqual(v["Password authentication"], "FAIL")
        self.assertEqual(v["Root login"], "FAIL")
        self.assertTrue(audit.overall_verdict(audit.build_checks(fake_data()))
                        .startswith("FAIL"))

    def test_hardened_auth_passes(self):
        v = self.verdicts(fake_data(password_on=False, root_password=False))
        self.assertEqual(v["Password authentication"], "PASS")
        self.assertEqual(v["Root login"], "PASS")


if __name__ == "__main__":
    unittest.main()
