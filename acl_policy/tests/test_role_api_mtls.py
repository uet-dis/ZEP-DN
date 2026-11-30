"""
Tests for the Role API access control (CWE-306 / CWE-862 / CWE-319 fix): mTLS + role from certificate OU.
Run from the acl_policy root:  python3 -m unittest discover -s tests -v
A throw-away PKI is generated with the openssl CLI in a temp dir (never the lab CA).
"""
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sam import role_api  # noqa: E402
from sam.role_api import api_authorize, api_role_from_cert  # noqa: E402
from sam.role_policy import OnapRole, RolePolicyEngine  # noqa: E402


def subj(*pairs):
    return {"subject": tuple(((k, v),) for k, v in pairs)}


class PureDecisions(unittest.TestCase):
    def test_role_from_cert(self):
        self.assertIs(api_role_from_cert(subj(("commonName", "a"), ("organizationalUnitName", "SDNC"))), OnapRole.ADMIN)
        self.assertIs(api_role_from_cert(subj(("organizationalUnitName", "internal"))), OnapRole.ADMIN)
        self.assertIs(api_role_from_cert(subj(("organizationalUnitName", "aws"))), OnapRole.OPERATOR)
        self.assertIsNone(api_role_from_cert(subj(("organizationalUnitName", "evil"))))
        self.assertIsNone(api_role_from_cert(subj(("commonName", "no-ou"))))
        self.assertIsNone(api_role_from_cert(None))
        # two OUs -> rejected (no "last OU wins")
        self.assertIsNone(api_role_from_cert(subj(("organizationalUnitName", "aws"), ("organizationalUnitName", "sdnc"))))

    def test_bypass_flag_ignored(self):
        os.environ["SECURITY_BYPASS"] = "1"
        try:
            self.assertIsNone(api_role_from_cert(None))
        finally:
            os.environ.pop("SECURITY_BYPASS", None)

    def test_method_matrix(self):
        for m in ("GET", "OPTIONS", "POST", "PUT", "DELETE"):
            self.assertTrue(api_authorize(m, OnapRole.ADMIN))
            self.assertFalse(api_authorize(m, None))
        self.assertTrue(api_authorize("GET", OnapRole.OPERATOR))
        for m in ("POST", "PUT", "DELETE"):
            self.assertFalse(api_authorize(m, OnapRole.OPERATOR))


class FakeAudit:
    def __init__(self):
        self.denied, self.writes = [], []

    def log_access_denied(self, **kw):
        self.denied.append(kw)

    def log(self, **kw):
        self.writes.append(kw)


def _run(*cmd, cwd):
    subprocess.run(cmd, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class MTLSServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl CLI not available")
        cls.d = d = tempfile.mkdtemp(prefix="roleapi-pki-")
        _run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt",
             "-days", "1", "-subj", "/CN=Test-CA/O=T/OU=Network", cwd=d)
        _run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "rogue.key", "-out", "rogue.crt",
             "-days", "1", "-subj", "/CN=Rogue-CA/O=T/OU=Network", cwd=d)
        with open(os.path.join(d, "san.ext"), "w") as f:
            f.write("subjectAltName=IP:127.0.0.1,DNS:localhost\n")

        def issue(name, subject, ca="ca", ext=None):
            _run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr",
                 "-subj", subject, cwd=d)
            cmd = ["openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key",
                   "-CAcreateserial", "-out", f"{name}.crt", "-days", "1"]
            if ext:
                cmd += ["-extfile", ext]
            _run(*cmd, cwd=d)

        issue("server", "/CN=localhost/O=T/OU=NETCONF", ext="san.ext")
        issue("admin", "/CN=sdnc.test/O=T/OU=SDNC")
        issue("operator", "/CN=op.test/O=T/OU=aws")
        issue("untrusted", "/CN=x.test/O=T/OU=evil")
        issue("multiou", "/CN=m.test/O=T/OU=aws/OU=sdnc")
        issue("rogueadmin", "/CN=sdnc.test/O=T/OU=SDNC", ca="rogue")

        cls.audit = FakeAudit()
        role_api.get_tamper_logger = lambda: cls.audit
        cls.port = _free_port()
        cls.engine = RolePolicyEngine(cert_base_dir=d)
        cls.server = role_api.RoleAPIServer(port=cls.port, policy_engine=cls.engine, bind="127.0.0.1",
                                            cert_file=f"{d}/server.crt", key_file=f"{d}/server.key",
                                            ca_file=f"{d}/ca.crt")
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        shutil.rmtree(cls.d, ignore_errors=True)

    def req(self, method, path, client=None, body=None):
        ctx = ssl.create_default_context(cafile=f"{self.d}/ca.crt")
        ctx.check_hostname = False
        if client:
            ctx.load_cert_chain(f"{self.d}/{client}.crt", f"{self.d}/{client}.key")
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=10)
        c.request(method, path, body=json.dumps(body) if body is not None else None,
                  headers={"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data

    def default_role_of(self, onap):
        return self.engine.get_default_role(OnapRole(onap)).value

    # --- authentication (CWE-306) ---
    def test_no_client_cert_rejected(self):
        with self.assertRaises(Exception):
            self.req("GET", "/policy")

    def test_rogue_ca_rejected(self):
        with self.assertRaises(Exception):
            self.req("POST", "/policy/operator", "rogueadmin", {"default_sonic_role": "admin"})

    def test_plain_http_rejected(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        with self.assertRaises(Exception):
            c.request("GET", "/policy")
            c.getresponse().read()

    # --- authorization (CWE-862) ---
    def test_untrusted_and_multi_ou_forbidden(self):
        for client in ("untrusted", "multiou"):
            self.assertEqual(self.req("GET", "/policy", client)[0], 403)
            self.assertEqual(self.req("POST", "/policy/operator", client, {"default_sonic_role": "admin"})[0], 403)

    def test_operator_read_only(self):
        self.assertEqual(self.req("GET", "/policy", "operator")[0], 200)
        before = self.default_role_of("operator")
        status, _ = self.req("POST", "/policy/operator", "operator",
                             {"allowed_sonic_roles": ["admin", "operator"], "default_sonic_role": "admin"})
        self.assertEqual(status, 403)
        self.assertEqual(self.default_role_of("operator"), before)       # escalation did not happen

    def test_admin_can_change_and_is_audited(self):
        writes_before = len(self.audit.writes)
        self.assertEqual(self.req("POST", "/policy/admin", "admin", {"default_sonic_role": "operator"})[0], 200)
        self.assertEqual(self.default_role_of("admin"), "operator")
        self.assertEqual(self.req("POST", "/policy/reset", "admin")[0], 200)
        self.assertEqual(self.default_role_of("admin"), "admin")
        self.assertGreaterEqual(len(self.audit.writes) - writes_before, 2)

    def test_denies_are_audited(self):
        n = len(self.audit.denied)
        self.req("POST", "/policy/reset", "operator")
        self.assertEqual(len(self.audit.denied), n + 1)
        self.assertEqual(self.audit.denied[-1]["user_identity"]["ou"], "aws")


if __name__ == "__main__":
    unittest.main()
