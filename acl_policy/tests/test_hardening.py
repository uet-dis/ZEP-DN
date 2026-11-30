"""
Unit tests for small hardening fixes:
  * get-schema identifier must be a YANG module name (no path traversal, CWE-22)
  * NETCONF error messages are XML-escaped
  * SECURITY_BYPASS is announced loudly at start-up and audited
Run from the acl_policy root:  python3 -m unittest discover -s tests -v
"""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netconf import netconf_session as ns  # noqa: E402
from sam import session_context as sc  # noqa: E402


class FakeAudit:
    def __init__(self):
        self.records = []

    def log(self, *a, **kw):
        self.records.append((a, kw))


def session():
    s = ns.NetconfSession.__new__(ns.NetconfSession)
    s.client_addr = ("test", 0)
    return s


class GetSchemaIdentifier(unittest.TestCase):
    VALID = ["openconfig-acl", "ietf-inet-types@2013-07-15", "a.b-c_d", "_x"]
    INVALID = ["../../etc/passwd", "/etc/hostname", "openconfig-acl/../x", "..", ".hidden", "", None,
               "a" * 200, "x\x00y", "C:\\x", "openconfig-acl@2023", "urn:ietf:params:xml:ns:x", "a b"]

    def test_names(self):
        for n in self.VALID:
            self.assertTrue(ns.is_valid_module_name(n), n)
        for n in self.INVALID:
            self.assertFalse(ns.is_valid_module_name(n), repr(n))

    def test_traversal_rejected_with_invalid_value(self):
        outside = tempfile.mkdtemp(prefix="yang-outside-")
        with open(os.path.join(outside, "secret.yang"), "w") as f:
            f.write("module secret { }")
        rel = os.path.relpath(os.path.join(outside, "secret"), os.path.join(ROOT, "yang"))
        audit = FakeAudit()
        with mock.patch.object(ns, "get_tamper_logger", return_value=audit), redirect_stdout(io.StringIO()):
            for ident in (rel, os.path.join(outside, "secret"), "../app"):
                reply = session()._build_schema_response("7", ident)
                self.assertIn("<error-tag>invalid-value</error-tag>", reply, ident)
                self.assertNotIn("module secret", reply)
        self.assertEqual(len(audit.records), 3)

    def test_valid_module_served(self):
        with redirect_stdout(io.StringIO()):
            reply = session()._build_schema_response("8", "openconfig-acl")
        self.assertIn("module openconfig-acl", reply)
        self.assertNotIn("rpc-error", reply)

    def test_loader_refuses_invalid_name(self):
        with self.assertRaises(ValueError), redirect_stdout(io.StringIO()):
            session()._load_yang_file("../x")


class ErrorEscaping(unittest.TestCase):
    def test_error_message_is_escaped(self):
        reply = session()._build_error_reply("1", "application", "invalid-value", "<x>&</x>")
        self.assertIn("&lt;x&gt;&amp;&lt;/x&gt;", reply)
        self.assertNotIn("<x>", reply)


class ListenAddress(unittest.TestCase):
    """Behind the overlay the PEP listens on loopback only, so a client needs the overlay identity AND a PEP certificate."""

    def test_server_binds_configured_address(self):
        import socket
        from netconf.netconfserver import NetconfTLSServer
        srv = NetconfTLSServer(listen_port=0, listen_host="127.0.0.1")
        self.assertEqual(srv.listen_host, "127.0.0.1")
        with socket.socket() as probe:          # loopback is bindable; the server would refuse remote clients
            probe.bind((srv.listen_host, 0))

    def test_role_api_bind_is_configurable(self):
        import inspect
        from sam.role_api import create_role_api
        self.assertEqual(inspect.signature(create_role_api).parameters["bind"].default, "0.0.0.0")
        with open(os.path.join(ROOT, "app.py")) as f:
            src = f.read()
        self.assertIn("bind=args.api_listen", src)
        self.assertIn("ROLE_API_LISTEN", src)

    def test_default_is_backward_compatible(self):
        from netconf.netconfserver import NetconfTLSServer
        self.assertEqual(NetconfTLSServer(listen_port=0).listen_host, "0.0.0.0")


class SecurityBypassWarning(unittest.TestCase):
    def test_no_warning_when_off(self):
        with mock.patch.dict(os.environ, {"SECURITY_BYPASS": ""}), redirect_stdout(io.StringIO()) as out:
            self.assertFalse(sc.warn_if_security_bypassed(FakeAudit()))
        self.assertEqual(out.getvalue(), "")

    def test_warning_and_audit_when_on(self):
        audit = FakeAudit()
        with mock.patch.dict(os.environ, {"SECURITY_BYPASS": "1"}), redirect_stdout(io.StringIO()) as out:
            self.assertTrue(sc.warn_if_security_bypassed(audit))
        self.assertIn("WARNING: SECURITY_BYPASS is enabled", out.getvalue())
        self.assertEqual(audit.records[0][1].get("severity"), "critical")


if __name__ == "__main__":
    unittest.main()
