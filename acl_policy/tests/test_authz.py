"""
Unit tests for the PEP authorization (sam/authz.py) and its use in NetconfSession.handle_rpc.
Run from the acl_policy root:  python3 -m unittest discover -s tests -v
No network, no gNMI: the adapter and audit logger are replaced by fakes.
"""
import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.pop("SECURITY_BYPASS", None)

from sam.authz import AuthzPolicy, RpcParseError, parse_rpc  # noqa: E402

NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
ACL = "http://openconfig.net/yang/acl"
IFS = "http://openconfig.net/yang/interfaces"
NS_MAP = {ACL: "openconfig-acl", IFS: "openconfig-interfaces"}
POLICY = AuthzPolicy.load()


def rpc(body, mid="101"):
    return f'<rpc xmlns="{NC}" message-id="{mid}">{body}</rpc>'


GET_CONFIG_ACL = rpc(f'<get-config><source><running/></source><filter type="subtree"><acl xmlns="{ACL}"/></filter></get-config>')
GET_ALL = rpc('<get/>')
GET_SCHEMA = rpc('<get-schema xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"><identifier>openconfig-acl</identifier></get-schema>')
EDIT_ACL = rpc(f'<edit-config><target><running/></target><config><acl xmlns="{ACL}"><acl-sets/></acl></config></edit-config>')
EDIT_ACL_NESTED_DELETE = rpc(
    f'<edit-config><target><running/></target><default-operation>none</default-operation><config>'
    f'<acl xmlns="{ACL}"><acl-sets><acl-set xmlns:nc="{NC}" nc:operation="delete"><name>X</name></acl-set></acl-sets></acl>'
    f'</config></edit-config>')
EDIT_IFS = rpc(f'<edit-config><target><running/></target><config><interfaces xmlns="{IFS}"/></config></edit-config>')
EDIT_STARTUP = rpc(f'<edit-config><target><startup/></target><config><acl xmlns="{ACL}"/></config></edit-config>')
EDIT_CANDIDATE = rpc(f'<edit-config><target><candidate/></target><config><acl xmlns="{ACL}"><acl-sets/></acl></config></edit-config>')
LOCK_RUNNING = rpc('<lock><target><running/></target></lock>')
UNLOCK_RUNNING = rpc('<unlock><target><running/></target></unlock>')
EDIT_BAD_OP = rpc(f'<edit-config><target><running/></target><config><acl xmlns="{ACL}" xmlns:nc="{NC}" nc:operation="destroy"/></config></edit-config>')
EDIT_UNKNOWN_NS = rpc('<edit-config><target><running/></target><config><x xmlns="urn:example:other"/></config></edit-config>')


class DecisionMatrix(unittest.TestCase):
    def d(self, role, xml):
        return POLICY.decide(role, parse_rpc(xml), NS_MAP)

    def assertDecision(self, role, xml, permit, tag=None, rpc_name=None):
        dec = self.d(role, xml)
        self.assertEqual(dec.permit, permit, dec.reason)
        if tag:
            self.assertEqual(dec.error_tag, tag, dec.reason)
        if rpc_name:
            self.assertEqual(dec.rpc, rpc_name)
        return dec

    # reads
    def test_reads_allowed_for_both_roles(self):
        for role in ("admin", "operator"):
            self.assertDecision(role, GET_CONFIG_ACL, True)
            self.assertDecision(role, GET_ALL, True)
            self.assertDecision(role, GET_SCHEMA, True)

    # writes
    def test_admin_may_write_acl(self):
        dec = self.assertDecision("admin", EDIT_ACL, True)
        self.assertEqual(dec.paths, ["openconfig-acl:acl"])
        self.assertEqual(dec.ops, {"create", "update"})

    def test_operator_may_not_write(self):
        self.assertDecision("operator", EDIT_ACL, False, "access-denied")
        self.assertDecision("operator", EDIT_ACL_NESTED_DELETE, False, "access-denied")

    def test_nested_delete_is_seen(self):
        dec = self.assertDecision("admin", EDIT_ACL_NESTED_DELETE, True)
        self.assertEqual(dec.ops, {"delete"})

    def test_admin_write_outside_acl_denied(self):
        self.assertDecision("admin", EDIT_IFS, False, "access-denied")

    def test_unknown_module_denied(self):
        self.assertDecision("admin", EDIT_UNKNOWN_NS, False, "access-denied")

    def test_unsupported_datastores_rejected(self):
        # running is the only datastore (no :candidate / :startup capability)
        self.assertDecision("admin", EDIT_STARTUP, False, "operation-not-supported")
        self.assertDecision("admin", EDIT_CANDIDATE, False, "operation-not-supported")
        for store in ("candidate", "startup"):
            for op in ("lock", "unlock"):
                self.assertDecision("admin", rpc(f"<{op}><target><{store}/></target></{op}>"), False,
                                    "operation-not-supported")
        self.assertDecision("admin", rpc("<lock/>"), False, "operation-not-supported")
        self.assertDecision("operator", EDIT_CANDIDATE, False, "access-denied")   # role check first

    def test_admin_may_lock_running(self):
        self.assertDecision("admin", LOCK_RUNNING, True, rpc_name="lock")
        self.assertDecision("admin", UNLOCK_RUNNING, True, rpc_name="unlock")

    def test_candidate_and_validate_rpcs_not_supported(self):
        # no :candidate, :confirmed-commit or :validate capability -> never acknowledged, for any role
        for role in ("admin", "operator"):
            for body in ("<commit/>", "<discard-changes/>", "<cancel-commit/>",
                         "<validate><source><running/></source></validate>"):
                self.assertDecision(role, rpc(body), False, "operation-not-supported")

    def test_unknown_edit_operation_is_malformed(self):
        self.assertDecision("admin", EDIT_BAD_OP, False, "malformed-message")

    # rpc allow-list / default deny
    def test_known_but_not_permitted_rpcs(self):
        for body in ("<copy-config><target><running/></target><source><startup/></source></copy-config>",
                     "<delete-config><target><startup/></target></delete-config>",
                     "<kill-session><session-id>7</session-id></kill-session>"):
            self.assertDecision("admin", rpc(body), False, "access-denied")

    def test_operator_cannot_lock(self):
        for body in ("<lock><target><running/></target></lock>", "<unlock><target><running/></target></unlock>"):
            self.assertDecision("operator", rpc(body), False, "access-denied")

    def test_unknown_rpc_not_supported(self):
        self.assertDecision("admin", rpc('<reboot xmlns="urn:example:vendor"/>'), False, "operation-not-supported")

    def test_namespace_confusion(self):
        # right local-name, foreign namespace -> not treated as edit-config
        self.assertDecision("admin", rpc('<edit-config xmlns="urn:example:evil"/>'), False, "operation-not-supported")

    def test_only_direct_child_counts(self):
        # close-session carrying a nested edit-config: decision is about close-session only
        xml = rpc(f'<close-session><edit-config><target><running/></target><config><acl xmlns="{ACL}"/></config></edit-config></close-session>')
        self.assertDecision("operator", xml, True, rpc_name="close-session")

    def test_structure_errors(self):
        self.assertDecision("admin", rpc("<get/><get-config/>"), False, "malformed-message")
        self.assertDecision("admin", f'<hello xmlns="{NC}"/>', False, "malformed-message")

    def test_unknown_or_missing_role(self):
        for role in (None, "", "guest"):
            self.assertDecision(role, GET_ALL, False, "access-denied")

    def test_policy_must_be_default_deny(self):
        with self.assertRaises(ValueError):
            AuthzPolicy({"default": "permit", "roles": {}})


class HardenedParser(unittest.TestCase):
    def test_xxe_rejected(self):
        xxe = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + rpc("<get/>")
        with self.assertRaises(RpcParseError):
            parse_rpc(xxe)

    def test_entity_expansion_rejected(self):
        bomb = '<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>' + rpc("<get/>")
        with self.assertRaises(RpcParseError):
            parse_rpc(bomb)

    def test_malformed_rejected(self):
        with self.assertRaises(RpcParseError):
            parse_rpc("<rpc><get></rpc>")

    def test_oversized_rejected(self):
        with self.assertRaises(RpcParseError):
            parse_rpc(rpc("<get/>" + " " * (5 * 1024 * 1024)))


# ---------------------------------------------------------------- session level (fakes)
class FakeSocket:
    def __init__(self):
        self.sent = b""

    def sendall(self, data):
        self.sent += data if isinstance(data, bytes) else data.encode()

    def send(self, data):
        self.sendall(data)
        return len(data)


class FakeAdapter:
    def __init__(self):
        self.calls = []

    def handle_get_config(self, root):
        self.calls.append("get-config")
        return "<data/>"

    def handle_get(self, root):
        self.calls.append("get")
        return "<data/>"

    def handle_edit_config(self, root):
        self.calls.append("edit-config")
        return f'<rpc-reply xmlns="{NC}" message-id="1"><ok/></rpc-reply>'

    def _get_user_identity(self):
        return {"cn": "test"}


class FakeAudit:
    def __init__(self):
        self.denied = []
        self.rejected = []
        self.ok = True

    def log_access_denied(self, **kw):
        self.denied.append(kw)

    def log(self, **kw):
        self.rejected.append(kw)

    def available(self):
        return self.ok


class SessionEnforcement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # avoid importing the real gNMI stack: stub the adapter module before netconf_session loads it
        stub = types.ModuleType("netconf_gnmi_adapter")
        stub.NetconfGnmiAdapter = object
        sys.modules.setdefault("netconf_gnmi_adapter", stub)
        from netconf import netconf_session
        from sam.role_policy import SonicRole
        cls.mod, cls.SonicRole = netconf_session, SonicRole

    def setUp(self):
        self.mod.NetconfSession._datastore_locks.clear()
        self.audit = FakeAudit()
        self.mod.get_tamper_logger = lambda: self.audit

    def tearDown(self):
        self.mod.NetconfSession._datastore_locks.clear()
        os.environ.pop("SECURITY_BYPASS", None)

    def session(self, role):
        ctx = types.SimpleNamespace(sonic_role=self.SonicRole(role), client_addr=("127.0.0.1", 1), client_cn="t")
        return self.mod.NetconfSession(FakeSocket(), FakeAdapter(), ("127.0.0.1", 1), session_context=ctx)

    @staticmethod
    def reply(s, xml):
        s.socket.sent = b""
        s.handle_rpc(xml)
        return s.socket.sent

    def test_operator_edit_never_reaches_adapter(self):
        s = self.session("operator")
        s.handle_rpc(EDIT_ACL)
        self.assertNotIn("edit-config", s.adapter.calls)
        self.assertIn(b"access-denied", s.socket.sent)
        self.assertEqual(len(self.audit.denied), 1)

    def test_admin_edit_reaches_adapter(self):
        s = self.session("admin")
        s.handle_rpc(EDIT_ACL)
        self.assertEqual(s.adapter.calls, ["edit-config"])

    def test_permitted_request_refused_when_audit_unavailable(self):
        s = self.session("admin")
        self.audit.ok = False                       # fail-closed audit trail
        s.handle_rpc(EDIT_ACL)
        self.assertEqual(s.adapter.calls, [])
        self.assertIn(b"operation-failed", s.socket.sent)

    def test_nested_edit_inside_allowed_rpc_not_executed(self):
        s = self.session("operator")
        s.handle_rpc(rpc(f'<close-session><edit-config><target><running/></target><config><acl xmlns="{ACL}"/></config></edit-config></close-session>'))
        self.assertNotIn("edit-config", s.adapter.calls)

    def test_unknown_rpc_not_acknowledged(self):
        s = self.session("admin")
        s.handle_rpc(rpc('<reboot xmlns="urn:example:vendor"/>'))
        self.assertIn(b"operation-not-supported", s.socket.sent)
        self.assertNotIn(b"<ok/>", s.socket.sent)

    def test_hello_advertises_only_implemented_capabilities(self):
        hello = self.session("admin")._generate_hello_message()
        self.assertIn("capability:writable-running:1.0", hello)
        for cap in ("candidate", "confirmed-commit", "capability:validate", "capability:startup",
                    "capability:notification", "capability:interleave", "capability:with-defaults"):
            self.assertNotIn(cap, hello)

    def test_candidate_rpcs_never_acknowledged(self):
        s = self.session("admin")
        for body in ("<commit/>", "<discard-changes/>", "<validate><source><running/></source></validate>"):
            out = self.reply(s, rpc(body))
            self.assertIn(b"operation-not-supported", out)
            self.assertNotIn(b"<ok/>", out)
        out = self.reply(s, EDIT_CANDIDATE)
        self.assertIn(b"operation-not-supported", out)
        self.assertEqual(s.adapter.calls, [])

    def test_lock_ownership(self):
        a, b = self.session("admin"), self.session("admin")
        self.assertIn(b"<ok/>", self.reply(a, LOCK_RUNNING))
        out = self.reply(b, LOCK_RUNNING)                       # held by another session
        self.assertIn(b"lock-denied", out)
        self.assertIn(f"<session-id>{a.session_id}</session-id>".encode(), out)
        self.assertIn(b"lock-denied", self.reply(a, LOCK_RUNNING))   # never granted twice
        out = self.reply(b, EDIT_ACL)                           # other session may not modify running
        self.assertIn(b"in-use", out)
        self.assertEqual(b.adapter.calls, [])
        self.reply(a, EDIT_ACL)                                 # the holder may
        self.assertEqual(a.adapter.calls, ["edit-config"])
        self.assertIn(b"operation-failed", self.reply(b, UNLOCK_RUNNING))   # not the holder
        self.assertIn(b"<ok/>", self.reply(a, UNLOCK_RUNNING))
        self.assertIn(b"operation-failed", self.reply(a, UNLOCK_RUNNING))   # no longer active
        self.assertIn(b"<ok/>", self.reply(b, LOCK_RUNNING))
        self.assertEqual(len(self.audit.rejected), 5)           # every rejection is audited

    def test_session_end_releases_lock(self):
        a, b = self.session("admin"), self.session("admin")
        self.reply(a, LOCK_RUNNING)
        a.release_locks()                                       # run() calls this when the session ends
        self.assertIn(b"<ok/>", self.reply(b, LOCK_RUNNING))

    def test_connection_loss_releases_lock(self):
        a, b = self.session("admin"), self.session("admin")
        self.reply(a, LOCK_RUNNING)

        def drop(*_):
            raise ConnectionResetError()
        a.socket.recv = a.socket.read = drop                    # peer gone: run() ends via its finally
        a.socket.shutdown = a.socket.close = a.socket.settimeout = lambda *x: None
        a.run()
        self.assertIn(b"<ok/>", self.reply(b, LOCK_RUNNING))

    def test_bypass_mode_keeps_protocol_checks(self):
        os.environ["SECURITY_BYPASS"] = "1"
        s = self.session("operator")
        out = self.reply(s, EDIT_CANDIDATE)
        self.assertIn(b"operation-not-supported", out)
        self.assertEqual(s.adapter.calls, [])
        self.assertIn(b"operation-not-supported", self.reply(s, rpc("<commit/>")))

    def test_xxe_never_parsed(self):
        s = self.session("admin")
        s.handle_rpc('<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + rpc("<get/>"))
        self.assertIn(b"malformed-message", s.socket.sent)
        self.assertEqual(s.adapter.calls, [])


if __name__ == "__main__":
    unittest.main()


class IdentityPhase(unittest.TestCase):
    """Algorithm 1 phase 1: role from the certificate OU (exactly one OU)."""

    def role(self, *ous):
        from sam.session_context import extract_onap_role_from_cert
        rdns = [(("commonName", "x"),)] + [(("organizationalUnitName", o),) for o in ous]
        cert = {"subject": tuple(rdns)}   # same shape as ssl.SSLSocket.getpeercert()
        r = extract_onap_role_from_cert(cert)
        return r.value if r else None

    def test_ou_mapping(self):
        self.assertEqual(self.role("internal"), "admin")
        self.assertEqual(self.role("SDNC"), "admin")
        self.assertEqual(self.role("aws"), "operator")
        self.assertIsNone(self.role("evil"))
        self.assertIsNone(self.role())

    def test_multiple_ous_rejected(self):
        self.assertIsNone(self.role("aws", "sdnc"))
        self.assertIsNone(self.role("sdnc", "aws"))
