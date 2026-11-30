"""
Translation fidelity and audit fields: a write is translated completely or rejected (subset S), the gNMI Set of the
translation example is exactly the one shown in the manuscript, interface bindings are optional, and audit records
carry the caller's CN and OU, the original request payload (hashed into request_hash) and the change as written.
Run from the acl_policy root:  python3 -m unittest discover -s tests -v
No network: the pygnmi transport and the audit logger are fakes.
"""
import io
import os
import sys
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.pop("SECURITY_BYPASS", None)

import netconf_gnmi_adapter as adapter_mod  # noqa: E402
from gnmi import gnmiclient as gnmi_mod  # noqa: E402
from netconf import netconf_session as ns_mod  # noqa: E402
from sam.role_policy import OnapRole, SonicRole  # noqa: E402

NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
ACL = "http://openconfig.net/yang/acl"


def rpc(body, mid="101"):
    return f'<rpc xmlns="{NC}" message-id="{mid}">{body}</rpc>'


def edit(acl_set, bindings=""):
    return rpc(f'<edit-config><target><running/></target><config><acl xmlns="{ACL}"><acl-sets>{acl_set}</acl-sets>'
               f'{bindings}</acl></config></edit-config>')


def acl_set(entry, name="T1", op=""):
    opa = f' xmlns:nc="{NC}" nc:operation="{op}"' if op else ""
    return (f'<acl-set{opa}><name>{name}</name><type>openconfig-acl:ACL_IPV4</type>'
            f'<acl-entries><acl-entry>{entry}</acl-entry></acl-entries></acl-set>')


def entry(seq=65000, proto="6", port="22", action="DROP"):
    return (f'<sequence-id>{seq}</sequence-id>'
            + (f'<ipv4><config><protocol>{proto}</protocol></config></ipv4>' if proto else "")
            + (f'<transport><config><destination-port>{port}</destination-port></config></transport>' if port else "")
            + (f'<actions><config><forwarding-action>openconfig-acl:{action}</forwarding-action></config></actions>'
               if action else ""))


# The translation example of the manuscript (NETCONF input and the gNMI Set it must produce)
PAPER_EXAMPLE = rpc(f"""<edit-config>
 <target><running/></target>
 <config>
  <acl xmlns="{ACL}">
   <acl-sets><acl-set>
    <name>BLOCK_SSH</name>
    <type>openconfig-acl:ACL_IPV4</type>
    <acl-entries><acl-entry>
     <sequence-id>65000</sequence-id>
     <ipv4><config>
      <protocol>6</protocol>
     </config></ipv4>
     <transport><config>
      <destination-port>22</destination-port>
     </config></transport>
     <actions><config>
      <forwarding-action>
       openconfig-acl:DROP
      </forwarding-action>
     </config></actions>
    </acl-entry></acl-entries>
   </acl-set></acl-sets>
  </acl>
 </config>
</edit-config>""")
PAPER_SET = {"openconfig-acl:acl": {"acl-sets": {"acl-set": [{
    "name": "BLOCK_SSH",
    "type": "openconfig-acl:ACL_IPV4",
    "config": {"name": "BLOCK_SSH", "type": "openconfig-acl:ACL_IPV4"},
    "acl-entries": {"acl-entry": [{
        "sequence-id": 65000,
        "config": {"sequence-id": 65000},
        "ipv4": {"config": {"protocol": "IP_TCP"}},
        "transport": {"config": {"destination-port": 22}},
        "actions": {"config": {"forwarding-action": "DROP"}},
    }]},
}]}}}


class FakeSocket:
    def __init__(self):
        self.sent = b""

    def sendall(self, data):
        self.sent += data if isinstance(data, bytes) else data.encode()

    def send(self, data):
        self.sendall(data)
        return len(data)


class FakeAudit:
    def __init__(self):
        self.records = []

    def _rec(self, kind, kw):
        self.records.append((kind, kw))

    def log(self, *a, **kw):
        self._rec("log", kw)

    def log_access_denied(self, *a, **kw):
        self._rec("denied", kw)

    def log_data_modification(self, *a, **kw):
        self._rec("modification", kw)

    def available(self):
        return True


class FakeGc:
    def __init__(self):
        self.sets = []

    def set(self, **kw):
        self.sets.append(kw)
        return {"response": []}


class TranslationFidelity(unittest.TestCase):
    def setUp(self):
        self.audit = FakeAudit()
        for mod in (adapter_mod, gnmi_mod, ns_mod):
            p = mock.patch.object(mod, "get_tamper_logger", lambda: self.audit)
            p.start()
            self.addCleanup(p.stop)
        ns_mod.NetconfSession._datastore_locks.clear()
        self.addCleanup(ns_mod.NetconfSession._datastore_locks.clear)
        dev = gnmi_mod.SonicGnmiClient("192.0.2.1")
        dev.gc, dev._connected = FakeGc(), True
        dev._ensure_connected = lambda: True
        dev.get_available_interfaces = lambda: self.fail("interfaces the request does not name must not be bound")
        self.dev = dev

    def session(self, role="admin"):
        ctx = types.SimpleNamespace(sonic_role=SonicRole(role), onap_role=OnapRole(role), client_addr=("127.0.0.1", 1),
                                    client_cn="sdnc.onap", client_ou="SDNC", allowed_sonic_roles=[SonicRole(role)])
        adapter = adapter_mod.NetconfGnmiAdapter(gnmi_client=self.dev, session_context=ctx)
        return ns_mod.NetconfSession(FakeSocket(), adapter, ("127.0.0.1", 1), session_context=ctx)

    def send(self, xml, role="admin"):
        s = self.session(role)
        with redirect_stdout(io.StringIO()):
            s.handle_rpc(xml)
        return s.socket.sent.decode()

    def written(self):
        self.assertEqual(len(self.dev.gc.sets), 1)
        kw = self.dev.gc.sets[0]
        self.assertEqual(kw.get("target"), "OC-YANG")
        (path, val), = kw["update"]
        self.assertEqual(path, "openconfig-acl:acl")
        return val

    def test_translation_example_of_the_manuscript(self):
        self.assertIn("<ok/>", self.send(PAPER_EXAMPLE))
        self.assertEqual(self.written(), PAPER_SET)
        self.assertEqual(self.dev.gc.sets[0].get("encoding"), "json_ietf")

    def test_only_named_interfaces_are_bound(self):
        bind = (f'<interfaces><interface><id>Ethernet4</id><config><id>Ethernet4</id></config><ingress-acl-sets>'
                f'<ingress-acl-set><set-name>T1</set-name><type>openconfig-acl:ACL_IPV4</type></ingress-acl-set>'
                f'</ingress-acl-sets></interface></interfaces>')
        self.assertIn("<ok/>", self.send(edit(acl_set(entry()), bind)))
        itfs = self.written()["openconfig-acl:acl"]["interfaces"]["interface"]
        self.assertEqual([i["id"] for i in itfs], ["Ethernet4"])
        self.assertIn("ingress-acl-sets", itfs[0])

    def test_sequence_id_is_kept(self):
        self.assertIn("<ok/>", self.send(edit(acl_set(entry(seq=10)))))
        e = self.written()["openconfig-acl:acl"]["acl-sets"]["acl-set"][0]["acl-entries"]["acl-entry"][0]
        self.assertEqual((e["sequence-id"], e["config"]["sequence-id"]), (10, 10))

    def test_descriptions_are_passed_not_generated(self):
        xml = edit(acl_set(entry()).replace("<acl-entries>", "<config><name>T1</name><type>openconfig-acl:ACL_IPV4</type>"
                                            "<description>set d</description></config><acl-entries>")
                   .replace("<sequence-id>65000</sequence-id>",
                            "<sequence-id>65000</sequence-id><config><sequence-id>65000</sequence-id>"
                            "<description>entry d</description></config>", 1))
        self.assertIn("<ok/>", self.send(xml))
        s = self.written()["openconfig-acl:acl"]["acl-sets"]["acl-set"][0]
        self.assertEqual(s["config"].get("description"), "set d")
        self.assertEqual(s["acl-entries"]["acl-entry"][0]["config"].get("description"), "entry d")

    def test_untranslatable_values_are_rejected_before_any_device_call(self):
        cases = {
            "REJECT action": entry(action="REJECT"),
            "missing action": entry(action=""),
            "protocol 47": entry(proto="47", port=""),
            "port without protocol": entry(proto="", port="8080"),
            "ICMP with port": entry(proto="1", port="8080"),
        }
        for name, e in cases.items():
            with self.subTest(name):
                reply = self.send(edit(acl_set(e)))
                self.assertIn("operation-not-supported", reply)
        self.assertEqual(self.dev.gc.sets, [])

    def test_supported_protocols_and_identities(self):
        for proto, oc in (("6", "IP_TCP"), ("17", "IP_UDP"), ("oc-pkt-match-types:IP_TCP", "IP_TCP")):
            with self.subTest(proto):
                self.dev.gc.sets.clear()
                xml = edit(acl_set(entry(proto=proto)).replace("<protocol>", '<protocol xmlns:oc-pkt-match-types='
                                                               '"http://openconfig.net/yang/packet-match-types">', 1))
                self.assertIn("<ok/>", self.send(xml))
                e = self.written()["openconfig-acl:acl"]["acl-sets"]["acl-set"][0]["acl-entries"]["acl-entry"][0]
                self.assertEqual(e["ipv4"]["config"]["protocol"], oc)

    def test_delete_and_remove_delete_the_set(self):
        for op in ("delete", "remove"):
            with self.subTest(op):
                self.dev.gc.sets.clear()
                xml = edit(f'<acl-set xmlns:nc="{NC}" nc:operation="{op}"><name>T1</name>'
                           f'<type>openconfig-acl:ACL_IPV4</type></acl-set>')
                self.assertIn("<ok/>", self.send(xml))
                self.assertEqual(len(self.dev.gc.sets), 1)
                self.assertIn("acl-set[name=T1]", self.dev.gc.sets[0]["delete"][0])

    def test_audit_record_of_a_write(self):
        self.send(PAPER_EXAMPLE)
        mods = [kw for kind, kw in self.audit.records if kind == "modification"]
        self.assertEqual(len(mods), 1)
        rec = mods[0]
        self.assertTrue(rec["success"])
        self.assertEqual(rec["request_data"], PAPER_EXAMPLE)          # request_hash = SHA-256 of the payload
        self.assertEqual(rec["data_after"], PAPER_SET)                 # the change as written to the device
        self.assertEqual((rec["user_identity"]["cn"], rec["user_identity"]["ou"]), ("sdnc.onap", "SDNC"))

    def test_audit_record_of_a_deny(self):
        xml = edit(acl_set(entry()))
        self.assertIn("access-denied", self.send(xml, role="operator"))
        denied = [kw for kind, kw in self.audit.records if kind == "denied"]
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["request_data"], xml)
        self.assertEqual(denied[0]["user_identity"]["ou"], "SDNC")
        self.assertEqual(self.dev.gc.sets, [])


if __name__ == "__main__":
    unittest.main()
