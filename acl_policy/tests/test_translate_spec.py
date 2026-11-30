"""
Unit tests for the fail-closed translation subset (acl_translate_spec.check_edit_config).
Run from the acl_policy root:  python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from lxml import etree  # noqa: E402
from acl_translate_spec import check_edit_config  # noqa: E402

NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
ACL = "http://openconfig.net/yang/acl"
T = f'xmlns:oc-acl="{ACL}"'


def entry(seq=65436, extra="", action="DROP", match='<ipv4><config><protocol>6</protocol></config></ipv4>'):
    return (f'<acl-entry><sequence-id>{seq}</sequence-id><config><sequence-id>{seq}</sequence-id>'
            f'<description>Drop TCP dport 8080</description></config>'
            f'<actions><config><forwarding-action {T}>oc-acl:{action}</forwarding-action></config></actions>'
            f'{match}<transport><config><destination-port>8080</destination-port></config></transport>{extra}</acl-entry>')


def acl_set(name="ONAP_BLOCK_8080", typ="ACL_IPV4", entries=None, op=""):
    entries = entry() if entries is None else entries
    opattr = f' nc:operation="{op}"' if op else ""
    return (f'<acl-set{opattr}><name>{name}</name><type {T}>oc-acl:{typ}</type>'
            f'<config><name>{name}</name><type {T}>oc-acl:{typ}</type><description>ONAP Policy - {name}</description></config>'
            f'<acl-entries>{entries}</acl-entries></acl-set>')


def binding(set_name="ONAP_BLOCK_8080", stage="ingress", itf="Ethernet0"):
    return (f'<interface><id>{itf}</id><config><id>{itf}</id></config><{stage}-acl-sets><{stage}-acl-set>'
            f'<set-name>{set_name}</set-name><type {T}>oc-acl:ACL_IPV4</type>'
            f'<config><set-name>{set_name}</set-name><type {T}>oc-acl:ACL_IPV4</type></config>'
            f'</{stage}-acl-set></{stage}-acl-sets></interface>')


def config(sets=None, interfaces=None, acl_op="replace", raw=None):
    if raw is not None:
        body = raw
    else:
        sets = acl_set() if sets is None else sets
        interfaces = binding() if interfaces is None else interfaces
        body = (f'<acl xmlns="{ACL}" xmlns:nc="{NC}"' + (f' nc:operation="{acl_op}"' if acl_op else "") + '>'
                + (f'<acl-sets>{sets}</acl-sets>' if sets else "")
                + (f'<interfaces>{interfaces}</interfaces>' if interfaces else "") + '</acl>')
    return etree.fromstring(f'<config xmlns="{NC}">{body}</config>')


class Accepted(unittest.TestCase):
    def test_demo_payload_from_odl_put(self):
        self.assertIsNone(check_edit_config(config()))

    def test_merge_and_egress_and_ipv6(self):
        self.assertIsNone(check_edit_config(config(acl_op="merge", interfaces=binding(stage="egress"))))
        v6 = acl_set(typ="ACL_IPV6", entries=entry(match='<ipv6><config><protocol>6</protocol></config></ipv6>'))
        self.assertIsNone(check_edit_config(config(sets=v6, interfaces="")))

    def test_delete_set(self):
        self.assertIsNone(check_edit_config(config(sets=acl_set(op="delete", entries=""), interfaces="", acl_op="")))

    def test_empty_edits_are_noops(self):
        self.assertIsNone(check_edit_config(etree.fromstring(f'<config xmlns="{NC}"/>')))
        self.assertIsNone(check_edit_config(config(raw=f'<acl xmlns="{ACL}"><acl-sets/></acl>')))


class Rejected(unittest.TestCase):
    def assertRejected(self, cfg, contains):
        reason = check_edit_config(cfg)
        self.assertIsNotNone(reason)
        self.assertIn(contains, reason)

    # the silent behaviours found in the original adapter
    def test_second_acl_set_not_dropped(self):
        self.assertRejected(config(sets=acl_set() + acl_set(name="OTHER")), "only one is supported")

    def test_second_entry_not_dropped(self):
        self.assertRejected(config(sets=acl_set(entries=entry(10) + entry(20))), "exactly one is supported")

    def test_unknown_match_field_not_dropped(self):
        # an ACCEPT rule restricted by DSCP must not silently become "accept all TCP 8080"
        dscp = acl_set(entries=entry(action="ACCEPT", match='<ipv4><config><protocol>6</protocol><dscp>46</dscp></config></ipv4>'))
        self.assertRejected(config(sets=dscp), "dscp")

    def test_set_without_entry(self):
        self.assertRejected(config(sets=acl_set(entries="")), "exactly one is supported")

    def test_binding_only(self):
        self.assertRejected(config(sets="", interfaces=binding()), "without an acl-set")

    # other unsupported constructs
    def test_foreign_namespace_augmentation(self):
        aug = acl_set(entries=entry(extra='<vendor-x xmlns="urn:example:vendor">1</vendor-x>'))
        self.assertRejected(config(sets=aug), "namespace")

    def test_unsupported_types_and_actions(self):
        self.assertRejected(config(sets=acl_set(typ="ACL_L2"), interfaces=""), "type")
        self.assertRejected(config(sets=acl_set(entries=entry(action="LOG_SYSLOG"))), "forwarding-action")

    def test_entry_level_delete(self):
        e = entry().replace("<acl-entry>", f'<acl-entry xmlns:nc="{NC}" nc:operation="delete">', 1)
        self.assertRejected(config(sets=acl_set(entries=e)), "only on acl-set")

    def test_delete_whole_acl(self):
        self.assertRejected(config(acl_op="delete"), "on /acl")

    def test_binding_mismatch_and_mixed_stages(self):
        self.assertRejected(config(interfaces=binding(set_name="OTHER")), "refers to acl-set 'OTHER'")
        both = binding().replace("</interface>", "") + binding(stage="egress").split("</config>", 1)[1]
        self.assertRejected(config(interfaces=both), "ingress and egress")
        self.assertRejected(config(interfaces=binding() + binding(stage="egress", itf="Ethernet4")), "mixed")

    def test_other_module_or_two_tops(self):
        self.assertRejected(config(raw='<interfaces xmlns="http://openconfig.net/yang/interfaces"/>'), "single openconfig-acl")


if __name__ == "__main__":
    unittest.main()
