"""
Unit tests for YANG validation of edit-config payloads (yang_validate.validate_config) and the
`when`-equivalent ACL type checks in acl_translate_spec. Needs yangson.
Run from the acl_policy root:  python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from lxml import etree  # noqa: E402
import yang_validate  # noqa: E402
from acl_translate_spec import check_edit_config  # noqa: E402

NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
ACL = "http://openconfig.net/yang/acl"
T = f'xmlns:oc-acl="{ACL}"'


def config(typ="ACL_IPV4", seq="10", action="oc-acl:DROP", match=None, port="8080", extra=""):
    if match is None:
        match = '<ipv4><config><protocol>6</protocol><source-address>10.0.0.0/24</source-address></config></ipv4>'
    entry = (f'<acl-entry><sequence-id>{seq}</sequence-id><config><sequence-id>{seq}</sequence-id></config>{match}'
             f'<transport><config><destination-port>{port}</destination-port></config></transport>{extra}'
             f'<actions><config><forwarding-action {T}>{action}</forwarding-action></config></actions></acl-entry>')
    xml = (f'<config xmlns="{NC}"><acl xmlns="{ACL}"><acl-sets><acl-set><name>S</name><type {T}>oc-acl:{typ}</type>'
           f'<config><name>S</name><type {T}>oc-acl:{typ}</type></config><acl-entries>{entry}</acl-entries>'
           f'</acl-set></acl-sets></acl></config>')
    return etree.fromstring(xml)


class YangValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        err = yang_validate.init()
        if err:
            raise unittest.SkipTest(f"yangson / YANG modules not available: {err}")

    def valid(self, cfg):
        self.assertIsNone(yang_validate.validate_config(cfg))

    def invalid(self, cfg):
        self.assertIsNotNone(yang_validate.validate_config(cfg))

    def test_valid_ipv4_entry(self):
        self.valid(config())

    def test_valid_ipv6_entry(self):
        self.valid(config(typ="ACL_IPV6", match='<ipv6><config><protocol>6</protocol>'
                                                '<destination-address>2001:db8::/32</destination-address></config></ipv6>'))

    def test_empty_config_is_noop(self):
        self.valid(etree.fromstring(f'<config xmlns="{NC}"/>'))

    def test_port_out_of_range(self):
        self.invalid(config(port="70000"))

    def test_bad_ipv4_prefix(self):
        self.invalid(config(match='<ipv4><config><source-address>10.0.0.300/33</source-address></config></ipv4>'))

    def test_protocol_out_of_range(self):
        self.invalid(config(match='<ipv4><config><protocol>300</protocol></config></ipv4>'))

    def test_sequence_id_not_a_number(self):
        self.invalid(config(seq="abc"))

    def test_identity_not_derived_from_base(self):
        self.invalid(config(action="oc-acl:ACL_IPV4"))        # an ACL_TYPE, not a FORWARDING_ACTION

    def test_unknown_element(self):
        self.invalid(config(extra=f'<bogus xmlns="{ACL}">1</bogus>'))

    def test_foreign_namespace(self):
        self.invalid(config(extra='<v xmlns="urn:example:vendor">1</v>'))

    def test_fail_closed_when_unavailable(self):
        saved = (yang_validate._dm, yang_validate._load_error)
        try:
            yang_validate._dm, yang_validate._load_error = None, "simulated"
            self.assertIn("unavailable", yang_validate.validate_config(config()))
        finally:
            yang_validate._dm, yang_validate._load_error = saved


class WhenEquivalentChecks(unittest.TestCase):
    """openconfig-acl `when`: ipv4 fields only in ACL_IPV4 sets, ipv6 only in ACL_IPV6 sets."""

    def test_ipv4_fields_in_ipv6_set_rejected(self):
        self.assertIsNotNone(check_edit_config(config(typ="ACL_IPV6")))

    def test_ipv6_fields_in_ipv4_set_rejected(self):
        self.assertIsNotNone(check_edit_config(config(match='<ipv6><config><protocol>6</protocol></config></ipv6>')))

    def test_matching_type_accepted(self):
        self.assertIsNone(check_edit_config(config()))


if __name__ == "__main__":
    unittest.main()
