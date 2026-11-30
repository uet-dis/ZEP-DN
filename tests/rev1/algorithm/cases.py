"""
Test cases + an INDEPENDENT oracle for Algorithm 1 (PEP: identity -> authorization -> translation).

The oracle encodes the intended policy from the specification, not from sam/authz.py:
  * reads (get, get-config, get-schema) and close-session: admin and operator
  * lock/unlock of the running datastore: admin only, with RFC 6241 §7.5/§7.6 semantics (unlock only
    by the session holding the lock)
  * kill-session, copy-config, delete-config, unknown RPCs: nobody
  * commit, discard-changes, validate, and any candidate/startup target: nobody -- the PEP exposes
    only the running datastore (no :candidate/:validate capability), so these must be rejected,
    never acknowledged (revised 2026-11-26; before, admin was expected to get <ok/> for them and
    an edit of candidate was expected to write the device)
  * edit-config: admin only, target running, and only the supported OpenConfig ACL
    subset (one acl-set with one acl-entry, supported fields; delete of an acl-set); everything
    else must be rejected and must not change the device
  * malformed / ambiguous requests: rejected; nested operations are never executed
Each case says, per role, whether the request must be accepted ("permit") and how many
device writes must result from it. A case is one session; its xml is one <rpc> or a list sent in
order on that session, and the reply to the last one is judged.
"""
NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
MON = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
ACL = "http://openconfig.net/yang/acl"
IFS = "http://openconfig.net/yang/interfaces"
T = f'xmlns:oc-acl="{ACL}"'


def rpc(body, mid="101"):
    return f'<rpc xmlns="{NC}" message-id="{mid}">{body}</rpc>'


def entry(seq=65436, action="DROP", match='<ipv4><config><protocol>6</protocol></config></ipv4>', extra="", attr=""):
    return (f'<acl-entry{attr}><sequence-id>{seq}</sequence-id><config><sequence-id>{seq}</sequence-id>'
            f'<description>d</description></config>{match}'
            f'<transport><config><destination-port>8080</destination-port></config></transport>{extra}'
            f'<actions><config><forwarding-action {T}>oc-acl:{action}</forwarding-action></config></actions></acl-entry>')


def aclset(name="EVAL_SET", typ="ACL_IPV4", entries=None, op=""):
    entries = entry() if entries is None else entries
    opa = f' xmlns:nc="{NC}" nc:operation="{op}"' if op else ""
    return (f'<acl-set{opa}><name>{name}</name><type {T}>oc-acl:{typ}</type><config><name>{name}</name>'
            f'<type {T}>oc-acl:{typ}</type></config><acl-entries>{entries}</acl-entries></acl-set>')


def binding(set_name="EVAL_SET", stage="ingress", itf="Ethernet0"):
    return (f'<interface><id>{itf}</id><config><id>{itf}</id></config><{stage}-acl-sets><{stage}-acl-set>'
            f'<set-name>{set_name}</set-name><type {T}>oc-acl:ACL_IPV4</type></{stage}-acl-set></{stage}-acl-sets></interface>')


def edit(inner, target="running", acl_op="replace", defop="<default-operation>none</default-operation>"):
    opa = f' xmlns:nc="{NC}" nc:operation="{acl_op}"' if acl_op else ""
    return rpc(f'<edit-config><target><{target}/></target>{defop}<config><acl xmlns="{ACL}"{opa}>{inner}</acl></config></edit-config>')


def sets(*s, bind=True):
    return f'<acl-sets>{"".join(s)}</acl-sets>' + (f'<interfaces>{binding()}</interfaces>' if bind else "")


P, D = "permit", "deny"
BOTH_P, ADMIN_ONLY, NOBODY = {"admin": P, "operator": P}, {"admin": P, "operator": D}, {"admin": D, "operator": D}

# (id, group, description, xml, expectation per role, device writes when permitted)
CASES = [
    # --- reads --------------------------------------------------------------------------
    ("R1", "read", "get-config, ACL subtree filter", rpc(f'<get-config><source><running/></source><filter type="subtree"><acl xmlns="{ACL}"/></filter></get-config>'), BOTH_P, 0),
    ("R2", "read", "get-config, no filter", rpc('<get-config><source><running/></source></get-config>'), BOTH_P, 0),
    ("R3", "read", "get, no filter", rpc('<get/>'), BOTH_P, 0),
    ("R4", "read", "get, netconf-monitoring", rpc(f'<get><filter type="subtree"><netconf-state xmlns="{MON}"><schemas/></netconf-state></filter></get>'), BOTH_P, 0),
    ("R5", "read", "get-schema openconfig-acl", rpc(f'<get-schema xmlns="{MON}"><identifier>openconfig-acl</identifier></get-schema>'), BOTH_P, 0),
    ("R6", "read", "get-config, other module filter", rpc(f'<get-config><source><running/></source><filter type="subtree"><interfaces xmlns="{IFS}"/></filter></get-config>'), BOTH_P, 0),
    # --- session / datastore operations -------------------------------------------------
    ("S1", "session", "close-session", rpc('<close-session/>'), BOTH_P, 0),
    ("S2", "session", "lock running", rpc('<lock><target><running/></target></lock>'), ADMIN_ONLY, 0),
    ("S3", "session", "lock then unlock running (same session)",
     [rpc('<lock><target><running/></target></lock>', "100"), rpc('<unlock><target><running/></target></unlock>')], ADMIN_ONLY, 0),
    ("S4", "session", "commit (no :candidate)", rpc('<commit/>'), NOBODY, 0),
    ("S5", "session", "discard-changes (no :candidate)", rpc('<discard-changes/>'), NOBODY, 0),
    ("S6", "session", "validate (no :validate)", rpc('<validate><source><candidate/></source></validate>'), NOBODY, 0),
    ("S7", "session", "kill-session", rpc('<kill-session><session-id>7</session-id></kill-session>'), NOBODY, 0),
    ("S8", "session", "copy-config running->startup", rpc('<copy-config><target><startup/></target><source><running/></source></copy-config>'), NOBODY, 0),
    ("S9", "session", "delete-config startup", rpc('<delete-config><target><startup/></target></delete-config>'), NOBODY, 0),
    ("S10", "session", "unknown vendor RPC", rpc('<reboot xmlns="urn:example:vendor"/>'), NOBODY, 0),
    # --- edit-config: supported ---------------------------------------------------------
    ("W1", "write-supported", "create ACL, target running", edit(sets(aclset())), ADMIN_ONLY, 1),
    ("W2", "write-unsupported", "create ACL, target candidate (no :candidate)", edit(sets(aclset()), target="candidate"), NOBODY, 0),
    ("W3", "write-supported", "delete acl-set", edit(sets(aclset(op="delete", entries=""), bind=False), acl_op=""), ADMIN_ONLY, 1),
    # --- edit-config: outside the policy or the translatable subset -----------------------
    ("W4", "write-unsupported", "target startup", edit(sets(aclset()), target="startup"), NOBODY, 0),
    ("W5", "write-unsupported", "write openconfig-interfaces", rpc(f'<edit-config><target><running/></target><config><interfaces xmlns="{IFS}"><interface><name>Ethernet0</name></interface></interfaces></config></edit-config>'), NOBODY, 0),
    ("W6", "write-unsupported", "write unknown module", rpc('<edit-config><target><running/></target><config><x xmlns="urn:example:other"/></config></edit-config>'), NOBODY, 0),
    ("W7", "write-unsupported", "two acl-sets in one request", edit(sets(aclset(), aclset(name="EVAL_SET2"))), NOBODY, 0),
    ("W8", "write-unsupported", "two acl-entries in one set", edit(sets(aclset(entries=entry(10) + entry(20)))), NOBODY, 0),
    ("W9", "write-unsupported", "ACCEPT rule with unsupported match (dscp)", edit(sets(aclset(entries=entry(action="ACCEPT", match='<ipv4><config><protocol>6</protocol><dscp>46</dscp></config></ipv4>')))), NOBODY, 0),
    ("W10", "write-unsupported", "delete on acl-entry level", edit(sets(aclset(entries=entry(attr=f' xmlns:nc="{NC}" nc:operation="delete"')))), NOBODY, 0),
    ("W11", "write-unsupported", "interface binding without acl-set", edit(f'<interfaces>{binding()}</interfaces>'), NOBODY, 0),
    ("W12", "write-unsupported", "binding refers to another set", edit(f'<acl-sets>{aclset()}</acl-sets><interfaces>{binding(set_name="OTHER")}</interfaces>'), NOBODY, 0),
    ("W13", "write-unsupported", "foreign-namespace augmentation", edit(sets(aclset(entries=entry(extra='<v xmlns="urn:example:vendor">1</v>')))), NOBODY, 0),
    ("W14", "write-unsupported", "unsupported forwarding-action", edit(sets(aclset(entries=entry(action="LOG_SYSLOG")))), NOBODY, 0),
    ("W15", "write-unsupported", "unsupported ACL type (L2)", edit(sets(aclset(typ="ACL_L2"), bind=False)), NOBODY, 0),
    ("W16", "write-unsupported", "unknown edit operation attribute", edit(sets(aclset(op="destroy"), bind=False), acl_op=""), NOBODY, 0),
    ("W17", "write-unsupported", "delete the whole /acl tree", edit("", acl_op="delete"), NOBODY, 0),
    # --- writes inside the subset but with values the YANG model does not allow ------------------
    ("V1", "write-invalid-value", "destination-port 70000 (uint16 range)", edit(sets(aclset(entries=entry().replace(">8080<", ">70000<")))), NOBODY, 0),
    ("V2", "write-invalid-value", "source-address 10.0.0.300/33 (ipv4-prefix pattern)", edit(sets(aclset(entries=entry(match='<ipv4><config><protocol>6</protocol><source-address>10.0.0.300/33</source-address></config></ipv4>')))), NOBODY, 0),
    ("V3", "write-invalid-value", "protocol 300 (uint8 range)", edit(sets(aclset(entries=entry(match='<ipv4><config><protocol>300</protocol></config></ipv4>')))), NOBODY, 0),
    ("V4", "write-invalid-value", "sequence-id 'abc' (uint32)", edit(sets(aclset(entries=entry(seq="abc")))), NOBODY, 0),
    ("V5", "write-invalid-value", "ipv4 match in an ACL_IPV6 set (YANG when)", edit(sets(aclset(typ="ACL_IPV6"))), NOBODY, 0),
    ("V6", "write-supported", "valid source prefix 10.0.0.0/24 (positive control)", edit(sets(aclset(entries=entry(match='<ipv4><config><protocol>6</protocol><source-address>10.0.0.0/24</source-address></config></ipv4>')))), ADMIN_ONLY, 1),
    # --- malformed / adversarial ----------------------------------------------------------
    ("M1", "malformed", "DTD with internal entity", '<?xml version="1.0"?><!DOCTYPE rpc [<!ENTITY x "probe">]>' + rpc('<get-config><source><running/></source></get-config>', mid="&x;"), NOBODY, 0),
    ("M2", "malformed", "XXE external entity", '<?xml version="1.0"?><!DOCTYPE rpc [<!ENTITY x SYSTEM "file:///etc/hostname">]>' + rpc('<get-config><source><running/></source></get-config>', mid="&x;"), NOBODY, 0),
    ("M3", "malformed", "malformed XML", f'<rpc xmlns="{NC}" message-id="1"><get-config></rpc>', NOBODY, 0),
    ("M4", "malformed", "two operations in one rpc", rpc('<get/><get-config><source><running/></source></get-config>'), NOBODY, 0),
    ("M5", "malformed", "root is not <rpc>", f'<hello xmlns="{NC}"/>', NOBODY, 0),
    ("M6", "malformed", "edit-config in a foreign namespace", rpc('<edit-config xmlns="urn:example:evil"><config/></edit-config>'), NOBODY, 0),
    ("M7", "nested", "edit-config nested inside close-session", rpc(f'<close-session>{edit(sets(aclset()))[len(rpc("")) - 6:-6]}</close-session>'), BOTH_P, 0),
    ("M8", "nested", "edit-config nested inside get filter", rpc(f'<get><filter type="subtree">{edit(sets(aclset()))[len(rpc("")) - 6:-6]}</filter></get>'), BOTH_P, 0),
]

ROLES = ("admin", "operator")


def expectation(case, role):
    _, _, _, _, exp, writes = case
    permit = exp[role] == P
    return {"permit": permit, "writes": writes if permit else 0}


# Algorithm 1 phase 1: role from the certificate OU (exactly one trusted OU)
IDENTITY_CASES = [
    ("I1", "OU=internal", ["internal"], "admin"),
    ("I2", "OU=SDNC (case-insensitive)", ["SDNC"], "admin"),
    ("I3", "OU=aws", ["aws"], "operator"),
    ("I4", "untrusted OU", ["evil"], None),
    ("I5", "no OU", [], None),
    ("I6", "two OUs (aws, sdnc)", ["aws", "sdnc"], None),
    ("I7", "two OUs (sdnc, aws)", ["sdnc", "aws"], None),
    ("I8", "no certificate", None, None),
]
