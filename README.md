# ZEP-DN

Code for the paper *ZEP-DN: A Zero-Trust Policy Enforcement Framework for Automated Management in Disaggregated
Network Systems*.

The Policy Enforcement Point (PEP) terminates NETCONF/TLS sessions from the controller (ONAP SDN-C), authorizes every
request by role, operation and YANG data node before translation (default deny), and translates permitted requests on
a subset of the OpenConfig ACL model to gNMI for SONiC.

| Path | Paper |
|---|---|
| `acl_policy/` | PEP (Section 3): authorization `sam/authz.py` with rules `sam/authz_policy.json` (Eq. 1), translation `netconf_gnmi_adapter.py` and subset S `acl_translate_spec.py` (Table 1), YANG validation `yang_validate.py`, audit log `tamper_logger.py` |
| `baseline/acl_policy-ad6d0a1/` | Initial prototype, the baseline of Table 3 |
| `tests/rev1/algorithm/` | Systematic test set (Table 3) and live check |
| `tests/rev1/mockbench/` | Isolated PEP benchmark (Section 4.4.2) and denial-of-service tests (Section 4.3.3) |
| `tests/rev1/perf_e2e.py` | End-to-end measurement (Table 4, Fig. 6) |
| `results/` | Measured data behind the reported numbers (see `results/README.md`) |

## Reproduce

Python 3.8:
```
pip install -r acl_policy/requirements.txt psutil
(cd acl_policy && python3 -m unittest discover -s tests)
python3 tests/rev1/algorithm/evaluate.py --old-tree baseline/acl_policy-ad6d0a1 --new-tree acl_policy   # Table 3
python3 tests/rev1/mockbench/bench.py --python python3                                                   # Section 4.4.2
python3 tests/rev1/mockbench/dos.py --python python3                                                     # Section 4.3.3
```
The benchmark scripts export `acl_policy/` with `git archive`, so run them in a git clone. Two unit tests need the
NETCONF server certificate.

`perf_e2e.py`, `live_spotcheck.py` and `dos_overlay_check.sh` need the ONAP–OpenZiti–SONiC testbed. They read
addresses and credentials from `PEP_HOST`, `SDNC_HOST`/`SDNC_PORT`/`SDNC_USER`/`SDNC_PASS`,
`ROUTER_HOST`/`ROUTER_USER`/`ROUTER_PASS` and `PASS_SERVER`.

## Run the PEP

```
cd acl_policy
python3 app.py --sonic-host <SONIC_IP> --port 6513 --cert-dir <certs>
```
NETCONF/TLS and the role API listen on 127.0.0.1, i.e. behind the co-located OpenZiti tunneler. Certificates are not
included; northbound and southbound use separate CAs:

```
<certs>/adapter/netconf/{server.crt,server.key,trustedCertificates.crt}                NETCONF server, client CA (role = OU)
<certs>/adapter/gnmi/{admin,operator}/{client.crt,client.key,trustedCertificates.crt}  gNMI client per role
<certs>/audit/hmac.key                                                                 audit-chain key (created on first start)
```
