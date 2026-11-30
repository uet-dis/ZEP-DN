#!/usr/bin/env python3
"""
Mock gNMI server that answers immediately (stands in for the switch in the PEP benchmark).
mTLS like SONiC's cert auth; Capabilities/Get/Set answered from canned data; Subscribe keeps the
stream open (the PEP treats a closed stream as a lost device). Counts Get/Set calls; prints them on SIGTERM.
  python3 mock_gnmi.py --port 15051 --cert gnmi-server.crt --key gnmi-server.key --ca ca.crt
"""
import argparse
import json
import signal
import sys
import threading
import time
from concurrent import futures

import grpc
from pygnmi.spec.v080 import gnmi_pb2, gnmi_pb2_grpc

ACL = {"openconfig-acl:acl-sets": {"acl-set": [{
    "name": "ONAP_BLOCK_8080", "type": "openconfig-acl:ACL_IPV4",
    "config": {"name": "ONAP_BLOCK_8080", "type": "openconfig-acl:ACL_IPV4", "description": "mock"},
    "acl-entries": {"acl-entry": [{
        "sequence-id": 65436, "config": {"sequence-id": 65436, "description": "Drop TCP dport 8080"},
        "ipv4": {"config": {"protocol": "openconfig-packet-match-types:IP_TCP"}},
        "transport": {"config": {"destination-port": 8080}},
        "actions": {"config": {"forwarding-action": "openconfig-acl:DROP"}}}]}}]}}
IFS = {"openconfig-interfaces:interface": [{"name": f"Ethernet{i}"} for i in range(0, 32, 4)]}
COUNT = {"get": 0, "set": 0, "subscribe": 0}
LOCK = threading.Lock()


def bump(k):
    with LOCK:
        COUNT[k] += 1


class Mock(gnmi_pb2_grpc.gNMIServicer):
    def Capabilities(self, request, context):
        return gnmi_pb2.CapabilityResponse(
            supported_models=[gnmi_pb2.ModelData(name="openconfig-acl", organization="OpenConfig", version="1.3.3")],
            supported_encodings=[gnmi_pb2.JSON_IETF], gNMI_version="0.8.0")

    def Get(self, request, context):
        bump("get")
        ups = []
        for p in request.path:
            names = [e.name for e in p.elem]
            val = IFS if "interfaces" in names or "interface" in names else ACL
            ups.append(gnmi_pb2.Update(path=p, val=gnmi_pb2.TypedValue(json_ietf_val=json.dumps(val).encode())))
        return gnmi_pb2.GetResponse(notification=[gnmi_pb2.Notification(timestamp=time.time_ns(), prefix=request.prefix, update=ups)])

    def Set(self, request, context):
        bump("set")
        res = [gnmi_pb2.UpdateResult(path=p, op=gnmi_pb2.UpdateResult.DELETE) for p in request.delete]
        res += [gnmi_pb2.UpdateResult(path=u.path, op=gnmi_pb2.UpdateResult.REPLACE) for u in request.replace]
        res += [gnmi_pb2.UpdateResult(path=u.path, op=gnmi_pb2.UpdateResult.UPDATE) for u in request.update]
        return gnmi_pb2.SetResponse(prefix=request.prefix, response=res, timestamp=time.time_ns())

    def Subscribe(self, request_iterator, context):
        bump("subscribe")
        next(request_iterator, None)
        yield gnmi_pb2.SubscribeResponse(sync_response=True)
        while context.is_active():
            time.sleep(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=15051)
    ap.add_argument("--cert", required=True); ap.add_argument("--key", required=True); ap.add_argument("--ca", required=True)
    ap.add_argument("--workers", type=int, default=256)
    a = ap.parse_args()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=a.workers),
                         options=[("grpc.http2.min_ping_interval_without_data_ms", 10000),
                                  ("grpc.keepalive_permit_without_calls", 1)])
    gnmi_pb2_grpc.add_gNMIServicer_to_server(Mock(), server)
    creds = grpc.ssl_server_credentials([(open(a.key, "rb").read(), open(a.cert, "rb").read())],
                                        root_certificates=open(a.ca, "rb").read(), require_client_auth=True)
    server.add_secure_port(f"127.0.0.1:{a.port}", creds)
    server.start()
    print(f"mock gNMI listening on 127.0.0.1:{a.port}", flush=True)

    def stop(*_):
        print("mock gNMI counts " + json.dumps(COUNT), flush=True)
        server.stop(0)
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    server.wait_for_termination()


if __name__ == "__main__":
    main()
