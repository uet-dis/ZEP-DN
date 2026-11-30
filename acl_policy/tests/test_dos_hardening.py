"""
Tests for the DoS hardening of the NETCONF front end (CWE-400 / CWE-770):
  * framing: bounded message size, end-of-message search without rescanning, messages split across reads,
    several messages in one read, NETCONF 1.0 (EOM) and 1.1 (chunked) framing, hello deadline;
  * server: a silent connection does not block other handshakes, it is closed after the handshake timeout,
    and the connection limit closes surplus connections.
Run from the acl_policy root:  python3 -m unittest discover -s tests -v
A throw-away PKI is generated with the openssl CLI in a temp dir (never the lab CA).
"""
import io
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netconf import netconf_session as ns  # noqa: E402
from netconf import netconfserver as srv  # noqa: E402


class FakeAudit:
    def __init__(self):
        self.events = []

    def log(self, *a, **kw):
        self.events.append((a, kw))


def make_session(sock, chunked=False):
    s = ns.NetconfSession.__new__(ns.NetconfSession)
    s.socket, s.client_addr, s.running = sock, ("test", 0), True
    s.buffer, s._scan_eom, s._scan_chunk = bytearray(), 0, 0
    s.use_chunked = s.hello_complete = chunked
    return s


def chunked(msg: bytes, parts=1):
    step = max(1, len(msg) // parts)
    out = b"".join(b"\n#%d\n%s" % (len(msg[i:i + step]), msg[i:i + step]) for i in range(0, len(msg), step))
    return out + b"\n##\n"


class Framing(unittest.TestCase):
    def setUp(self):
        self.a, self.b = socket.socketpair()
        self.out = io.StringIO()

    def tearDown(self):
        self.a.close()
        self.b.close()

    def recv(self, s, **kw):
        with redirect_stdout(self.out):
            return s.receive_message(**kw)

    def test_eom_split_marker(self):
        s = make_session(self.a)
        msg = b"<rpc message-id='1'><get/></rpc>"
        data = msg + ns.EOM_MARK

        def feed():
            for i in range(0, len(data), 3):          # marker split across reads
                self.b.sendall(data[i:i + 3])
                time.sleep(0.002)
        t = threading.Thread(target=feed)
        t.start()
        got, closed = self.recv(s)
        t.join()
        self.assertEqual((got, closed), (msg.decode(), False))
        self.assertEqual(len(s.buffer), 0)

    def test_two_messages_one_read(self):
        s = make_session(self.a)
        self.b.sendall(b"<a/>" + ns.EOM_MARK + b"<b/>" + ns.EOM_MARK)
        self.assertEqual(self.recv(s), ("<a/>", False))
        # the second message is already buffered: returned without waiting for more data
        self.assertEqual(self.recv(s, deadline=time.time() + 0.5), ("<b/>", False))

    def test_chunked_split_and_multichunk(self):
        s = make_session(self.a, chunked=True)
        msg = "<rpc message-id='7'><get-config><source><running/></source></get-config></rpc>".encode()
        data = chunked(msg, parts=4)

        def feed():
            for i in range(0, len(data), 5):
                self.b.sendall(data[i:i + 5])
                time.sleep(0.002)
        t = threading.Thread(target=feed)
        t.start()
        got, closed = self.recv(s)
        t.join()
        self.assertEqual((got, closed), (msg.decode(), False))

    def test_chunked_sizes_are_octets(self):
        s = make_session(self.a, chunked=True)
        msg = "<d>Hà Nội</d>".encode()                 # multibyte characters
        self.b.sendall(chunked(msg, parts=2))
        self.assertEqual(self.recv(s), (msg.decode(), False))

    def test_hello_deadline(self):
        s = make_session(self.a)
        t0 = time.time()
        self.assertEqual(self.recv(s, deadline=time.time() + 0.3), (None, False))
        self.assertLess(time.time() - t0, 2)

    def test_size_limit_closes_session_fast(self):
        s = make_session(self.a)
        audit = FakeAudit()
        stop = threading.Event()

        def feed():
            chunk = b"A" * 65536
            try:
                while not stop.is_set():
                    self.b.sendall(chunk)
            except OSError:
                pass
        t = threading.Thread(target=feed, daemon=True)
        t.start()
        t0 = time.time()
        with mock.patch.object(ns, "get_tamper_logger", lambda: audit):
            got = self.recv(s)
        elapsed = time.time() - t0
        stop.set()
        self.a.close()
        self.assertEqual(got, (None, True))
        self.assertGreater(len(s.buffer), ns.MAX_FRAME_BYTES)
        self.assertLess(len(s.buffer), ns.MAX_FRAME_BYTES + 65536 + 1)
        self.assertLess(elapsed, 3, "framing must not rescan the buffer (quadratic)")
        self.assertEqual(len(audit.events), 1)


def _run(*cmd, cwd):
    subprocess.run(cmd, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerFrontEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl CLI not available")
        cls.d = d = tempfile.mkdtemp(prefix="dos-pki-")
        _run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt",
             "-days", "1", "-subj", "/CN=Test-CA/O=T/OU=Network", cwd=d)
        with open(os.path.join(d, "san.ext"), "w") as f:
            f.write("subjectAltName=IP:127.0.0.1,DNS:localhost\n")
        for name, subject, ext in (("server", "/CN=localhost/O=T/OU=NETCONF", "san.ext"),
                                   ("client", "/CN=sdnc.test/O=T/OU=SDNC", None)):
            _run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr",
                 "-subj", subject, cwd=d)
            cmd = ["openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                   "-CAcreateserial", "-out", f"{name}.crt", "-days", "1"] + (["-extfile", ext] if ext else [])
            _run(*cmd, cwd=d)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def start_server(self, max_conn=256, hs_timeout=1.0):
        port = _free_port()
        out = io.StringIO()
        with redirect_stdout(out):
            server = srv.NetconfTLSServer(listen_port=port, listen_host="127.0.0.1",
                                          cert_file=f"{self.d}/server.crt", key_file=f"{self.d}/server.key",
                                          ca_file=f"{self.d}/ca.crt", require_client_cert=True)
        p1 = mock.patch.object(srv, "MAX_CONNECTIONS", max_conn)
        p2 = mock.patch.object(srv, "HANDSHAKE_TIMEOUT_S", hs_timeout)
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)

        def run():
            with redirect_stdout(out):
                server.start()
        threading.Thread(target=run, daemon=True).start()
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.05)
        time.sleep(0.1)
        return port

    def handshake(self, port, timeout=3):
        ctx = ssl.create_default_context(cafile=f"{self.d}/ca.crt")
        ctx.check_hostname = False
        ctx.load_cert_chain(f"{self.d}/client.crt", f"{self.d}/client.key")
        raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s = ctx.wrap_socket(raw)
        s.close()

    def test_silent_connection_does_not_block_handshakes(self):
        port = self.start_server(hs_timeout=5)
        idle = socket.create_connection(("127.0.0.1", port))
        self.addCleanup(idle.close)
        time.sleep(0.2)
        t0 = time.time()
        self.handshake(port)                              # was blocked until the idle client left
        self.assertLess(time.time() - t0, 2)

    def test_silent_connection_closed_after_timeout(self):
        port = self.start_server(hs_timeout=1)
        idle = socket.create_connection(("127.0.0.1", port))
        self.addCleanup(idle.close)
        idle.settimeout(5)
        t0 = time.time()
        self.assertEqual(idle.recv(1), b"")              # server closed it
        self.assertLess(time.time() - t0, 3)

    def test_connection_limit(self):
        port = self.start_server(max_conn=2, hs_timeout=2)
        held = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]
        for h in held:
            self.addCleanup(h.close)
        time.sleep(0.2)
        extra = socket.create_connection(("127.0.0.1", port))
        self.addCleanup(extra.close)
        extra.settimeout(1.5)
        self.assertEqual(extra.recv(1), b"")             # closed at once: limit reached
        time.sleep(2.5)                                   # held connections time out, slots are released
        self.handshake(port)


if __name__ == "__main__":
    unittest.main()
