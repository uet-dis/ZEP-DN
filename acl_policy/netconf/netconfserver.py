#!/usr/bin/env python3
"""
NETCONF over TLS Server with Multi-Client Certificate Support

Accepts connections from multiple SDN-C clients, each with their own certificate.
Client certificate determines ONAP role (admin/operator), which determines
allowed SONiC roles via policy.
"""

import errno
import os
import sys
import ssl
import socket
import threading
import time
from typing import Optional
from netconf_gnmi_adapter import NetconfGnmiAdapter
from netconf.netconf_session import NetconfSession

# DoS hardening (CWE-400/770): the TLS handshake runs in the connection's own thread with a timeout, so a
# client (or an overlay tunneler) that connects and stays silent cannot block the accept loop; the number of
# concurrent connections is capped below the process file-descriptor limit; accept() errors such as EMFILE
# back off instead of spinning.
HANDSHAKE_TIMEOUT_S = float(os.environ.get("NETCONF_HANDSHAKE_TIMEOUT", "10"))
MAX_CONNECTIONS = int(os.environ.get("NETCONF_MAX_CONNECTIONS", "256"))
ACCEPT_BACKOFF_S = 0.1


class NetconfTLSServer:
    """
    TLS-based NETCONF server (RFC 7589) with multi-client support.
    
    Features:
    - Accepts multiple client certificates (admin, operator)
    - Extracts ONAP role from client certificate CN/OU
    - Per-session role context
    - gNMI connection pool for different SONiC roles
    """
    
    def __init__(self, 
                 listen_port: int = 6513,
                 listen_host: str = '0.0.0.0',
                 cert_file: str = './certificate/adapter/netconf/server.crt',
                 key_file: str = './certificate/adapter/netconf/server.key',
                 ca_file: Optional[str] = None,
                 require_client_cert: bool = True,
                 adapter: NetconfGnmiAdapter = None,
                 gnmi_pool = None,
                 session_manager = None):
        """
        Initialize NETCONF TLS server.
        
        Args:
            listen_port: Port to listen on (default: 6513)
            cert_file: Server certificate
            key_file: Server private key
            ca_file: CA certificate for client verification
            require_client_cert: Whether to require client certificates
            adapter: NetconfGnmiAdapter instance (for backward compat)
            gnmi_pool: GnmiConnectionPool instance (for multi-role support)
            session_manager: SessionContextManager instance
        """
        self.listen_port = listen_port
        self.listen_host = listen_host   # 127.0.0.1 behind the overlay tunneler (two enforcement layers)
        self.cert_file = cert_file
        self.key_file = key_file
        self.ca_file = ca_file
        self.require_client_cert = require_client_cert
        
        # gNMI backend
        self.adapter = adapter
        self.gnmi_pool = gnmi_pool
        self.session_manager = session_manager
        
        # Verify server certificate files
        if not os.path.exists(cert_file):
            raise FileNotFoundError(f"Server certificate not found: {cert_file}")
        if not os.path.exists(key_file):
            raise FileNotFoundError(f"Server private key not found: {key_file}")
        
        print(f"[TLS] Server certificate: {cert_file}")
        print(f"[TLS] Server private key: {key_file}")
        if ca_file:
            print(f"[TLS] CA file for client verification: {ca_file}")
        print(f"[TLS] Client certificate required: {require_client_cert}")
    
    def create_ssl_context(self):
        """Create SSL context for TLS server with client cert support"""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        
        # Load server certificate
        context.load_cert_chain(certfile=self.cert_file, keyfile=self.key_file)
        
        # Configure client certificate verification
        # Three modes:
        # 1. CERT_REQUIRED - require client cert (for mTLS role-based access)
        # 2. CERT_OPTIONAL - request but don't require (can still get cert if sent)
        # 3. CERT_NONE - don't request client cert at all
        if self.ca_file and os.path.exists(self.ca_file):
            context.load_verify_locations(cafile=self.ca_file)
            if self.require_client_cert:
                # Mode 1: Require client certificate for role-based access
                context.verify_mode = ssl.CERT_REQUIRED
                print(f"[TLS] Client certificate: REQUIRED (mTLS enabled)")
            else:
                # Mode 2: Request but don't require - still get cert if client sends it
                context.verify_mode = ssl.CERT_OPTIONAL
                print(f"[TLS] Client certificate: OPTIONAL (will use if provided)")
        else:
            # Mode 3: No CA file - can't verify client certs
            context.verify_mode = ssl.CERT_NONE
            print(f"[TLS] Client certificate: NONE (no CA file for verification)")
        
        # Secure ciphers
        context.set_ciphers('ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:!aNULL:!MD5:!DSS')
        context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
        
        return context
    
    def _extract_client_info(self, client_socket) -> tuple:
        """Extract client certificate info"""
        cert = None
        cn = None
        ou = None
        
        try:
            cert = client_socket.getpeercert()
            if cert:
                for rdn in cert.get('subject', ()):
                    for key, value in rdn:
                        if key == 'commonName':
                            cn = value
                        elif key == 'organizationalUnitName':
                            ou = value
        except Exception:
            pass
        
        return cert, cn, ou
    
    def handle_client(self, client_socket, client_addr):
        """Handle client connection with session context"""
        session_context = None
        
        try:
            print(f"\n{'='*80}")
            print(f"[CONNECTION] New NETCONF client from {client_addr}")
            print(f"{'='*80}")
            
            # Configure TCP socket
            try:
                client_socket.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                client_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
                client_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 30)
                client_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 9)
                client_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception as e:
                print(f"[{client_addr}] WARNING: Could not set socket options: {e}")
            
            # Extract client certificate
            cert, cn, ou = self._extract_client_info(client_socket)
            
            if cert:
                print(f"[{client_addr}] Client certificate:")
                print(f"             CN: {cn or 'N/A'}")
                print(f"             OU: {ou or 'N/A'}")
            else:
                print(f"[{client_addr}] No client certificate provided")
            
            # Create session context (determines ONAP role from cert)
            if self.session_manager:
                session_context = self.session_manager.create_session(client_addr, cert)
                print(f"[{client_addr}] Session context created:")
                print(f"             ONAP role: {session_context.onap_role.value}")
                print(f"             SONiC role: {session_context.sonic_role.value}")
                print(f"             Allowed: {[r.value for r in session_context.allowed_sonic_roles]}")
            
            # Get appropriate gNMI client
            gnmi_client = None
            if self.gnmi_pool and session_context:
                gnmi_client = self.gnmi_pool.get_client(session_context.sonic_role)
                if gnmi_client:
                    print(f"[{client_addr}] Using gNMI {session_context.sonic_role.value} connection")
                else:
                    print(f"[{client_addr}] WARNING: No gNMI connection for {session_context.sonic_role.value}")
            
            # Create adapter for this session
            if gnmi_client:
                session_adapter = NetconfGnmiAdapter(gnmi_client=gnmi_client, session_context=session_context)
            else:
                session_adapter = self.adapter  # Fallback to shared adapter
            
            if session_adapter is None:
                print(f"[{client_addr}] ERROR: No gNMI adapter available")
                return
            
            # Start NETCONF session
            print(f"[{client_addr}] Starting NETCONF session...")
            session = NetconfSession(client_socket, session_adapter, client_addr, session_context=session_context)
            session.run()
            
        except Exception as e:
            print(f"[{client_addr}] Client error: {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()
        finally:
            # Cleanup session context
            if self.session_manager and session_context:
                self.session_manager.remove_session(client_addr)
            
            try:
                client_socket.close()
            except:
                pass
            print(f"[{client_addr}] ✓ Connection closed")
    
    def start(self):
        """Start NETCONF TLS server"""
        ssl_context = self.create_ssl_context()
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.listen_host, self.listen_port))
        sock.listen(128)
        self.listen_socket = sock
        
        print(f"\n{'='*80}")
        print(f"NETCONF over TLS Server (Multi-Client Certificate Support)")
        print(f"{'='*80}")
        print(f"Listening on {self.listen_host}:{self.listen_port}")
        print(f"Server certificate: {self.cert_file}")
        print(f"Client cert required: {self.require_client_cert}")
        if self.gnmi_pool:
            status = self.gnmi_pool.get_status()
            print(f"gNMI Pool: {status['host']}:{status['port']}")
            for role, info in status['connections'].items():
                status_str = "✓ connected" if info['connected'] else "✗ not connected"
                print(f"  - {role}: {status_str}")
        print(f"{'='*80}\n")
        print("Waiting for SDN-C connections...\n")
        print(f"[DEBUG] About to enter accept() loop...")
        sys.stdout.flush()
        
        slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        last_accept_error = 0.0
        while True:
            try:
                try:
                    client, addr = sock.accept()
                except OSError as e:
                    if e.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                        if time.time() - last_accept_error > 5:      # log at most every 5 s
                            print(f"[SERVER] accept() failed: {e} - backing off")
                            last_accept_error = time.time()
                        time.sleep(ACCEPT_BACKOFF_S)
                        continue
                    raise

                if not slots.acquire(blocking=False):
                    print(f"[{addr}] ✗ Connection limit ({MAX_CONNECTIONS}) reached - connection closed")
                    client.close()
                    continue
                print(f"\n[{addr}] TCP connection accepted, starting TLS handshake...")
                threading.Thread(target=self._serve_connection, args=(client, addr, ssl_context, slots),
                                 daemon=True).start()

            except KeyboardInterrupt:
                print("\n\n[SERVER] Shutting down...")
                break
            except Exception as e:
                print(f"[SERVER] Error: {e}")
                time.sleep(ACCEPT_BACKOFF_S)

    def _serve_connection(self, client, addr, ssl_context, slots):
        """TLS handshake (bounded by HANDSHAKE_TIMEOUT_S) and NETCONF session of one connection."""
        try:
            try:
                client.settimeout(HANDSHAKE_TIMEOUT_S)
                tls_client = ssl_context.wrap_socket(client, server_side=True)
                tls_client.settimeout(None)               # the session sets its own timeouts
            except (ssl.SSLError, OSError) as e:          # includes socket.timeout
                print(f"[{addr}] ✗ TLS handshake FAILED: {e}")
                client.close()
                return
            tls_version = tls_client.version()
            cipher = tls_client.cipher()
            print(f"[{addr}] ✓ TLS handshake successful")
            print(f"[{addr}] Protocol: {tls_version}, Cipher: {cipher[0] if cipher else 'unknown'}")
            self.handle_client(tls_client, addr)
        except Exception as e:
            print(f"[{addr}] ✗ Connection error: {e}")
            try:
                client.close()
            except Exception:
                pass
        finally:
            slots.release()
