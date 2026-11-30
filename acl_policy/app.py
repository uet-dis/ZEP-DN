#!/usr/bin/env python3
"""
NETCONF-gNMI Adapter with Multi-Client Certificate Support
"""

import sys
import os

# Import core components
# Add the current directory to Python path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netconf.netconfserver import NetconfTLSServer

# Import role management
from sam.role_policy import  get_policy_engine
from sam.session_context import get_session_manager, warn_if_security_bypassed
from gnmi.gnmi_pool import get_gnmi_pool
from sam.role_api import create_role_api

# Import tampering detection logger
from tamper_logger import get_tamper_logger


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='NETCONF-gNMI Adapter with Multi-Client Certificate Support',
        formatter_class=argparse.RawDescriptionHelpFormatter,

    )
    
    # SONiC gNMI connection
    parser.add_argument('--sonic-host', default=os.environ.get('SONIC_HOST'),
                        help='SONiC device address (default: $SONIC_HOST)')
    parser.add_argument('--gnmi-port', type=int, default=50051, 
                        help='SONiC gNMI port (default: 50051)')
    parser.add_argument('--sonic-user', default='admin',
                        help='SONiC username for gNMI auth (default: admin)')
    parser.add_argument('--sonic-pass', default=os.environ.get('SONIC_PASS'),
                        help='SONiC password for gNMI auth')
    
    # NETCONF server
    parser.add_argument('--port', type=int, default=6513, 
                        help='NETCONF TLS listen port (default: 6513)')
    parser.add_argument('--listen', default=os.environ.get('NETCONF_LISTEN', '127.0.0.1'),
                        help='NETCONF listen address (default: $NETCONF_LISTEN or 127.0.0.1, i.e. reachable only '
                             'through the co-located OpenZiti tunneler: clients must pass the overlay AND the PEP)')
    parser.add_argument('--cert', default=None,
                        help='NETCONF server certificate')
    parser.add_argument('--key', default=None,
                        help='NETCONF server private key')
    parser.add_argument('--ca', default=None,
                        help='CA certificate for client verification')
    parser.add_argument('--require-client-cert', action='store_true', default=True,
                        help='Require client certificates for role-based access (default: True)')
    parser.add_argument('--no-require-client-cert', action='store_false', dest='require_client_cert',
                        help='Do not require client certificates (will default to operator role)')
    
    # Role management
    parser.add_argument('--api-port', type=int, default=8080,
                        help='Role API port (default: 8080, includes tampering detection logs)')
    parser.add_argument('--api-listen', default=os.environ.get('ROLE_API_LISTEN', '127.0.0.1'),
                        help='Role API listen address (default: $ROLE_API_LISTEN or 127.0.0.1); 127.0.0.1 keeps the '
                             'policy API off the network (administrators reach it on the PEP host or through a tunnel)')
    
    # Certificate directory
    parser.add_argument('--cert-dir', default='./certificate',
                        help='Base certificate directory')
    
    args = parser.parse_args()
    if not args.sonic_host:
        parser.error("--sonic-host or SONIC_HOST is required")
    
    # Initialize tampering detection logger
    tamper_logger = get_tamper_logger()
    warn_if_security_bypassed(tamper_logger)
    tamper_logger.log("system", "startup", "NETCONF-gNMI Adapter initializing", severity="info")
    
    # Initialize policy engine
    policy = get_policy_engine(args.cert_dir)
    tamper_logger.log("policy", "initialize", f"Policy engine initialized from {args.cert_dir}", severity="info")

    # YANG validator for edit-config payloads (fail closed: edit-config is rejected if it cannot load)
    import yang_validate
    yang_err = yang_validate.init()
    if yang_err:
        print(f"WARNING: YANG validator not available, every edit-config will be rejected: {yang_err}")
        tamper_logger.log("yang", "initialize_failed", f"YANG validator not available: {yang_err}", severity="error")
    else:
        tamper_logger.log("yang", "initialize", "YANG validator loaded (openconfig-acl closure)", severity="info")
    
    # Initialize session context manager
    session_manager = get_session_manager(policy)
    tamper_logger.log("session", "initialize", "Session manager initialized", severity="info")
    
    # Determine server certificate (use same defaults as NetconfTLSServer)
    cert_file = args.cert or './certificate/adapter/netconf/server.crt'
    key_file = args.key or './certificate/adapter/netconf/server.key'
    ca_file = args.ca or './certificate/adapter/netconf/trustedCertificates.crt'
    print(ca_file)
    # Verify server certificates
    if not os.path.exists(cert_file) or not os.path.exists(key_file):
        print("ERROR: NETCONF server certificates not found!")
        print(f"       Expected: {cert_file}")
        print(f"                 {key_file}")
        print("\nProvide the NETCONF server certificate, key and CA bundle (--cert/--key/--ca or --cert-dir).")
        sys.exit(1)
    
    # Initialize gNMI connection pool
    print(f"\n{'='*80}")
    print(f"Initializing gNMI Connection Pool")
    print(f"{'='*80}")
    print(f"SONiC Target: {args.sonic_host}:{args.gnmi_port}")
    
    gnmi_pool = get_gnmi_pool(
        host=args.sonic_host,
        port=args.gnmi_port,
        username=args.sonic_user,
        password=args.sonic_pass,
        policy_engine=policy
    )
    tamper_logger.log("gnmi", "initialize", f"gNMI pool initialized for {args.sonic_host}:{args.gnmi_port}", severity="info")
    
    # Connect all roles that have valid credentials
    connection_results = gnmi_pool.connect_all()
    
    connected_roles = [role for role, success in connection_results.items() if success]
    failed_roles = [role for role, success in connection_results.items() if not success]
    
    # Log connection results
    for role in connected_roles:
        tamper_logger.log("gnmi", "connect", f"Role {role.value} connected successfully", severity="info")
    for role in failed_roles:
        tamper_logger.log("gnmi", "connect_failed", f"Role {role.value} failed to connect", severity="warning")
    
    if not connected_roles:
        print(f"\n{'='*80}")
        print(f"ERROR: No gNMI connections established!")
        print(f"       Check SONiC is reachable and certificates are valid.")
        print(f"{'='*80}\n")
        tamper_logger.log("gnmi", "error", "No gNMI connections established", severity="error")
        sys.exit(1)
    
    print(f"\n[gNMI Pool] Summary:")
    for role in connected_roles:
        print(f"  ✓ {role.value}: connected")
    for role in failed_roles:
        print(f"  ✗ {role.value}: not connected (credentials missing or connection failed)")
    
    # Print startup info
    print(f"\n{'='*80}")
    print(f"NETCONF-gNMI Adapter with Multi-Client Certificate Support")
    print(f"{'='*80}")
    print(f"NETCONF Server: {args.listen}:{args.port}")
    print(f"gNMI Pool: {args.sonic_host}:{args.gnmi_port}")
    print(f"Role API: https://{args.api_listen}:{args.api_port} (mTLS)")
    print(f"\nPolicies:")
    for onap_role, policy_data in policy.get_all_policies().items():
        allowed = ', '.join(policy_data['allowed_sonic_roles'])
        default = policy_data['default_sonic_role']
        print(f"  ONAP {onap_role} → SONiC [{allowed}] (default: {default})")
    print(f"{'='*80}\n")
    
    # Start role management API (with extended endpoints including tampering logs)
    role_api = create_role_api(
        port=args.api_port,
        bind=args.api_listen,
        service_account=None,  # Not using single service account anymore
        policy_engine=policy,
        session_manager=session_manager,  # Pass session manager for multi-client mode
        gnmi_pool=gnmi_pool,  # Pass gNMI pool for interface queries
        on_reconnect_gnmi=None,  # Pool manages connections
        # mTLS with the NETCONF server certificate and client CA (CWE-306 fix)
        cert_file=cert_file,
        key_file=key_file,
        ca_file=ca_file
    )
    tamper_logger.log("api", "start", f"Role management API started on port {args.api_port} (includes tampering detection logs)", severity="info")
    
    # Create NETCONF server with multi-client support
    server = NetconfTLSServer(
        listen_port=args.port,
        listen_host=args.listen,
        cert_file=cert_file,
        key_file=key_file,
        ca_file=ca_file if os.path.exists(ca_file) else None,
        require_client_cert=args.require_client_cert,
        gnmi_pool=gnmi_pool,
        session_manager=session_manager
    )
    tamper_logger.log("netconf", "initialize", f"NETCONF server initialized on port {args.port}", severity="info")
    
    try:
        tamper_logger.log("netconf", "start", "NETCONF server started, listening for connections", severity="info")
        server.start()
    except KeyboardInterrupt:
        print("\n\nShutting down...")
        tamper_logger.log("system", "shutdown", "Shutting down NETCONF-gNMI Adapter", severity="info")
        gnmi_pool.close_all()
        role_api.stop()
        sys.exit(0)


if __name__ == '__main__':
    main()
