#!/usr/bin/env python3
"""
Session Context Manager - Per-Session Role Management

Each NETCONF client connection has its own session context that:
1. Extracts ONAP role from client certificate
2. Determines allowed SONiC roles based on policy
3. Provides access to the appropriate gNMI client
"""

import os
import threading
from typing import Dict, Optional, Callable
from dataclasses import dataclass
from sam.role_policy import (
    RolePolicyEngine, get_policy_engine,
    OnapRole, SonicRole, CertCredentials
)

# Security bypass via env: SECURITY_BYPASS=1 or SECURITY_BYPASS=true
def is_security_bypassed() -> bool:
    return os.environ.get('SECURITY_BYPASS', '').lower() in ('1', 'true', 'yes')


def warn_if_security_bypassed(audit_logger=None) -> bool:
    """Called once at start-up: SECURITY_BYPASS disables certificate-role checks and PEP authorization
    (experiment flag for the 'no secure framework' measurements). Make that impossible to miss."""
    if not is_security_bypassed():
        return False
    banner = "!" * 78
    print(f"{banner}\n!! WARNING: SECURITY_BYPASS is enabled - every client is treated as ADMIN and the PEP\n"
          f"!! does NOT authorize requests. Experiment mode only; unset SECURITY_BYPASS for normal use.\n{banner}",
          flush=True)
    if audit_logger is not None:
        try:
            audit_logger.log("system", "security_bypass",
                             "SECURITY_BYPASS enabled: certificate-role checks and PEP authorization are disabled",
                             severity="critical", is_tampering=True)
        except Exception:
            pass
    return True


@dataclass
class SessionContext:
    """
    Context for a single NETCONF client session.
    
    Contains:
    - ONAP role (from client certificate)
    - Current SONiC role
    - Allowed SONiC roles (from policy)
    - Client address for logging
    """
    client_addr: tuple
    onap_role: OnapRole
    sonic_role: SonicRole
    allowed_sonic_roles: list
    client_cn: str = None
    client_ou: str = None
    
    def can_use_role(self, role: SonicRole) -> bool:
        """Check if this session can use the given SONiC role"""
        return role in self.allowed_sonic_roles
    
    def to_dict(self) -> dict:
        return {
            "client_addr": f"{self.client_addr[0]}:{self.client_addr[1]}",
            "client_cn": self.client_cn,
            "client_ou": self.client_ou,
            "onap_role": self.onap_role.value,
            "sonic_role": self.sonic_role.value,
            "allowed_sonic_roles": [r.value for r in self.allowed_sonic_roles]
        }


# SDN-C trusted OUs - separate lists for different access levels
TRUSTED_ADMIN_OUS    = {'internal', 'sdnc'}  # OUs with full admin access
TRUSTED_OPERATOR_OUS = {'aws'}               # OUs with read-only operator access
# Any other OU (untrusted) will have NO access


def extract_onap_role_from_cert(cert: dict) -> Optional[OnapRole]:
    """
    Extract ONAP role from client certificate based on OU.
    
    Example: 
    Role-based access control:
    - OU=internal or sdnc (admin trusted) → ADMIN role (can use SONiC admin or operator)
    - OU=aws (operator trusted)          → OPERATOR role (can only use SONiC operator)
    - OU=other (untrusted)          → NO ACCESS (rejected)
    
    This allows internal clients full access, cloud clients read-only,
    and rejects untrusted clients.
    
    If SECURITY_BYPASS=1, returns ADMIN without certificate validation.
    
    Returns None if no valid certificate or untrusted OU.
    """
    # Security bypass mode - grant ADMIN without cert check
    if is_security_bypassed():
        print("[Auth] SECURITY_BYPASS enabled → ADMIN access (no cert validation)")
        return OnapRole.ADMIN
    
    if not cert:
        return None
    
    # Extract subject fields
    subject = {}
    ous = []
    for rdn in cert.get('subject', ()):
        for key, value in rdn:
            subject[key] = value
            if key == 'organizationalUnitName':
                ous.append(value)

    # Exactly one OU: a certificate carrying several OUs is ambiguous (previously the
    # last one silently won, e.g. OU=aws + OU=sdnc -> admin), so it is rejected.
    if len(ous) > 1:
        print(f"[Auth] Certificate has {len(ous)} OU values {ous} → ambiguous → NO ACCESS")
        return None

    ou = subject.get('organizationalUnitName', '').lower()
    cn = subject.get('commonName', '')
    
    # Check OU for trusted access levels
    # OU in admin list → ADMIN (full access)
    if ou in TRUSTED_ADMIN_OUS:
        print(f"[Auth] Certificate OU='{ou}' is admin-trusted → ADMIN access")
        return OnapRole.ADMIN
    
    # OU in operator list → OPERATOR (read-only access)
    elif ou in TRUSTED_OPERATOR_OUS:
        print(f"[Auth] Certificate OU='{ou}' is operator-trusted → OPERATOR access")
        return OnapRole.OPERATOR

    # OU exists but not in any trusted list → NO ACCESS
    elif ou:
        print(f"[Auth] Certificate OU='{ou}' is UNTRUSTED → NO ACCESS")
        return None
    
    # No OU - reject for security (no fallback to CN)
    print(f"[Auth] No OU in certificate → NO ACCESS")
    return None


class SessionContextManager:
    """
    Manages session contexts for all active NETCONF connections.
    
    Responsibilities:
    - Create session context when client connects
    - Extract ONAP role from client certificate
    - Apply policy to determine allowed SONiC roles
    - Track active sessions
    """
    
    def __init__(self, policy_engine: RolePolicyEngine = None):
        self._policy = policy_engine or get_policy_engine()
        self._sessions: Dict[tuple, SessionContext] = {}
        self._lock = threading.Lock()
    
    def create_session(self, client_addr: tuple, client_cert: dict = None) -> SessionContext:
        """
        Create a new session context for a client connection.
        
        Args:
            client_addr: (ip, port) tuple
            client_cert: Client certificate dict from SSL socket
        
        Returns:
            SessionContext for this client
        """
        # Extract ONAP role from certificate
        onap_role = extract_onap_role_from_cert(client_cert)
        if onap_role is None:
            # No certificate or untrusted - REJECT connection
            print(f"[Session] {client_addr} - No valid certificate or untrusted OU - ACCESS DENIED")
            raise ValueError("Access denied: No valid certificate or untrusted organizational unit")
        
        # Get client CN for logging
        client_cn = client_ou = None
        if client_cert:
            for rdn in client_cert.get('subject', ()):
                for key, value in rdn:
                    if key == 'commonName':
                        client_cn = value
                    elif key == 'organizationalUnitName':
                        client_ou = value              # exactly one OU (checked above)
        
        # Get allowed roles from policy
        allowed_roles = self._policy.get_allowed_roles(onap_role)
        default_role = self._policy.get_default_role(onap_role)
        
        if not allowed_roles:
            # Fallback if no policy defined
            allowed_roles = [SonicRole.OPERATOR]
            default_role = SonicRole.OPERATOR
        
        # Create session context
        context = SessionContext(
            client_addr=client_addr,
            onap_role=onap_role,
            sonic_role=default_role,
            allowed_sonic_roles=allowed_roles,
            client_cn=client_cn,
            client_ou=client_ou
        )
        
        with self._lock:
            self._sessions[client_addr] = context
        
        print(f"[Session] {client_addr} - Created context:")
        print(f"          CN: {client_cn or 'N/A'}")
        print(f"          ONAP role: {onap_role.value}")
        print(f"          SONiC role: {default_role.value}")
        print(f"          Allowed: {[r.value for r in allowed_roles]}")
        
        return context
    
    def get_session(self, client_addr: tuple) -> Optional[SessionContext]:
        """Get session context for a client"""
        with self._lock:
            return self._sessions.get(client_addr)
    
    def remove_session(self, client_addr: tuple):
        """Remove session when client disconnects"""
        with self._lock:
            if client_addr in self._sessions:
                del self._sessions[client_addr]
                print(f"[Session] {client_addr} - Session removed")
    
    # def switch_sonic_role(self, client_addr: tuple, new_role: SonicRole) -> bool:
    #     """
    #     Switch SONiC role for a session (if allowed by policy).
        
    #     Returns True if switch was successful.
    #     """
    #     with self._lock:
    #         context = self._sessions.get(client_addr)
    #         if not context:
    #             return False
            
    #         if new_role not in context.allowed_sonic_roles:
    #             print(f"[Session] {client_addr} - Role switch denied: "
    #                   f"{new_role.value} not allowed for ONAP {context.onap_role.value}")
    #             return False
            
    #         old_role = context.sonic_role
    #         context.sonic_role = new_role
    #         print(f"[Session] {client_addr} - SONiC role: {old_role.value} → {new_role.value}")
    #         return True
    
    def get_all_sessions(self) -> list:
        """Get info about all active sessions"""
        with self._lock:
            return [ctx.to_dict() for ctx in self._sessions.values()]
    
    def count(self) -> int:
        """Get number of active sessions"""
        with self._lock:
            return len(self._sessions)


# Global singleton
_session_manager: Optional[SessionContextManager] = None

def get_session_manager(policy_engine: RolePolicyEngine = None) -> SessionContextManager:
    """Get global session context manager"""
    global _session_manager
    if _session_manager is None:
        _session_manager = SessionContextManager(policy_engine)
    return _session_manager

