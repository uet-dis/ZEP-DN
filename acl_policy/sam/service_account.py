#!/usr/bin/env python3
"""
Service Account Manager - Dynamic Role Switching for gNMI Client

Manages the service account used to connect to SONiC via gNMI.
Supports runtime role switching between admin and operator roles.

Flow:
1. SDN-C authenticates to NETCONF server (ONAP admin role)
2. Service Account manages which SONiC credentials (admin/operator) to use
3. Role can be switched at runtime via API without reconnecting SDN-C
"""

import os
import threading
from typing import Optional, Callable, Dict, Any
from dataclasses import dataclass
from role_policy import (
    RolePolicyEngine, get_policy_engine,
    OnapRole, SonicRole, CertCredentials
)


@dataclass
class RoleChangeEvent:
    """Event emitted when role changes"""
    previous_role: SonicRole
    new_role: SonicRole
    success: bool
    error: Optional[str] = None


class ServiceAccount:
    """
    Service Account for SONiC gNMI access.
    
    Manages:
    - Current active SONiC role (admin or operator)
    - Role switching with validation
    - Credential retrieval for gNMI client
    - Event callbacks for role changes
    """
    
    def __init__(self, 
                 onap_role: OnapRole = OnapRole.ADMIN,
                 initial_sonic_role: SonicRole = None,
                 cert_base_dir: str = None,
                 on_role_change: Callable[[RoleChangeEvent], None] = None):
        """
        Initialize service account.
        
        Args:
            onap_role: The ONAP role this service account represents
            initial_sonic_role: Initial SONiC role (default: from policy)
            cert_base_dir: Base directory for certificates
            on_role_change: Callback when role changes
        """
        self._lock = threading.Lock()
        self._policy = get_policy_engine(cert_base_dir)
        self._onap_role = onap_role
        self._on_role_change = on_role_change
        
        # Set initial role
        if initial_sonic_role:
            if not self._policy.can_assume_role(onap_role, initial_sonic_role):
                raise ValueError(
                    f"ONAP role {onap_role.value} cannot assume SONiC role {initial_sonic_role.value}"
                )
            self._current_role = initial_sonic_role
        else:
            self._current_role = self._policy.get_default_role(onap_role)
        
        if not self._current_role:
            raise ValueError(f"No default role defined for ONAP role {onap_role.value}")
        
        print(f"[ServiceAccount] Initialized with ONAP role: {onap_role.value}")
        print(f"[ServiceAccount] Current SONiC role: {self._current_role.value}")
        print(f"[ServiceAccount] Allowed roles: {[r.value for r in self._policy.get_allowed_roles(onap_role)]}")
    
    @property
    def current_role(self) -> SonicRole:
        """Get current SONiC role"""
        with self._lock:
            return self._current_role
    
    @property
    def onap_role(self) -> OnapRole:
        """Get ONAP role"""
        return self._onap_role
    
    def get_credentials(self) -> CertCredentials:
        """Get current SONiC credentials based on active role"""
        with self._lock:
            return self._policy.get_sonic_credentials(self._current_role)
    
    def get_onap_credentials(self) -> CertCredentials:
        """Get ONAP NETCONF server credentials"""
        return self._policy.get_onap_credentials(self._onap_role)
    
    def get_allowed_roles(self) -> list:
        """Get list of roles this account can switch to"""
        return [r.value for r in self._policy.get_allowed_roles(self._onap_role)]
    
    def switch_role(self, new_role: SonicRole) -> RoleChangeEvent:
        """
        Switch to a different SONiC role.
        
        Args:
            new_role: The new SONiC role to switch to
            
        Returns:
            RoleChangeEvent with result
        """
        with self._lock:
            previous_role = self._current_role
            
            # Check if allowed
            if not self._policy.can_assume_role(self._onap_role, new_role):
                event = RoleChangeEvent(
                    previous_role=previous_role,
                    new_role=new_role,
                    success=False,
                    error=f"ONAP role {self._onap_role.value} cannot assume SONiC role {new_role.value}"
                )
                print(f"[ServiceAccount] ✗ Role switch denied: {event.error}")
                return event
            
            # Check if credentials exist
            creds = self._policy.get_sonic_credentials(new_role)
            if not creds.exists():
                event = RoleChangeEvent(
                    previous_role=previous_role,
                    new_role=new_role,
                    success=False,
                    error=f"Credentials not found for role {new_role.value}: {creds.cert_file}"
                )
                print(f"[ServiceAccount] ✗ Role switch failed: {event.error}")
                return event
            
            # Switch role
            self._current_role = new_role
            event = RoleChangeEvent(
                previous_role=previous_role,
                new_role=new_role,
                success=True
            )
            
            print(f"[ServiceAccount] ✓ Role switched: {previous_role.value} → {new_role.value}")
            print(f"[ServiceAccount]   New credentials: {creds.cert_file}")
        
        # Notify callback outside lock
        if self._on_role_change:
            self._on_role_change(event)
        
        return event
    
    def switch_to_admin(self) -> RoleChangeEvent:
        """Shortcut to switch to admin role"""
        return self.switch_role(SonicRole.ADMIN)
    
    def switch_to_operator(self) -> RoleChangeEvent:
        """Shortcut to switch to operator role"""
        return self.switch_role(SonicRole.OPERATOR)
    
    def get_status(self) -> Dict[str, Any]:
        """Get current status as dict"""
        creds = self.get_credentials()
        return {
            "onap_role": self._onap_role.value,
            "sonic_role": self._current_role.value,
            "allowed_roles": self.get_allowed_roles(),
            "credentials": {
                "cert": creds.cert_file,
                "key": creds.key_file,
                "ca": creds.ca_cert,
                "exists": creds.exists()
            }
        }


# Global singleton instance
_service_account: Optional[ServiceAccount] = None


def get_service_account(
    onap_role: OnapRole = OnapRole.ADMIN,
    initial_sonic_role: SonicRole = None,
    cert_base_dir: str = None,
    on_role_change: Callable[[RoleChangeEvent], None] = None
) -> ServiceAccount:
    """
    Get or create global service account instance.
    
    First call creates the instance, subsequent calls return the same instance.
    """
    global _service_account
    if _service_account is None:
        _service_account = ServiceAccount(
            onap_role=onap_role,
            initial_sonic_role=initial_sonic_role,
            cert_base_dir=cert_base_dir,
            on_role_change=on_role_change
        )
    return _service_account


def reset_service_account():
    """Reset global service account (useful for testing)"""
    global _service_account
    _service_account = None

