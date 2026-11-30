#!/usr/bin/env python3
"""
Role Policy Engine - Maps ONAP certificates to SONiC roles

"""

import os
import json
import threading
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from enum import Enum


class SonicRole(Enum):
    """
    SONiC gNMI access roles (CN-based).
    
    These are the actual gNMI roles on SONiC device:
    - ADMIN: Full access (CN=sonic-admin) - read/write operations
    - OPERATOR: Read-only (CN=sonic-operator) - GET operations only
    """
    ADMIN = "admin"
    OPERATOR = "operator"


class OnapRole(Enum):
    """
    ONAP SDN-C roles (OU-based from certificate).
    """
    ADMIN = "admin"       
    OPERATOR = "operator" 


@dataclass
class CertCredentials:
    """Certificate credentials for a role"""
    cert_file: str
    key_file: str
    ca_cert: str
    
    def exists(self) -> bool:
        """Check if all certificate files exist"""
        return all(os.path.exists(f) for f in [self.cert_file, self.key_file, self.ca_cert])
    
    def to_dict(self) -> dict:
        return {
            "cert_file": self.cert_file,
            "key_file": self.key_file,
            "ca_cert": self.ca_cert,
            "exists": self.exists()
        }
    
    def __repr__(self):
        return f"CertCredentials(cert={self.cert_file})"


@dataclass  
class RolePolicy:
    """Defines which SONiC roles an ONAP role can assume"""
    onap_role: OnapRole
    allowed_sonic_roles: List[SonicRole]
    default_sonic_role: SonicRole
    
    def can_assume(self, sonic_role: SonicRole) -> bool:
        """Check if this ONAP role can assume the given SONiC role"""
        return sonic_role in self.allowed_sonic_roles
    
    def to_dict(self) -> dict:
        return {
            "onap_role": self.onap_role.value,
            "allowed_sonic_roles": [r.value for r in self.allowed_sonic_roles],
            "default_sonic_role": self.default_sonic_role.value
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> 'RolePolicy':
        return cls(
            onap_role=OnapRole(data["onap_role"]),
            allowed_sonic_roles=[SonicRole(r) for r in data["allowed_sonic_roles"]],
            default_sonic_role=SonicRole(data["default_sonic_role"])
        )


class RolePolicyEngine:
    """
    Policy engine that manages role mappings and credentials.
    """
    
    # Base certificate directory
    CERT_BASE_DIR = "./certificate"
    
    # Default policies
    # ADMIN (OU=internal or sdnc) can use any SONiC role
    # OPERATOR (OU=aws) can only use operator
    DEFAULT_POLICIES = {
        OnapRole.ADMIN: RolePolicy(
            onap_role=OnapRole.ADMIN,
            allowed_sonic_roles=[SonicRole.ADMIN, SonicRole.OPERATOR],
            default_sonic_role=SonicRole.ADMIN
        ),
        OnapRole.OPERATOR: RolePolicy(
            onap_role=OnapRole.OPERATOR,
            allowed_sonic_roles=[SonicRole.OPERATOR],
            default_sonic_role=SonicRole.OPERATOR
        )
    }
    
    def __init__(self, cert_base_dir: str = None):
        self.cert_base_dir = cert_base_dir or self.CERT_BASE_DIR
        self._lock = threading.Lock()
        # Initialize with default policies (mutable copy)
        self._policies: Dict[OnapRole, RolePolicy] = dict(self.DEFAULT_POLICIES)
        

    
    def get_sonic_credentials(self, sonic_role: SonicRole) -> CertCredentials:
        """Get gNMI client credentials for SONiC role"""
        role_dir = os.path.join(self.cert_base_dir, "adapter","gnmi", sonic_role.value)
        return CertCredentials(
            cert_file=os.path.join(role_dir, "client.crt"),
            key_file=os.path.join(role_dir, "client.key"),
            ca_cert=os.path.join(role_dir, "trustedCertificates.crt")
        )
    
    def get_policy(self, onap_role: OnapRole) -> Optional[RolePolicy]:
        """Get policy for an ONAP role"""
        with self._lock:
            return self._policies.get(onap_role)
    
    def get_all_policies(self) -> Dict[str, dict]:
        """Get all policies as dict"""
        with self._lock:
            return {
                role.value: policy.to_dict() 
                for role, policy in self._policies.items()
            }
    
    def update_policy(self, onap_role: OnapRole, 
                      allowed_sonic_roles: List[SonicRole] = None,
                      default_sonic_role: SonicRole = None) -> RolePolicy:
        """
        Update policy for an ONAP role.
        
        Args:
            onap_role: The ONAP role to update
            allowed_sonic_roles: New list of allowed SONiC roles (optional)
            default_sonic_role: New default SONiC role (optional)
        Returns:
            Updated RolePolicy
        """
        with self._lock:
            current = self._policies.get(onap_role)
            
            if allowed_sonic_roles is None:
                allowed_sonic_roles = current.allowed_sonic_roles if current else [SonicRole.OPERATOR]
            
            if default_sonic_role is None:
                default_sonic_role = current.default_sonic_role if current else SonicRole.OPERATOR
            
            # Validate default is in allowed
            if default_sonic_role not in allowed_sonic_roles:
                default_sonic_role = allowed_sonic_roles[0] if allowed_sonic_roles else SonicRole.OPERATOR
            
            new_policy = RolePolicy(
                onap_role=onap_role,
                allowed_sonic_roles=allowed_sonic_roles,
                default_sonic_role=default_sonic_role
            )
            
            self._policies[onap_role] = new_policy
            print(f"[Policy] Updated: {onap_role.value} → {[r.value for r in allowed_sonic_roles]}")
            return new_policy
    
    # def set_policy_mapping(self, onap_role: OnapRole, sonic_roles: List[SonicRole]) -> RolePolicy:
    #     """
    #     Simple API to set which SONiC roles an ONAP role can use.
        
    #     Example:
    #         # ONAP operator can now use both admin and operator
    #         engine.set_policy_mapping(OnapRole.OPERATOR, [SonicRole.ADMIN, SonicRole.OPERATOR])
    #     """
    #     return self.update_policy(onap_role, allowed_sonic_roles=sonic_roles)
    
    def reset_to_defaults(self):
        """Reset all policies to defaults"""
        with self._lock:
            self._policies = dict(self.DEFAULT_POLICIES)
            print("[Policy] Reset to defaults")
    
    def can_assume_role(self, onap_role: OnapRole, sonic_role: SonicRole) -> bool:
        """Check if ONAP role can assume SONiC role"""
        policy = self.get_policy(onap_role)
        if not policy:
            return False
        return policy.can_assume(sonic_role)
    
    def get_allowed_roles(self, onap_role: OnapRole) -> List[SonicRole]:
        """Get list of SONiC roles that ONAP role can assume"""
        policy = self.get_policy(onap_role)
        if not policy:
            return []
        return policy.allowed_sonic_roles
    
    def get_default_role(self, onap_role: OnapRole) -> Optional[SonicRole]:
        """Get default SONiC role for ONAP role"""
        policy = self.get_policy(onap_role)
        if not policy:
            return None
        return policy.default_sonic_role
    
    def export_policies(self) -> str:
        """Export policies as JSON string"""
        return json.dumps(self.get_all_policies(), indent=2)
    
    def import_policies(self, json_str: str):
        """Import policies from JSON string"""
        data = json.loads(json_str)
        with self._lock:
            for role_str, policy_data in data.items():
                onap_role = OnapRole(role_str)
                self._policies[onap_role] = RolePolicy.from_dict(policy_data)
        print(f"[Policy] Imported {len(data)} policies")


# Global singleton instance
_policy_engine = None

def get_policy_engine(cert_base_dir: str = None) -> RolePolicyEngine:
    """Get global policy engine instance"""
    global _policy_engine
    if _policy_engine is None:
        _policy_engine = RolePolicyEngine(cert_base_dir)
    return _policy_engine

def reset_policy_engine():
    """Reset global policy engine"""
    global _policy_engine
    _policy_engine = None
