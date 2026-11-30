#!/usr/bin/env python3
"""
gNMI Connection Pool - One Connection Per SONiC Role

Maintains a pool of gNMI connections, one for each SONiC role.
Sessions use the connection matching their authorized SONiC role.

Architecture:
  Session (admin)    ──────►  gNMI Admin Connection    ──────► SONiC
  Session (operator) ──────►  gNMI Operator Connection ──────► SONiC
"""

import threading
from typing import Dict, Optional, Callable
from gnmi.gnmiclient import SonicGnmiClient, set_intentional_disconnect
from sam.role_policy import SonicRole, get_policy_engine, RolePolicyEngine


class GnmiConnectionPool:
    """
    Pool of gNMI connections, one per SONiC role.
    
    Each connection uses the credentials for its role.
    Sessions request connections based on their authorized role.
    """
    
    def __init__(self, 
                 host: str,
                 port: int = 50051,
                 username: str = None,
                 password: str = None,
                 policy_engine: RolePolicyEngine = None,
                 on_disconnect: Callable[[SonicRole, Exception], None] = None):
        """
        Initialize connection pool.
        
        Args:
            host: SONiC device IP
            port: gNMI port
            username: SONiC username for gNMI auth
            password: SONiC password for gNMI auth
            policy_engine: Policy engine for credentials
            on_disconnect: Callback when a connection is lost (role, error)
        """
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self._policy = policy_engine or get_policy_engine()
        self._on_disconnect = on_disconnect
        
        self._connections: Dict[SonicRole, SonicGnmiClient] = {}
        self._lock = threading.RLock()  # Use RLock to allow nested locking
        
        # Track which roles are enabled (have valid credentials)
        self._enabled_roles: set = set()
    
    def _create_disconnect_handler(self, role: SonicRole) -> Callable:
        """Create disconnect handler for a specific role's connection"""
        def handler(error: Exception):
            print(f"[gNMI Pool] Connection lost for role {role.value}: {error}")
            with self._lock:
                if role in self._connections:
                    self._connections[role] = None
            if self._on_disconnect:
                self._on_disconnect(role, error)
        return handler
    
    def connect_role(self, role: SonicRole) -> bool:
        """
        Establish connection for a specific SONiC role.
        
        Returns True if connection successful.
        """
        creds = self._policy.get_sonic_credentials(role)
        
        if not creds.exists():
            print(f"[gNMI Pool] ✗ Credentials not found for {role.value}: {creds.cert_file}")
            return False
        
        print(f"\n[gNMI Pool] Connecting with {role.value} credentials...")
        print(f"[gNMI Pool] Cert: {creds.cert_file}")
        
        client = SonicGnmiClient(
            host=self.host,
            port=self.port,
            client_cert=creds.cert_file,
            client_key=creds.key_file,
            ca_cert=creds.ca_cert,
            username=self.username,
            password=self.password,
            auto_reconnect=False,
            on_disconnect=self._create_disconnect_handler(role)
        )
        
        if client.connect():
            with self._lock:
                # Close existing connection if any
                if role in self._connections and self._connections[role]:
                    self._connections[role].close()
                self._connections[role] = client
                self._enabled_roles.add(role)
            print(f"[gNMI Pool] ✓ {role.value} connection established")
            return True
        else:
            print(f"[gNMI Pool] ✗ Failed to connect with {role.value} credentials")
            return False
    
    def connect_all(self) -> Dict[SonicRole, bool]:
        """
        Connect all roles that have valid credentials.
        
        Returns dict of role -> success status.
        """
        results = {}
        for role in SonicRole:
            results[role] = self.connect_role(role)
        return results
    
    def get_client(self, role: SonicRole) -> Optional[SonicGnmiClient]:
        """Get gNMI client for a specific role"""
        with self._lock:
            client = self._connections.get(role)
            if client and client.connected:
                return client
            return None
    
    def get_any_client(self) -> Optional[SonicGnmiClient]:
        """
        Get any available gNMI client from the pool.
        Useful for operations that don't require specific role permissions.
        
        Returns first connected client, preferring admin role.
        """
        with self._lock:
            # Try admin first
            if SonicRole.ADMIN in self._connections:
                client = self._connections[SonicRole.ADMIN]
                if client and client.connected:
                    return client
            
            # Try any other connected client
            for role in SonicRole:
                if role in self._connections:
                    client = self._connections[role]
                    if client and client.connected:
                        return client
            
            return None
    
    def reconnect_role(self, role: SonicRole) -> bool:
        """Reconnect a specific role's connection"""
        print(f"[gNMI Pool] Reconnecting {role.value}...")
        
        set_intentional_disconnect(True)
        try:
            with self._lock:
                if role in self._connections and self._connections[role]:
                    self._connections[role].close()
                    self._connections[role] = None
            
            import time
            time.sleep(0.5)
            
            set_intentional_disconnect(False)
            return self.connect_role(role)
        except Exception as e:
            print(f"[gNMI Pool] ✗ Reconnection failed for {role.value}: {e}")
            set_intentional_disconnect(False)
            return False
    
    
    def is_role_connected(self, role: SonicRole) -> bool:
        """Check if a role's connection is active"""
        with self._lock:
            client = self._connections.get(role)
            return client is not None and client.connected
    
    # kiểm tra các role có đã khởi tạo kết nối thành công
    def get_enabled_roles(self) -> list:
        """Get list of roles with active connections"""
        with self._lock:
            return [r for r in self._enabled_roles if self.is_role_connected(r)]
    
    def get_status(self) -> dict:
        """Get pool status"""
        with self._lock:
            return {
                "host": self.host,
                "port": self.port,
                "connections": {
                    role.value: {
                        "connected": self.is_role_connected(role),
                        "enabled": role in self._enabled_roles
                    }
                    for role in SonicRole
                }
            }
    
    def close_all(self):
        """Close all connections"""
        set_intentional_disconnect(True)
        with self._lock:
            for role, client in self._connections.items():
                if client:
                    try:
                        client.close()
                    except:
                        pass
            self._connections.clear()
            self._enabled_roles.clear()
        set_intentional_disconnect(False)
        print("[gNMI Pool] All connections closed")


# Global singleton
_gnmi_pool: Optional[GnmiConnectionPool] = None

def get_gnmi_pool(host: str = None, port: int = 50051,
                  username: str = None, password: str = None,
                  policy_engine: RolePolicyEngine = None) -> GnmiConnectionPool:
    """Get or create global gNMI connection pool"""
    global _gnmi_pool
    if _gnmi_pool is None:
        if host is None:
            raise ValueError("host required for first initialization")
        _gnmi_pool = GnmiConnectionPool(host, port, username, password, policy_engine)
    return _gnmi_pool

def reset_gnmi_pool():
    """Reset global pool"""
    global _gnmi_pool
    if _gnmi_pool:
        _gnmi_pool.close_all()
    _gnmi_pool = None

