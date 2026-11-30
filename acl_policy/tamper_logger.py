#!/usr/bin/env python3
"""
Tampering Detection Logger with Non-Repudiation Support

Audit record fields, grouped by the STRIDE category they address:
- TAMPERING: Detects unauthorized modifications to data
  * Tracks all data changes (create/update/delete)
  * Records data state before and after modifications (hashes)
  * Logs modification attempts (success and failure)

- REPUDIATION: Ensures actions cannot be denied (Non-Repudiation)
  * Unique transaction IDs for each operation
  * User identity from certificate (CN, OU)
  * Client IP address
  * SHA-256 hash of the original request payload
  * Tamper-evident log entries

Integrity of the audit log itself:
  * every record carries an HMAC-SHA256 tag over its content, its sequence number and the tag of the previous
    record (hash chain) -> modification, deletion, insertion and reordering of records are detected by
    verify_chain() / `python3 tamper_logger.py verify <file>`
  * the HMAC key is NOT in the code: it is read from AUDIT_HMAC_KEY_FILE (default certificate/audit/hmac.key),
    created with 32 random bytes and mode 0600 if missing; a key file readable by group/others is refused
  * truncation of the tail cannot be detected from the file alone: the sequence number and tag of every record
    are also printed to stdout (journald), an independent copy of the chain head
  * not covered: an attacker who obtains the key (e.g. root on the PEP host) can rewrite the chain;
    external anchoring (remote log / WORM storage) is future work
"""

from datetime import datetime, timezone
from collections import deque
import threading
import json
import os
import uuid
import hashlib
import hmac
import secrets
import stat
import sys
import glob
import re
from typing import Optional, Dict, Any, List, Union

# Rotation: the log file is renamed to <log_file>.<UTC timestamp> when the next record would exceed AUDIT_MAX_BYTES
# (0 disables rotation); the hash chain continues in the new file, and `verify` checks rotated files + current file.
AUDIT_MAX_BYTES = int(os.environ.get("AUDIT_MAX_BYTES", str(100 * 2**20)))
_ROTATED_RE = re.compile(r"\.\d{8}T\d{12}Z$")


def rotated_files(log_file: str) -> List[str]:
    """Rotated predecessors of log_file, oldest first (other copies, e.g. archived logs, are ignored)."""
    return sorted(p for p in glob.glob(glob.escape(log_file) + ".*") if _ROTATED_RE.search(p[len(log_file):]))

GENESIS = "0" * 64
DEFAULT_KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certificate", "audit", "hmac.key")
MAX_FILE_READ = 10000          # records returned by file-based queries (tail of the log, CWE-400)


def load_or_create_key(path: Optional[str] = None) -> bytes:
    """HMAC key for the audit chain. Created (32 random bytes, 0600) if missing; refused if group/other can
    access it or if it is shorter than 32 bytes. Raises on any problem (fail closed)."""
    path = path or os.environ.get("AUDIT_HMAC_KEY_FILE") or DEFAULT_KEY_FILE
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
        print(f"[Audit] created new HMAC key {path} (0600)")
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        raise PermissionError(f"audit HMAC key {path} has mode {oct(mode)}; it must not be accessible to group/others (chmod 600)")
    with open(path, "rb") as f:
        key = f.read()
    if len(key) < 32:
        raise ValueError(f"audit HMAC key {path} is shorter than 32 bytes")
    return key


def _canonical(entry: Dict) -> bytes:
    return json.dumps({k: v for k, v in entry.items() if k != "integrity_signature"},
                      sort_keys=True, default=str).encode("utf-8")


def sign_entry(key: bytes, entry: Dict) -> str:
    return hmac.new(key, _canonical(entry), hashlib.sha256).hexdigest()


def verify_chain(path: Union[str, List[str]], key: bytes) -> Dict:
    """Stream the log file(s) and verify every record and the chain links (constant memory).
    Several files (rotated files, oldest first, then the current file) are verified as one chain.
    Returns a report; report["ok"] is False at the first broken record (reported in report["first_error"]).
    Records without chain fields (written before chaining existed) are counted as legacy and skipped."""
    paths = [path] if isinstance(path, str) else list(path)
    rep = {"file": path, "records": 0, "verified": 0, "legacy": 0, "chains": 0, "ok": True,
           "first_error": None, "head": None}
    prev_sig, prev_seq = None, None
    for fpath in paths:
        if not rep["ok"]:
            break
        prev_sig, prev_seq = _verify_file(fpath, key, rep, prev_sig, prev_seq)
    if prev_sig is not None:
        rep["head"] = {"seq": prev_seq, "signature": prev_sig}
    return rep


def _verify_file(path: str, key: bytes, rep: Dict, prev_sig, prev_seq):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            rep["records"] += 1
            def fail(reason):
                rep["ok"] = False
                rep["first_error"] = {"file": path, "line": lineno, "reason": reason}
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                fail("not valid JSON"); break
            if "seq" not in e or "prev_signature" not in e:
                if prev_sig is not None:
                    fail("record without chain fields inside a chain"); break
                rep["legacy"] += 1
                continue
            sig = e.get("integrity_signature", "")
            if not hmac.compare_digest(str(sig), sign_entry(key, e)):
                fail(f"seq {e.get('seq')}: HMAC mismatch (record modified, forged or other key)"); break
            if e["seq"] == 0 and e["prev_signature"] == GENESIS:
                rep["chains"] += 1                          # chain (re)start, e.g. key rotation or legacy file
            elif prev_sig is None:
                fail(f"seq {e['seq']}: chain does not start at seq 0 (records deleted before it?)"); break
            elif e["seq"] != prev_seq + 1:
                fail(f"seq {e['seq']} follows seq {prev_seq} (records deleted, inserted or reordered)"); break
            elif not hmac.compare_digest(e["prev_signature"], prev_sig):
                fail(f"seq {e['seq']}: prev_signature does not match the previous record"); break
            prev_sig, prev_seq = sig, e["seq"]
            rep["verified"] += 1
    return prev_sig, prev_seq


class TamperLogger:
    """
    Centralized logger for detecting tampering (unauthorized data modifications)
    and ensuring non-repudiation (actions cannot be denied).
    
    STRIDE Security Features:
    - Tampering Detection: Hash-based data integrity verification
    - Non-Repudiation: Unique transaction IDs, user identity, request hashes
    """
    
    def __init__(self, max_logs=1000, log_file="audit_logs/tamper_logs.json", key_file=None, max_bytes=None):
        self.logs = deque(maxlen=max_logs)  # Keep recent logs in memory for quick access
        self.lock = threading.Lock()
        self.log_file = log_file
        self.max_logs = max_logs
        self.max_bytes = AUDIT_MAX_BYTES if max_bytes is None else max_bytes
        self._key = load_or_create_key(key_file)          # fail closed: no key -> no logger -> no start
        self._seq, self._prev_sig = -1, GENESIS
        # Fail-closed audit trail: after a failed write the chain is not advanced, available() is False and the
        # PEP refuses permitted requests until a write succeeds again (a "write_recovered" record says how many
        # records were lost and since when).
        self.write_ok = True
        self._failed, self._failed_since = 0, None
        
        # Create log directory if it doesn't exist
        log_dir = os.path.dirname(log_file)
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir)
        
        # Initialize log file if it doesn't exist
        if not os.path.exists(log_file):
            with open(log_file, 'w') as f:
                f.write('')
        else:
            # Load existing logs from file into memory
            self._load_logs_from_file()
        self._resume_chain()

    def _resume_chain(self):
        """Continue the hash chain after the last record of the file if that record verifies; otherwise start a
        new chain (seq 0) whose first record says why (empty file, legacy records, other key, broken tail)."""
        last, reason = None, "empty log file"
        try:
            tail = [l for l in self._tail_lines(self.log_file, 1) if l.strip()]
            older = rotated_files(self.log_file)
            if not tail and older:                            # current file empty right after a rotation
                tail = [l for l in self._tail_lines(older[-1], 1) if l.strip()]
            if tail:
                last = tail[-1]
                e = json.loads(last)
                if "seq" not in e or "prev_signature" not in e:
                    reason = "previous records have no chain fields (legacy format)"
                elif not hmac.compare_digest(str(e.get("integrity_signature", "")), sign_entry(self._key, e)):
                    reason = "last record does not verify with the current key (tampering or key change)"
                else:
                    self._seq, self._prev_sig = e["seq"], e["integrity_signature"]
                    return
        except Exception as ex:                               # unreadable tail -> new chain, reported
            reason = f"last record unreadable ({type(ex).__name__})"
        tail_hash = hashlib.sha256(last.encode()).hexdigest() if last else None
        broken = reason.startswith("last record")
        self.log("audit", "chain_start", f"new audit chain: {reason}; previous tail sha256={tail_hash}",
                 severity="critical" if broken else "info", is_tampering=broken)
    
    def log(self, event_type, action, details, client_info=None, severity="info", 
            is_tampering=None, transaction_id=None, request_data=None, 
            data_before=None, data_after=None, user_identity=None):
        """
        Append one audit record (fields: see the module docstring).
        
        Args:
            event_type: Type of event (netconf, gnmi, policy, auth)
            action: Action performed (connect, disconnect, get, set, delete, etc.)
            details: Additional details about the event
            client_info: Information about the client (IP, cert CN, role, etc.)
            severity: Log severity (info, warning, error, critical)
            is_tampering: Explicitly mark if this is a tampering-relevant event (data modification).
                          If None, will be auto-detected based on action keywords.
                          True = data modification (create/delete/update) or unauthorized access
                          False = read-only operations (get), system events, connection events
            
            NON-REPUDIATION fields (proving who did what):
            transaction_id: Unique identifier for this transaction (auto-generated if None)
            request_data: Original request data (will be hashed for integrity)
            user_identity: Dict with user identification info:
                          {
                              "cn": "client common name from certificate",
                              "ou": "organizational unit from certificate",
                              "ip": "client IP address",
                              "port": "client port",
                              "role": "ONAP/SONiC role",
                              "session_id": "NETCONF session ID"
                          }
            
            TAMPERING DETECTION fields:
            data_before: Data state before modification (will be hashed)
            data_after: Data state after modification (will be hashed)
        """
        with self.lock:
            log_entry = self._build_entry(event_type, action, details, client_info, severity, is_tampering,
                                          transaction_id, request_data, data_before, data_after, user_identity)
            if not self.write_ok:
                self._recover_locked()            # keeps order: the recovery note precedes this record
            self._append_locked(log_entry)
            return log_entry["transaction_id"]  # Return for correlation

    def available(self) -> bool:
        """True while audit records can be written. After a failed write, retries by writing the recovery
        record; the PEP executes a permitted request only when this returns True (fail-closed audit trail)."""
        if self.write_ok:
            return True
        with self.lock:
            return self._recover_locked()

    def _recover_locked(self) -> bool:
        if self.write_ok:
            return True
        lost, since = self._failed, self._failed_since
        note = self._build_entry("audit", "write_recovered",
                                 f"{lost} audit record(s) could not be written since {since}; "
                                 f"permitted requests were refused meanwhile", None, "critical", False,
                                 None, None, None, None, None)
        if self._append_locked(note):
            self._failed, self._failed_since, self.write_ok = 0, None, True
            print(f"[AUDIT] ✓ audit log writable again ({lost} record(s) lost since {since})", flush=True)
            return True
        self._failed = lost                       # the note is not a lost request record
        return False

    def _append_locked(self, log_entry) -> bool:
        """Chain, persist and publish one record; the chain advances only if the record was written."""
        # Hash chain: sequence number + tag of the previous record, both covered by this record's HMAC
        log_entry["seq"] = self._seq + 1
        log_entry["prev_signature"] = self._prev_sig
        log_entry["integrity_signature"] = self._sign_log_entry(log_entry)
        if not self._write_to_file(log_entry):
            if not self._failed:
                self._failed_since = log_entry["timestamp"]
            self._failed += 1
            self.write_ok = False
            print(f"[AUDIT] ✗ CRITICAL: audit record could not be written to {self.log_file}; permitted requests "
                  f"are refused until the audit log is writable ({self._failed} record(s) lost since "
                  f"{self._failed_since})", flush=True)
            return False
        self._seq, self._prev_sig = log_entry["seq"], log_entry["integrity_signature"]
        self.logs.append(log_entry)
        # Print to console for visibility
        self._print_log(log_entry)
        return True

    def _build_entry(self, event_type, action, details, client_info, severity, is_tampering,
                     transaction_id, request_data, data_before, data_after, user_identity) -> Dict:
        # Auto-detect tampering relevance if not explicitly set
        if is_tampering is None:
            is_tampering = self._is_tampering_relevant(action, details, severity)

        # Generate transaction ID if not provided (for non-repudiation)
        if transaction_id is None:
            transaction_id = str(uuid.uuid4())

        # Get precise timestamp with timezone (ISO 8601)
        timestamp = datetime.now(timezone.utc).isoformat()

        # Build log entry with STRIDE security fields
        log_entry = {
            # Basic fields
            "timestamp": timestamp,
            "event_type": event_type,
            "action": action,
            "severity": severity,
            "details": details,
            "is_tampering": is_tampering,
            
            # NON-REPUDIATION: Unique transaction identifier
            "transaction_id": transaction_id,
            
            # NON-REPUDIATION: User identity (who performed the action)
            "user_identity": self._build_user_identity(user_identity, client_info),
            
            # NON-REPUDIATION: Request hash (proves original request)
            "request_hash": self._compute_hash(request_data) if request_data else None,
            
            # TAMPERING: Data integrity hashes (before/after state)
            "data_before_hash": self._compute_hash(data_before) if data_before else None,
            "data_after_hash": self._compute_hash(data_after) if data_after else None,
            
            # Legacy client_info for backward compatibility
            "client_info": client_info or {},
        }
        return log_entry

    def _build_user_identity(self, user_identity: Optional[Dict], client_info: Optional[Dict]) -> Dict:
        """
        Build comprehensive user identity for non-repudiation.
        Combines explicit user_identity with client_info fallback.
        
        Returns a dict that uniquely identifies who performed the action.
        """
        identity = {
            "cn": None,           # Certificate Common Name
            "ou": None,           # Certificate Organizational Unit
            "ip": None,           # Client IP address
            "port": None,         # Client port
            "role": None,         # User role (ONAP/SONiC)
            "session_id": None,   # NETCONF session ID
        }
        
        # Merge from user_identity first
        if user_identity:
            for key in identity.keys():
                if key in user_identity and user_identity[key]:
                    identity[key] = user_identity[key]
        
        # Fallback to client_info
        if client_info:
            if not identity["ip"] and "client_ip" in client_info:
                identity["ip"] = client_info["client_ip"]
            if not identity["ip"] and "client_addr" in client_info:
                addr = client_info["client_addr"]
                if isinstance(addr, (tuple, list)) and len(addr) >= 1:
                    identity["ip"] = str(addr[0])
                    if len(addr) >= 2:
                        identity["port"] = addr[1]
                elif isinstance(addr, str):
                    identity["ip"] = addr.split(":")[0] if ":" in addr else addr
            if not identity["cn"] and "cert_cn" in client_info:
                identity["cn"] = client_info["cert_cn"]
            if not identity["ou"] and "cert_ou" in client_info:
                identity["ou"] = client_info["cert_ou"]
            if not identity["role"] and "onap_role" in client_info:
                identity["role"] = client_info["onap_role"]
            if not identity["role"] and "sonic_role" in client_info:
                identity["role"] = client_info["sonic_role"]
            if not identity["session_id"] and "session_id" in client_info:
                identity["session_id"] = client_info["session_id"]
        
        return identity
    
    def _compute_hash(self, data: Any) -> Optional[str]:
        """
        Compute SHA-256 hash of data for integrity verification.
        Used for:
        - Request hash (proves what was requested - non-repudiation)
        - Data before/after hashes (detects tampering)
        
        Returns hex string of SHA-256 hash.
        """
        if data is None:
            return None
        
        try:
            # Convert to JSON string if not already a string
            if isinstance(data, str):
                data_str = data
            elif isinstance(data, bytes):
                data_str = data.decode('utf-8', errors='replace')
            else:
                data_str = json.dumps(data, sort_keys=True, default=str)
            
            # Compute SHA-256 hash
            hash_obj = hashlib.sha256(data_str.encode('utf-8'))
            return hash_obj.hexdigest()
        except Exception as e:
            return f"hash_error:{str(e)}"
    
    def _sign_log_entry(self, entry: Dict) -> str:
        """
        Create HMAC signature of log entry for tamper-evident logging.
        This allows verification that log entries have not been modified.
        
        Returns hex string of HMAC-SHA256 signature.
        """
        try:
            return sign_entry(self._key, entry)
        except Exception as e:
            return f"signature_error:{str(e)}"
    
    def verify_log_integrity(self, log_entry: Dict) -> bool:
        """
        Verify that a log entry has not been tampered with.
        Returns True if the integrity signature is valid.
        """
        if "integrity_signature" not in log_entry:
            return False
        
        stored_signature = log_entry["integrity_signature"]
        computed_signature = self._sign_log_entry(log_entry)
        
        return hmac.compare_digest(stored_signature, computed_signature)
    
    def _print_log(self, entry):
        """Print log entry to console with non-repudiation info"""
        severity_symbols = {
            "info": "ℹ",
            "warning": "⚠",
            "error": "✗",
            "critical": "🔥"
        }
        symbol = severity_symbols.get(entry["severity"], "•")
        
        # Build identity string for display
        identity = entry.get("user_identity", {})
        identity_str = ""
        if identity.get("cn"):
            identity_str += f" CN={identity['cn']}"
        if identity.get("ip"):
            identity_str += f" IP={identity['ip']}"
        if identity.get("role"):
            identity_str += f" Role={identity['role']}"
        
        # Show transaction ID for traceability
        tx_id = entry.get("transaction_id", "")[:8] if entry.get("transaction_id") else ""
        tx_str = f"[{tx_id}]" if tx_id else ""
        
        # Tampering indicator
        tampering_str = "[DATA_MOD]" if entry.get("is_tampering") else ""
        
        # seq + tag prefix: an independent copy of the chain head in journald (detects truncation of the file)
        chain_str = f" #{entry.get('seq')}:{str(entry.get('integrity_signature', ''))[:12]}"
        print(f"[{entry['timestamp']}] {symbol} {tx_str} [{entry['event_type'].upper()}] {entry['action']}: {entry['details']}{identity_str} {tampering_str}{chain_str}")
    
    def _write_to_file(self, entry) -> bool:
        """Append one record (rotating the file first if it would exceed max_bytes). Returns False if the record
        was not written completely; a partial line is cut off so that the file stays verifiable."""
        line = json.dumps(entry) + '\n'          # ASCII (ensure_ascii), so len() is the size in bytes
        pos = None
        try:
            f = open(self.log_file, 'a')
            try:
                pos = f.tell()
                if self.max_bytes and pos > 0 and pos + len(line) > self.max_bytes:
                    f.close()
                    self._rotate()
                    f = open(self.log_file, 'a')
                    pos = f.tell()
                f.write(line)
            finally:
                f.close()
            return True
        except Exception as e:
            print(f"Error writing to log file: {e}")
            if pos is not None:
                try:
                    os.truncate(self.log_file, pos)
                except OSError:
                    pass
            return False

    def _rotate(self):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        os.rename(self.log_file, f"{self.log_file}.{stamp}")
        print(f"[AUDIT] log rotated -> {self.log_file}.{stamp} (limit {self.max_bytes} bytes)", flush=True)
    
    @staticmethod
    def _tail_lines(path, n, block=1 << 16):
        """Last n lines of a file, reading backwards from the end (constant memory, any file size)."""
        with open(path, 'rb') as f:
            f.seek(0, os.SEEK_END)
            pos, data = f.tell(), b''
            while pos > 0 and data.count(b'\n') <= n:
                step = min(block, pos)
                pos -= step
                f.seek(pos)
                data = f.read(step) + data
        return data.decode('utf-8', errors='replace').splitlines()[-n:]

    def _load_logs_from_file(self):
        """Load recent logs from file into memory on startup (tail only, not the whole file)"""
        try:
            if os.path.exists(self.log_file):
                for line in self._tail_lines(self.log_file, self.max_logs):
                    line = line.strip()
                    if line:
                        try:
                            self.logs.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            print(f"Error loading logs from file: {e}")
    
    def get_logs(self, limit=None, event_type=None, severity=None, from_file=False):
        """
        Get logs with optional filtering
        
        Args:
            limit: Maximum number of logs to return
            event_type: Filter by event type
            severity: Filter by severity
            from_file: If True, read from file instead of memory
        
        Returns:
            List of log entries
        """
        with self.lock:
            if from_file:
                logs = self._read_from_file()
            else:
                logs = list(self.logs)
            
            # Filter by event type
            if event_type:
                logs = [log for log in logs if log["event_type"] == event_type]
            
            # Filter by severity
            if severity:
                logs = [log for log in logs if log["severity"] == severity]
            
            # Apply limit
            if limit:
                logs = logs[-limit:] if from_file else logs[:limit]
            
            return logs
    
    def _read_from_file(self, limit=MAX_FILE_READ):
        """Read the last `limit` records of the log file (bounded memory and time; CWE-400)"""
        logs = []
        try:
            if os.path.exists(self.log_file):
                for line in self._tail_lines(self.log_file, limit):
                    line = line.strip()
                    if line:
                        try:
                            logs.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            print(f"Error reading from log file: {e}")
        return logs

    def verify_file(self) -> Dict:
        """Verify the whole log (rotated files + current file: records + chain), streaming."""
        with self.lock:
            return verify_chain(rotated_files(self.log_file) + [self.log_file], self._key)
    
    def _is_tampering_relevant(self, action: str, details: str, severity: str) -> bool:
        """
        Auto-detect if an event is tampering-relevant (data modification related).
        
        Tampering = malicious modification of data. We track:
        - All data modification operations (create, delete, update, set) - both success and failure
        - Unauthorized access attempts (access denied, permission denied)
        - Error/critical severity events related to modifications
        
        NOT tampering-relevant:
        - Read-only operations (get, get-config, query)
        - System startup/shutdown events
        - Connection/session events (connect, disconnect, initialize)
        """
        action_lower = action.lower()
        details_lower = details.lower()
        
        # Always include error/critical that involve data modifications or auth issues
        if severity in ["error", "critical"]:
            # Check if it's a modification-related error (not just connection errors)
            modification_keywords = ["create", "delete", "update", "set", "modify", "acl", "rule", "table"]
            auth_keywords = ["unauthorized", "denied", "permission", "access denied", "forbidden"]
            
            if any(kw in action_lower or kw in details_lower for kw in modification_keywords + auth_keywords):
                return True
        
        # Data modification operations (CREATE/DELETE/UPDATE) - these ARE tampering-relevant
        modification_actions = [
            "create", "delete", "update", "set", "modify", "edit",
            "create_acl", "delete_acl", "acl_create", "acl_delete",
            "create_acl_rule", "delete_acl_table", "edit_config"
        ]
        if any(mod_action in action_lower for mod_action in modification_actions):
            return True
        
        # Unauthorized access attempts
        auth_failure_keywords = ["unauthorized", "denied", "forbidden", "permission", "not allowed"]
        if any(kw in action_lower or kw in details_lower for kw in auth_failure_keywords):
            return True
        
        # NOT tampering-relevant: read-only operations
        read_only_actions = ["get", "query", "retrieve", "fetch", "list", "read"]
        if any(ro_action in action_lower for ro_action in read_only_actions):
            return False
        
        # NOT tampering-relevant: system/connection events
        system_actions = ["start", "stop", "initialize", "connect", "disconnect", "startup", "shutdown", "session"]
        if any(sys_action in action_lower for sys_action in system_actions):
            return False
        
        # Default: not tampering-relevant
        return False
    
    def log_data_modification(self, event_type: str, action: str, details: str,
                              user_identity: Dict = None, client_info: Dict = None,
                              request_data: Any = None, data_before: Any = None,
                              data_after: Any = None, success: bool = True,
                              error_msg: str = None, transaction_id: str = None) -> str:
        """
        Convenience method for logging data modification operations.
        Ensures all STRIDE tampering/non-repudiation fields are properly set.
        
        Use this for CREATE, UPDATE, DELETE operations.
        
        Args:
            event_type: Type of event (gnmi, netconf, etc.)
            action: Action performed (create_acl, delete_acl, etc.)
            details: Human-readable description
            user_identity: User identification (CN, OU, IP, role)
            client_info: Additional client information
            request_data: Original request (will be hashed for non-repudiation)
            data_before: State before modification (for tampering detection)
            data_after: State after modification (for tampering detection)
            success: Whether operation succeeded
            error_msg: Error message if failed
            transaction_id: Transaction ID (auto-generated if None)
        
        Returns:
            transaction_id for correlation
        """
        severity = "info" if success else "error"
        
        # Build comprehensive client_info
        enhanced_client_info = client_info.copy() if client_info else {}
        enhanced_client_info["success"] = success
        if error_msg:
            enhanced_client_info["error"] = error_msg
        
        return self.log(
            event_type=event_type,
            action=action,
            details=details,
            client_info=enhanced_client_info,
            severity=severity,
            is_tampering=True,  # Data modifications are always tampering-relevant
            transaction_id=transaction_id,
            request_data=request_data,
            data_before=data_before,
            data_after=data_after,
            user_identity=user_identity
        )
    
    def log_access_denied(self, event_type: str, action: str, details: str,
                          user_identity: Dict = None, client_info: Dict = None,
                          request_data: Any = None, transaction_id: str = None) -> str:
        """
        Log unauthorized access attempt (for both tampering detection and non-repudiation).
        Access denial is critical for detecting unauthorized modification attempts.
        
        Args:
            event_type: Type of event (gnmi, netconf, auth)
            action: Attempted action
            details: Description of denial
            user_identity: Who attempted the action
            client_info: Additional context
            request_data: What was requested (for evidence)
            transaction_id: Transaction ID
        
        Returns:
            transaction_id
        """
        enhanced_client_info = client_info.copy() if client_info else {}
        enhanced_client_info["access_denied"] = True
        
        return self.log(
            event_type=event_type,
            action=action,
            details=details,
            client_info=enhanced_client_info,
            severity="critical",  # Access denial is critical security event
            is_tampering=True,    # Unauthorized access attempt
            transaction_id=transaction_id,
            request_data=request_data,
            user_identity=user_identity
        )
    
    def get_tampering_events(self, from_file=False):
        """Get events that indicate potential tampering (data modifications)
        
        Tampering events include:
        - All data modification operations (create, delete, update) - success or failure
        - Unauthorized access attempts
        - Error/critical events related to data modifications
        
        Args:
            from_file: If True, read from file instead of memory
        """
        with self.lock:
            if from_file:
                all_logs = self._read_from_file()
            else:
                all_logs = list(self.logs)
            
            tampering_logs = []
            
            for log in all_logs:
                # Check explicit is_tampering flag first (if present)
                if "is_tampering" in log:
                    if log["is_tampering"]:
                        tampering_logs.append(log)
                    continue
                
                # For older logs without is_tampering field, use auto-detection
                if self._is_tampering_relevant(log["action"], log["details"], log["severity"]):
                    tampering_logs.append(log)
            
            return tampering_logs
    
    def get_logs_by_transaction(self, transaction_id: str, from_file: bool = False) -> list:
        """
        Get all log entries for a specific transaction.
        Used for forensic investigation and non-repudiation verification.
        
        Args:
            transaction_id: Unique transaction identifier
            from_file: Read from file instead of memory
        
        Returns:
            List of log entries for the transaction
        """
        with self.lock:
            if from_file:
                all_logs = self._read_from_file()
            else:
                all_logs = list(self.logs)
            
            return [log for log in all_logs 
                    if log.get("transaction_id") == transaction_id]
    
    def get_logs_by_user(self, cn: str = None, ip: str = None, 
                         from_file: bool = False) -> list:
        """
        Get all log entries for a specific user (by CN or IP).
        Used for audit trails and user activity investigation.
        
        Args:
            cn: Certificate Common Name
            ip: Client IP address
            from_file: Read from file
        
        Returns:
            List of matching log entries
        """
        with self.lock:
            if from_file:
                all_logs = self._read_from_file()
            else:
                all_logs = list(self.logs)
            
            matching = []
            for log in all_logs:
                identity = log.get("user_identity", {})
                if cn and identity.get("cn") == cn:
                    matching.append(log)
                elif ip and identity.get("ip") == ip:
                    matching.append(log)
            
            return matching
    
    def generate_audit_report(self, from_file: bool = True) -> Dict:
        """
        Generate comprehensive audit report for compliance.
        
        Returns:
            Dict containing:
            - total_events: Total number of logged events
            - tampering_events: Number of data modification events
            - access_denials: Number of access denied events
            - by_user: Events grouped by user CN
            - by_action: Events grouped by action type
            - integrity_status: Log integrity verification status
        """
        with self.lock:
            if from_file:
                all_logs = self._read_from_file()
            else:
                all_logs = list(self.logs)
            
            report = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "total_events": len(all_logs),
                "tampering_events": 0,
                "access_denials": 0,
                "by_user": {},
                "by_action": {},
                "by_severity": {},
                "integrity_verified": 0,
                "integrity_failed": 0,
                "recent_critical_events": []
            }
            
            for log in all_logs:
                # Count tampering events
                if log.get("is_tampering"):
                    report["tampering_events"] += 1
                
                # Count access denials
                if log.get("client_info", {}).get("access_denied"):
                    report["access_denials"] += 1
                
                # Group by user
                identity = log.get("user_identity", {})
                user_key = identity.get("cn") or identity.get("ip") or "unknown"
                if user_key not in report["by_user"]:
                    report["by_user"][user_key] = 0
                report["by_user"][user_key] += 1
                
                # Group by action
                action = log.get("action", "unknown")
                if action not in report["by_action"]:
                    report["by_action"][action] = 0
                report["by_action"][action] += 1
                
                # Group by severity
                severity = log.get("severity", "info")
                if severity not in report["by_severity"]:
                    report["by_severity"][severity] = 0
                report["by_severity"][severity] += 1
                
                # Verify integrity
                if self.verify_log_integrity(log):
                    report["integrity_verified"] += 1
                else:
                    report["integrity_failed"] += 1
                
                # Track recent critical events
                if severity == "critical":
                    report["recent_critical_events"].append({
                        "timestamp": log.get("timestamp"),
                        "action": action,
                        "user": user_key,
                        "details": log.get("details", "")[:100]
                    })
            
            # Keep only last 10 critical events
            report["recent_critical_events"] = report["recent_critical_events"][-10:]
            if from_file:
                report["records_considered"] = f"last {MAX_FILE_READ} records of the file"
                chain = verify_chain(self.log_file, self._key)
                report["chain"] = {k: chain[k] for k in ("ok", "records", "verified", "legacy", "chains", "first_error", "head")}
            
            return report
    
    def clear_logs(self):
        """Clear all logs"""
        with self.lock:
            self.logs.clear()


# Global logger instance
_logger_instance = None
_logger_lock = threading.Lock()


def get_tamper_logger():
    """Get the global tamper logger instance"""
    global _logger_instance
    if _logger_instance is None:
        with _logger_lock:
            if _logger_instance is None:
                _logger_instance = TamperLogger()
    return _logger_instance


if __name__ == "__main__":
    # python3 tamper_logger.py verify [log_file]   (key: AUDIT_HMAC_KEY_FILE or certificate/audit/hmac.key)
    # One file: its rotated predecessors (<log_file>.<timestamp>) and the file are verified as one chain.
    # Several files: verified as one chain in the given order.
    if len(sys.argv) >= 2 and sys.argv[1] == "verify":
        args = sys.argv[2:] or ["audit_logs/tamper_logs.json"]
        files = rotated_files(args[0]) + [args[0]] if len(args) == 1 else args
        result = verify_chain(files if len(files) > 1 else files[0], load_or_create_key())
        print(json.dumps(result, indent=2))
        sys.exit(0 if result["ok"] else 1)
    print("usage: python3 tamper_logger.py verify [log_file | file1 file2 ...]")
    sys.exit(2)
