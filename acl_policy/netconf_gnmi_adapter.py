#!/usr/bin/env python3

import json
import xml.sax.saxutils as saxutils
from lxml import etree
from typing import Optional, Dict, Any
import logging

# Import gNMI client (using pygnmi simple version)
from  gnmi.gnmiclient import SonicGnmiClient

# Import tampering detection logger
from tamper_logger import get_tamper_logger
from acl_translate_spec import check_edit_config, check_values
from yang_validate import validate_config

logger = logging.getLogger(__name__)


class NetconfGnmiAdapter:
    """
    Adapter that converts NETCONF RPC requests to gNMI operations
    This replaces NetconfRestconfProxy for gNMI backend
    """
    
    def __init__(self, gnmi_client: SonicGnmiClient, session_context=None):
        """
        Initialize adapter with gNMI client
        
        Args:
            gnmi_client: Connected SonicGnmiClient instance
            session_context: SessionContext for user identity (non-repudiation)
        """
        self.gnmi_client = gnmi_client
        self.session_context = session_context
        self.current_rpc = None          # raw payload of the RPC being handled (set by NetconfSession)
        self.tamper_logger = get_tamper_logger()
        logger.info(f"NETCONF-gNMI adapter initialized")
    
    def _payload(self, fallback):
        """Original request payload for the audit record (its SHA-256 is the record's request_hash)."""
        return self.current_rpc or fallback

    def _get_user_identity(self) -> Dict[str, Any]:
        """
        Build user identity dict from session context for non-repudiation.
        Ensures we can prove WHO performed each action.
        """
        if not self.session_context:
            return {"cn": None, "ou": None, "ip": None, "role": None}
        
        return {
            "cn": getattr(self.session_context, 'client_cn', None),
            "ou": getattr(self.session_context, 'client_ou', None),
            "ip": self.session_context.client_addr[0] if self.session_context.client_addr else None,
            "port": self.session_context.client_addr[1] if self.session_context.client_addr else None,
            "role": self.session_context.onap_role.value if hasattr(self.session_context, 'onap_role') and self.session_context.onap_role else None,
            "sonic_role": self.session_context.sonic_role.value if hasattr(self.session_context, 'sonic_role') and self.session_context.sonic_role else None,
        }
    
    def handle_get_config(self, rpc_xml: etree.Element) -> str:
        """
        Handle NETCONF get-config request by fetching data from gNMI
        
        Args:
            rpc_xml: NETCONF RPC XML element
            
        Returns:
            XML data element string
        """
        try:
            logger.info("Handling get-config via gNMI")
            
            # Log to audit (NOT tampering - read-only operation)
            self.tamper_logger.log(
                event_type="gnmi",
                action="get_acl_tables",
                details="Retrieving ACL tables from SONiC via gNMI",
                client_info={"operation": "get-config"},
                user_identity=self._get_user_identity(),
                request_data=self._payload(None),
                severity="info",
                is_tampering=False  # Read-only operation
            )
            
            # Get ACL configuration from gNMI
            acl_data = self.gnmi_client.get_acl_tables()
            
            if not acl_data:
                # Return empty data if no ACLs found
                self.tamper_logger.log(
                    event_type="gnmi",
                    action="get_acl_tables_empty",
                    details="Retrieved empty ACL tables from SONiC via gNMI",
                    client_info={"operation": "get-config", "status": "success", "result": "empty"},
                    severity="info",
                    is_tampering=False  # Read-only operation
                )
                return "    <data/>"
            
            # Log successful retrieval (NOT tampering - read-only operation)
            self.tamper_logger.log(
                event_type="gnmi",
                action="get_acl_tables_success",
                details=f"Successfully retrieved ACL tables from SONiC via gNMI",
                client_info={
                    "operation": "get-config",
                    "status": "success",
                    "acl_count": len(acl_data) if isinstance(acl_data, list) else 1
                },
                severity="info",
                is_tampering=False  # Read-only operation
            )
            
            # Convert gNMI JSON response to NETCONF XML data
            return self._convert_gnmi_to_netconf_data(acl_data)
            
        except Exception as e:
            logger.error(f"Error in handle_get_config: {e}")
            
            # Log error (NOT tampering - read operation failure)
            self.tamper_logger.log(
                event_type="gnmi",
                action="get_acl_tables_failed",
                details=f"Failed to retrieve ACL tables from SONiC via gNMI: {str(e)}",
                client_info={
                    "operation": "get-config",
                    "status": "failed",
                    "error": str(e)
                },
                severity="error",
                is_tampering=False  # Read operation failure, not data modification
            )
            
            return "    <data/>"
    
    def handle_get(self, rpc_xml: etree.Element) -> str:
        """
        Handle NETCONF get request (operational + config data)
        
        Args:
            rpc_xml: NETCONF RPC XML element
            
        Returns:
            XML data element string
        """
        # For now, treat get same as get-config
        # In production, get should include operational state
        return self.handle_get_config(rpc_xml)
    
    def handle_edit_config(self, rpc_xml: etree.Element) -> str:
        """
        Handle NETCONF edit-config by pushing configuration via gNMI Set
        
        Args:
            rpc_xml: NETCONF RPC XML element with config changes
            
        Returns:
            Complete RPC reply XML string (ok or error)
        """
        try:
            ns = {'nc': 'urn:ietf:params:xml:ns:netconf:base:1.0',
                  'acl': 'http://openconfig.net/yang/acl'}
            
            message_id = rpc_xml.get('message-id', '1')
            
            # Extract config element
            config_elem = rpc_xml.xpath('.//nc:config', namespaces=ns)
            if not config_elem:
                logger.warning("No config element in edit-config")
                return self._build_ok_reply(message_id)
            
            config = config_elem[0]

            # Fail closed: translate the whole request or nothing (see acl_translate_spec.py)
            problem = check_edit_config(config)
            if problem:
                logger.warning(f"Rejecting untranslatable edit-config: {problem}")
                try:
                    self.tamper_logger.log(event_type="netconf", action="edit-config",
                                           details=f"Rejected, not translatable: {problem}",
                                           severity="warning", user_identity=self._get_user_identity(),
                                           request_data=self._payload(None))
                except Exception:
                    pass
                return self._build_error_reply(message_id, 'application', 'operation-not-supported', problem)

            # YANG validation of the payload (types, ranges, patterns, identities; see yang_validate.py)
            invalid = validate_config(config)
            if invalid:
                logger.warning(f"Rejecting edit-config, YANG validation failed: {invalid}")
                try:
                    self.tamper_logger.log(event_type="netconf", action="edit-config",
                                           details=f"Rejected, YANG validation failed: {invalid}",
                                           severity="warning", user_identity=self._get_user_identity(),
                                           request_data=self._payload(None))
                except Exception:
                    pass
                return self._build_error_reply(message_id, 'application', 'invalid-value', invalid)

            # Values that are valid YANG but cannot be translated exactly (see acl_translate_spec.py)
            problem = check_values(config)
            if problem:
                logger.warning(f"Rejecting untranslatable edit-config: {problem}")
                try:
                    self.tamper_logger.log(event_type="netconf", action="edit-config",
                                           details=f"Rejected, not translatable: {problem}",
                                           severity="warning", user_identity=self._get_user_identity(),
                                           request_data=self._payload(None))
                except Exception:
                    pass
                return self._build_error_reply(message_id, 'application', 'operation-not-supported', problem)

            # Look for ACL configuration
            acl_sets = config.xpath('.//*[local-name()="acl-sets"]')
            if not acl_sets:
                logger.warning("No acl-sets in config")
                return self._build_ok_reply(message_id)
            
            # Parse ACL configuration
            acl_set_list = acl_sets[0].xpath('.//*[local-name()="acl-set"]')
            if not acl_set_list:
                logger.warning("No acl-set in acl-sets")
                return self._build_ok_reply(message_id)
            
            acl_set = acl_set_list[0]
            
            # Check for operation="delete" attribute (NETCONF operation)
            operation = (acl_set.get('{urn:ietf:params:xml:ns:netconf:base:1.0}operation') or '').strip()
            if operation in ('delete', 'remove'):
                logger.info("Detected DELETE operation")
                # Extract ACL table info for deletion
                name_elem = acl_set.xpath('.//*[local-name()="name"]')
                type_elem = acl_set.xpath('.//*[local-name()="type"]')
                
                if not name_elem or not type_elem:
                    logger.error("Missing name or type in acl-set for delete")
                    return self._build_error_reply(message_id, 'application', 
                                                  'invalid-value', 'Missing ACL name or type')
                
                table_name = name_elem[0].text
                acl_type_raw = type_elem[0].text
                # Strip namespace prefix
                acl_type = acl_type_raw.split(':')[-1] if ':' in acl_type_raw else acl_type_raw
                
                logger.info(f"Deleting ACL table: {table_name} (type: {acl_type})")
                
                # Delete via gNMI with proper exception handling
                # Build request data for non-repudiation (proves what was requested)
                request_data = {
                    "operation": "delete",
                    "acl_table": table_name,
                    "acl_type": acl_type,
                    "message_id": message_id
                }
                
                # Data before deletion (for tampering detection)
                data_before = {"acl_table": table_name, "acl_type": acl_type, "exists": True}
                
                try:
                    success = self.gnmi_client.delete_acl_table(table_name, acl_type)
                    
                    if success:
                        logger.info(f"✓ ACL table deleted via gNMI: {table_name}")
                        
                        # Audit record: change hashes, caller identity, request-payload hash
                        self.tamper_logger.log_data_modification(
                            event_type="gnmi",
                            action="delete_acl_table",
                            details=f"Deleted ACL table '{table_name}' (type: {acl_type}) from SONiC via gNMI",
                            user_identity=self._get_user_identity(),
                            request_data=self._payload(request_data),
                            data_before=data_before,
                            data_after={"acl_table": table_name, "exists": False},
                            success=True
                        )
                        
                        return self._build_ok_reply(message_id)
                    else:
                        logger.error(f"✗ Failed to delete ACL via gNMI")
                        
                        # Log failed deletion (audit record)
                        self.tamper_logger.log_data_modification(
                            event_type="gnmi",
                            action="delete_acl_table",
                            details=f"Failed to delete ACL table '{table_name}' (type: {acl_type}) - operation returned False",
                            user_identity=self._get_user_identity(),
                            request_data=self._payload(request_data),
                            data_before=data_before,
                            success=False,
                            error_msg="gNMI Delete operation returned False"
                        )
                        
                        return self._build_error_reply(message_id, 'application',
                                                      'operation-failed', 
                                                      'gNMI Delete operation failed')
                except Exception as gnmi_err:
                    error_msg = str(gnmi_err)
                    logger.error(f"✗ Failed to delete ACL table via gNMI: {error_msg}")
                    
                    # Check if access denied (use specialized method for non-repudiation)
                    if "does not have access" in error_msg or "denied" in error_msg.lower():
                        self.tamper_logger.log_access_denied(
                            event_type="gnmi",
                            action="delete_acl_table",
                            details=f"Access denied deleting ACL table '{table_name}': {error_msg}",
                            user_identity=self._get_user_identity(),
                            request_data=self._payload(request_data)
                        )
                    else:
                        # Regular error - still log (audit record)
                        self.tamper_logger.log_data_modification(
                            event_type="gnmi",
                            action="delete_acl_table",
                            details=f"Failed to delete ACL table '{table_name}': {error_msg}",
                            user_identity=self._get_user_identity(),
                            request_data=self._payload(request_data),
                            data_before=data_before,
                            success=False,
                            error_msg=error_msg
                        )
                    
                    return self._build_error_reply(message_id, 'application',
                                                  'operation-failed', 
                                                  f'gNMI Delete failed: {error_msg}')
            
            # CREATE/UPDATE operation
            # Extract ACL table info
            name_elem = acl_set.xpath('.//*[local-name()="name"]')
            type_elem = acl_set.xpath('.//*[local-name()="type"]')
            
            if not name_elem or not type_elem:
                logger.error("Missing name or type in acl-set")
                return self._build_error_reply(message_id, 'application', 
                                              'invalid-value', 'Missing ACL name or type')
            
            table_name = name_elem[0].text.strip()
            acl_type_raw = type_elem[0].text.strip()
            set_desc_elem = acl_set.xpath('./*[local-name()="config"]/*[local-name()="description"]')
            set_description = set_desc_elem[0].text if set_desc_elem else None
            
            # Strip namespace prefix (openconfig-acl:ACL_IPV4 → ACL_IPV4)
            acl_type = acl_type_raw.split(':')[-1] if ':' in acl_type_raw else acl_type_raw
            
            logger.info(f"Editing ACL table: {table_name} (type: {acl_type})")
            
            # Extract ACL entries
            entries = acl_set.xpath('.//*[local-name()="acl-entry"]')
            if not entries:
                logger.warning("No ACL entries found")
                return self._build_ok_reply(message_id)
            
            # Parse first entry (can be extended to handle multiple)
            entry = entries[0]
            
            # Extract entry fields - basic
            seq_id_elem = entry.xpath('.//*[local-name()="sequence-id"]')
            protocol_elem = entry.xpath('.//*[local-name()="protocol"]')
            action_elem = entry.xpath('.//*[local-name()="forwarding-action"]')
            
            # Extract port fields
            dest_port_elem = entry.xpath('.//*[local-name()="destination-port"]')
            src_port_elem = entry.xpath('.//*[local-name()="source-port"]')
            
            # Extract IP address fields (IPv4/IPv6)
            src_addr_elem = entry.xpath('.//*[local-name()="source-address"]')
            dst_addr_elem = entry.xpath('.//*[local-name()="destination-address"]')
            
            # Extract description
            description_elem = entry.xpath('.//*[local-name()="description"]')
            
            if not seq_id_elem:
                logger.error("Missing sequence-id in acl-entry")
                return self._build_error_reply(message_id, 'application',
                                              'invalid-value', 'Missing sequence-id')
            
            # Parse all fields
            sequence_id = int(seq_id_elem[0].text)
            # identityref without module prefix (oc-pkt-match-types:IP_TCP -> IP_TCP)
            protocol_raw = protocol_elem[0].text.strip().split(':')[-1] if protocol_elem else None
            dest_port = int(dest_port_elem[0].text) if dest_port_elem else None
            src_port = int(src_port_elem[0].text) if src_port_elem else None
            src_ip = src_addr_elem[0].text.strip() if src_addr_elem else None
            dst_ip = dst_addr_elem[0].text.strip() if dst_addr_elem else None
            description = description_elem[0].text if description_elem else None
            action_raw = (action_elem[0].text or "") if action_elem else ""   # required (acl_translate_spec)
            
            # Strip namespace prefix from action (openconfig-acl:DROP → DROP)
            action = action_raw.strip().split(':')[-1].strip()
            
            logger.info(f"ACL entry: seq={sequence_id}, proto={protocol_raw}, "
                       f"action={action}, src_ip={src_ip}, dst_ip={dst_ip}, "
                       f"src_port={src_port}, dst_port={dest_port}")
            
            # Convert protocol number/name to gNMI expected format
            # Support both numeric (6, 17, 1) and text (IP_TCP, tcp, TCP) formats
            ip_protocol = None
            if protocol_raw:
                protocol_map = {
                    # Numeric IP protocol numbers
                    '6': 'tcp',
                    '17': 'udp',
                    '1': 'icmp',
                    '58': 'icmpv6',
                    # OpenConfig text formats
                    'IP_TCP': 'tcp',
                    'IP_UDP': 'udp',
                    'IP_ICMP': 'icmp',
                    # Plain text formats (case insensitive)
                    'TCP': 'tcp',
                    'UDP': 'udp',
                    'ICMP': 'icmp',
                    'ANY': 'any'
                }
                ip_protocol = protocol_map.get(protocol_raw.upper(), protocol_raw.lower())
            
            # Extract interface binding info (optional)
            # Look for interface references in the config
            interface_elems = config.xpath('.//*[local-name()="interface"]/*[local-name()="id"]')
            interfaces = [elem.text for elem in interface_elems if elem.text] if interface_elems else None
            
            # Look for stage (ingress/egress)
            stage = "ingress"  # Default to ingress
            if config.xpath('.//*[local-name()="egress-acl-sets"]'):
                stage = "egress"
            
            # Push to SONiC via gNMI using advanced ACL rule
            # Note: NETCONF/OpenConfig uses sequence-id directly, so set is_raw_sequence_id=True
            
            # Build request data for non-repudiation (proves what was requested)
            request_data = {
                "operation": "create",
                "acl_table": table_name,
                "acl_type": acl_type,
                "sequence_id": sequence_id,
                "action": action,
                "protocol": ip_protocol,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dest_port": dest_port,
                "message_id": message_id
            }
            
            # Data after creation (for tampering detection)
            data_after = {
                "acl_table": table_name,
                "acl_type": acl_type,
                "sequence_id": sequence_id,
                "action": action,
                "protocol": ip_protocol,
                "src_ip": src_ip,
                "dst_ip": dst_ip
            }
            
            try:
                success = self.gnmi_client.create_advanced_acl_rule(
                    table_name=table_name,
                    acl_type=acl_type,
                    priority=sequence_id,
                    ip_protocol=ip_protocol,
                    action=action,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dest_port=dest_port,
                    description=description,
                    interfaces=interfaces,
                    stage=stage,
                    is_raw_sequence_id=True,  # NETCONF already provides OpenConfig sequence-id
                    set_description=set_description
                )
                
                if success:
                    logger.info(f"✓ ACL rule created via gNMI: {table_name}")
                    sent = getattr(self.gnmi_client, "last_set_payload", None)
                    if isinstance(sent, dict):
                        data_after = sent      # the change as written to the device
                    
                    # Audit record: change hashes, caller identity, request-payload hash
                    self.tamper_logger.log_data_modification(
                        event_type="gnmi",
                        action="create_acl_rule",
                        details=f"Created ACL rule in table '{table_name}' (type: {acl_type}, seq: {sequence_id})",
                        user_identity=self._get_user_identity(),
                        request_data=self._payload(request_data),
                        data_before=None,  # New rule - no previous state
                        data_after=data_after,
                        success=True
                    )
                    
                    return self._build_ok_reply(message_id)
                else:
                    logger.error(f"✗ Failed to create ACL via gNMI")
                    
                    # Log failed creation (audit record)
                    self.tamper_logger.log_data_modification(
                        event_type="gnmi",
                        action="create_acl_rule",
                        details=f"Failed to create ACL rule in table '{table_name}' (type: {acl_type}, seq: {sequence_id})",
                        user_identity=self._get_user_identity(),
                        request_data=self._payload(request_data),
                        success=False,
                        error_msg="gNMI Set operation returned False"
                    )
                    
                    return self._build_error_reply(message_id, 'application',
                                                  'operation-failed', 
                                                  'gNMI Set operation failed')
            except Exception as gnmi_err:
                error_msg = str(gnmi_err)
                logger.error(f"✗ Failed to create ACL via gNMI: {error_msg}")
                
                # Check if access denied (use specialized method for non-repudiation)
                if "does not have access" in error_msg or "denied" in error_msg.lower():
                    self.tamper_logger.log_access_denied(
                        event_type="gnmi",
                        action="create_acl_rule",
                        details=f"Access denied creating ACL rule in table '{table_name}': {error_msg}",
                        user_identity=self._get_user_identity(),
                        request_data=self._payload(request_data)
                    )
                else:
                    # Regular error - still log (audit record)
                    self.tamper_logger.log_data_modification(
                        event_type="gnmi",
                        action="create_acl_rule",
                        details=f"Failed to create ACL rule in table '{table_name}': {error_msg}",
                        user_identity=self._get_user_identity(),
                        request_data=self._payload(request_data),
                        success=False,
                        error_msg=error_msg
                    )
                
                return self._build_error_reply(message_id, 'application',
                                              'operation-failed', 
                                              f'gNMI operation failed: {error_msg}')
                
        except Exception as e:
            logger.error(f"Error in handle_edit_config: {e}")
            import traceback
            traceback.print_exc()
            message_id = rpc_xml.get('message-id', '1')
            error_details = f"{type(e).__name__}: {str(e)}"
            print(f"[ADAPTER] edit-config exception: {error_details}")
            
            # Log general error (audit record) (user identity for non-repudiation)
            self.tamper_logger.log_data_modification(
                event_type="gnmi",
                action="edit_config_failed",
                details=f"Failed to process edit-config operation: {error_details}",
                user_identity=self._get_user_identity(),
                request_data=self._payload({"operation": "edit-config", "message_id": message_id}),
                success=False,
                error_msg=error_details
            )
            
            return self._build_error_reply(message_id, 'application', 
                                          'operation-failed', error_details)
    
    def _convert_gnmi_to_netconf_data(self, gnmi_data: Dict[str, Any]) -> str:
        """
        Convert gNMI JSON response to NETCONF XML data format
        
        Args:
            gnmi_data: Dictionary from gNMI Get response
            
        Returns:
            XML data element string
        """
        try:
            # Extract ACL data structure
            # gNMI returns: {"openconfig-acl:acl-sets": {"acl-set": [...]}}
            # or {"openconfig-acl:acl": {"acl-sets": {"acl-set": [...]}}}
            
            acl_sets_data = None
            
            # Try different response formats
            if 'openconfig-acl:acl' in gnmi_data:
                acl = gnmi_data['openconfig-acl:acl']
                if 'acl-sets' in acl:
                    acl_sets_data = acl['acl-sets']
            elif 'openconfig-acl:acl-sets' in gnmi_data:
                acl_sets_data = gnmi_data['openconfig-acl:acl-sets']
            
            if not acl_sets_data or 'acl-set' not in acl_sets_data:
                logger.warning("No ACL entries found in gNMI response")
                return "    <data/>"
            
            # Build XML from acl-set list
            acl_set_list = acl_sets_data['acl-set']
            
            acl_sets_xml = []
            for acl_set in acl_set_list:
                name = saxutils.escape(str(acl_set.get('name', '')))
                acl_type_raw = str(acl_set.get('type', ''))
                # Strip namespace prefix (openconfig-acl:ACL_IPV4 → ACL_IPV4)
                acl_type = saxutils.escape(acl_type_raw.split(':')[-1] if ':' in acl_type_raw else acl_type_raw)
                
                config = acl_set.get('config', {})
                description = saxutils.escape(str(config.get('description', '')))
                
                # Build acl-entries
                entries_xml = []
                acl_entries = acl_set.get('acl-entries', {})
                entry_list = acl_entries.get('acl-entry', [])
                
                for entry in entry_list:
                    seq_id = entry.get('sequence-id', 0)
                    
                    entry_config = entry.get('config', {})
                    entry_desc = saxutils.escape(str(entry_config.get('description', '')))
                    
                    # Get IPv4 protocol - strip namespace prefix
                    ipv4 = entry.get('ipv4', {})
                    ipv4_config = ipv4.get('config', {})
                    protocol_raw = str(ipv4_config.get('protocol', ''))
                    protocol = saxutils.escape(protocol_raw.split(':')[-1] if ':' in protocol_raw else protocol_raw)
                    
                    # Get transport port
                    transport = entry.get('transport', {})
                    transport_config = transport.get('config', {})
                    dest_port = transport_config.get('destination-port', '')
                    
                    # Get action - strip namespace prefix (openconfig-acl:DROP → DROP)
                    actions = entry.get('actions', {})
                    actions_config = actions.get('config', {})
                    action_raw = str(actions_config.get('forwarding-action', ''))
                    forwarding_action = saxutils.escape(action_raw.split(':')[-1] if ':' in action_raw else action_raw)
                    
                    entry_xml = f'''
                <acl-entry>
                    <sequence-id>{seq_id}</sequence-id>
                    <config>
                        <sequence-id>{seq_id}</sequence-id>'''
                    
                    if entry_desc:
                        entry_xml += f'''
                        <description>{entry_desc}</description>'''
                    
                    entry_xml += f'''
                    </config>'''
                    
                    if protocol:
                        entry_xml += f'''
                    <ipv4>
                        <config>
                            <protocol>oc-pkt:{protocol}</protocol>
                        </config>
                    </ipv4>'''
                    
                    if dest_port:
                        entry_xml += f'''
                    <transport>
                        <config>
                            <destination-port>{dest_port}</destination-port>
                        </config>
                    </transport>'''
                    
                    if forwarding_action:
                        entry_xml += f'''
                    <actions>
                        <config>
                            <forwarding-action>oc-acl:{forwarding_action}</forwarding-action>
                        </config>
                    </actions>'''
                    
                    entry_xml += '''
                </acl-entry>'''
                    
                    entries_xml.append(entry_xml)
                
                # Build acl-set XML with namespace prefix for type
                acl_set_xml = f'''
            <acl-set>
                <name>{name}</name>
                <type>oc-acl:{acl_type}</type>
                <config>
                    <name>{name}</name>
                    <type>oc-acl:{acl_type}</type>
                    <description>{description}</description>
                </config>
                <acl-entries>{''.join(entries_xml)}
                </acl-entries>
            </acl-set>'''
                
                acl_sets_xml.append(acl_set_xml)
            
            # Build final data XML with proper namespace declarations
            result = f'''    <data>
        <acl xmlns="http://openconfig.net/yang/acl" 
             xmlns:oc-acl="http://openconfig.net/yang/acl"
             xmlns:oc-pkt="http://openconfig.net/yang/packet-match-types">
            <acl-sets>{''.join(acl_sets_xml)}
            </acl-sets>
        </acl>
    </data>'''
            
            logger.info(f"Converted gNMI data to NETCONF XML: {len(acl_set_list)} ACL table(s)")
            return result
            
        except Exception as e:
            logger.error(f"Error converting gNMI data to NETCONF: {e}")
            import traceback
            traceback.print_exc()
            return "    <data/>"
    
    def _build_ok_reply(self, msg_id: str) -> str:
        """Build OK RPC reply"""
        return f'''<?xml version="1.0" encoding="UTF-8"?>
<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="{msg_id}">
    <ok/>
</rpc-reply>'''
    
    def _build_error_reply(self, msg_id: str, error_type: str, 
                          error_tag: str, error_msg: str = "") -> str:
        """Build error RPC reply"""
        msg_part = f'<error-message>{saxutils.escape(error_msg)}</error-message>' if error_msg else ''
        return f'''<?xml version="1.0" encoding="UTF-8"?>
<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="{msg_id}">
    <rpc-error>
        <error-type>{error_type}</error-type>
        <error-tag>{error_tag}</error-tag>
        {msg_part}
    </rpc-error>
</rpc-reply>'''


