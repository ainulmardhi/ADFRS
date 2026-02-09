"""
Normalizer Service - ADFRS
Normalizes log entries from various formats into a consistent structure.
"""

from typing import Dict, Any, Optional, List
from datetime import datetime
import re


class Normalizer:
    """
    Normalizes log entries from various sources into a consistent format.

    This service processes parsed log entries and ensures they follow
    a standard structure for analysis and reporting.
    """

    # Standard event type mappings
    EVENT_TYPE_MAPPINGS = {
        # Authentication events
        'AUTH': 'AUTHENTICATION',
        'AUTHENTICATION': 'AUTHENTICATION',
        'LOGIN': 'LOGIN',
        'LOGON': 'LOGIN',
        'LOGOUT': 'LOGOUT',
        'LOGOFF': 'LOGOUT',
        'AUTH_FAILURE': 'LOGIN_FAILED',
        'LOGIN_FAILED': 'LOGIN_FAILED',
        'LOGIN_FAILURE': 'LOGIN_FAILED',
        'AUTH_SUCCESS': 'LOGIN',
        'AUTH_SUCCESSFUL': 'LOGIN',
        'AUTHENTICALTION_SUCCESS': 'LOGIN',

        # Access events
        'ACCESS': 'ACCESS',
        'FILE_ACCESS': 'FILE_ACCESS',
        'FILE_READ': 'FILE_ACCESS',
        'READ': 'FILE_ACCESS',

        # Modification events
        'FILE_WRITE': 'FILE_WRITE',
        'WRITE': 'FILE_WRITE',
        'FILE_MODIFY': 'FILE_WRITE',
        'MODIFY': 'FILE_WRITE',
        'CREATE': 'FILE_WRITE',
        'UPDATE': 'FILE_WRITE',

        # Deletion events
        'FILE_DELETE': 'FILE_DELETE',
        'DELETE': 'FILE_DELETE',
        'REMOVE': 'FILE_DELETE',

        # Privilege events
        'PRIVILEGE_ESCALATION': 'PRIVILEGE_ESCALATION',
        'PRIVILEGE_CHANGE': 'PRIVILEGE_ESCALATION',
        'PERMISSION_CHANGE': 'PRIVILEGE_ESCALATION',
        'PERMISSION': 'PRIVILEGE_ESCALATION',
        'GRANT': 'PRIVILEGE_ESCALATION',
        'REVOKE': 'PRIVILEGE_ESCALATION',

        # Data transfer events
        'DATA_TRANSFER': 'DATA_TRANSFER',
        'DATA_EXPORT': 'DATA_TRANSFER',
        'DATA_IMPORT': 'DATA_TRANSFER',
        'DATA_EXFILTRATION': 'DATA_TRANSFER',
        'UPLOAD': 'DATA_TRANSFER',
        'DOWNLOAD': 'DATA_TRANSFER',

        # Security events
        'ERROR': 'ERROR',
        'WARNING': 'WARNING',
        'ALERT': 'ALERT',
        'INFO': 'INFO',
        'CRITICAL': 'CRITICAL',
        'SECURITY': 'SECURITY',

        # Denied access
        'ACCESS_DENIED': 'ACCESS_DENIED',
        'DENIED': 'ACCESS_DENIED',
        'FORBIDDEN': 'ACCESS_DENIED',
        'UNAUTHORIZED': 'ACCESS_DENIED',
        'UNAUTHORISED': 'ACCESS_DENIED',

        # Account events
        'ACCOUNT_CREATED': 'ACCOUNT_CREATED',
        'ACCOUNT_DELETED': 'ACCOUNT_DELETED',
        'ACCOUNT_MODIFIED': 'ACCOUNT_MODIFIED',
        'ACCOUNT_LOCKED': 'ACCOUNT_LOCKED',
        'ACCOUNT_UNLOCKED': 'ACCOUNT_UNLOCKED',
        'PASSWORD_CHANGE': 'PASSWORD_CHANGE',
        'PASSWORD_RESET': 'PASSWORD_RESET',
    }

    @staticmethod
    def normalize_log_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize a single log entry to standard format.

        Ensures all expected fields are present and properly formatted.

        Args:
            entry: Raw log entry dictionary

        Returns:
            Normalized log entry dictionary
        """
        normalized = {
            'timestamp': Normalizer.normalize_timestamp(entry.get('timestamp')),
            'event_id': entry.get('event_id') or Normalizer._generate_event_id(entry),
            'user_identifier': Normalizer._extract_user(entry),
            'source_ip': Normalizer._extract_ip(entry),
            'event_type': Normalizer._normalize_event_type(entry.get('event_type')),
            'description': Normalizer._standardize_description(entry),
            'raw_data': entry.get('raw_data', entry)
        }

        return normalized

    @staticmethod
    def normalize_timestamp(timestamp: Any) -> Optional[datetime]:
        """
        Convert various timestamp formats to datetime object.

        Args:
            timestamp: Timestamp in various formats (string, datetime, etc.)

        Returns:
            datetime object or None if parsing fails
        """
        if timestamp is None:
            return None

        # If already a datetime object, return it
        if isinstance(timestamp, datetime):
            return timestamp

        # Convert to string for parsing
        timestamp_str = str(timestamp).strip()

        if not timestamp_str or timestamp_str.lower() in ('none', 'null', '', '-'):
            return None

        # Common timestamp formats to try
        formats = [
            # ISO 8601 formats
            '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%dT%H:%M:%S.%f',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%dT%H:%M:%S.%fZ',
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%d %H:%M:%S.%f',

            # Date only
            '%Y-%m-%d',

            # Various datetime separators
            '%Y/%m/%d %H:%M:%S',
            '%d/%m/%Y %H:%M:%S',
            '%m/%d/%Y %H:%M:%S',
            '%d-%m-%Y %H:%M:%S',
            '%m-%d-%Y %H:%M:%S',

            # Syslog style
            '%b %d %H:%M:%S',  # Jan 15 10:30:22
            '%b %d, %Y %H:%M:%S',

            # Windows Event Log style
            '%m/%d/%y %I:%M:%S %p',  # 1/15/25 10:30:22 AM
            '%m/%d/%Y %I:%M:%S %p',

            # Compact formats
            '%Y%m%d %H%M%S',
            '%Y%m%dT%H%M%S',
        ]

        for fmt in formats:
            try:
                return datetime.strptime(timestamp_str, fmt)
            except (ValueError, TypeError):
                continue

        # Try extracting just the date if parsing failed
        date_match = re.match(r'(\d{4})[-/](\d{2})[-/](\d{2})', timestamp_str)
        if date_match:
            try:
                return datetime.strptime(date_match.group(0), '%Y-%m-%d')
            except ValueError:
                pass

        return None

    @staticmethod
    def extract_common_fields(entry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Extract common fields from a log entry.

        Looks for various possible field names and extracts their values.

        Args:
            entry: Log entry dictionary

        Returns:
            Dictionary of extracted common fields
        """
        fields = {
            'timestamp': None,
            'event_id': None,
            'user_identifier': None,
            'source_ip': None,
            'event_type': None,
            'description': None
        }

        # Extract timestamp
        for key in ['timestamp', 'time', 'datetime', 'date', '@timestamp',
                    'event_time', 'created', 'createdAt', '_time']:
            if key in entry and entry[key]:
                fields['timestamp'] = entry[key]
                break

        # Extract event ID
        for key in ['event_id', 'eventid', 'id', '_id', 'event', 'eventID']:
            if key in entry and entry[key]:
                fields['event_id'] = entry[key]
                break

        # Extract user
        for key in ['user', 'username', 'user_id', 'userid', 'uid',
                    'account', 'actor', 'principal', 'subject',
                    'authenticated_user']:
            if key in entry and entry[key]:
                fields['user_identifier'] = entry[key]
                break

        # Extract IP address
        for key in ['ip', 'source_ip', 'src_ip', 'client_ip', 'remote_ip',
                    'address', 'source_address', 'src_address', 'host']:
            if key in entry and entry[key]:
                fields['source_ip'] = entry[key]
                break

        # Extract event type
        for key in ['event_type', 'eventtype', 'type', 'action', 'activity',
                    'operation', 'category', 'eventCategory']:
            if key in entry and entry[key]:
                fields['event_type'] = entry[key]
                break

        # Extract description
        for key in ['description', 'desc', 'message', 'details', 'detail',
                    'info', 'summary', 'msg']:
            if key in entry and entry[key]:
                fields['description'] = entry[key]
                break

        return fields

    @staticmethod
    def standardize_event_description(entry: Dict[str, Any]) -> str:
        """
        Create a standardized event description.

        Generates a consistent description format from available fields.

        Args:
            entry: Log entry dictionary

        Returns:
            Standardized description string
        """
        parts = []

        # Add event type if available
        event_type = Normalizer._normalize_event_type(entry.get('event_type'))
        if event_type and event_type != 'UNKNOWN':
            parts.append(event_type.replace('_', ' ').title())

        # Add user if available
        user = Normalizer._extract_user(entry)
        if user:
            parts.append(f"by {user}")

        # Add source IP if available
        ip = Normalizer._extract_ip(entry)
        if ip:
            parts.append(f"from {ip}")

        # Add existing description if it provides more context
        existing_desc = entry.get('description', '')
        if existing_desc and existing_desc not in ' '.join(parts):
            # Check if the existing description adds value
            if len(parts) == 0 or not any(word in existing_desc.lower() for word in ['user', 'from', 'by']):
                parts.append(f"- {existing_desc}")

        return ' '.join(parts) if parts else 'Log event'

    @staticmethod
    def _normalize_event_type(event_type: Any) -> str:
        """
        Normalize event type to standard format.

        Args:
            event_type: Raw event type

        Returns:
            Normalized event type string
        """
        if not event_type:
            return 'UNKNOWN'

        event_type_str = str(event_type).upper().strip()

        return Normalizer.EVENT_TYPE_MAPPINGS.get(event_type_str, event_type_str)

    @staticmethod
    def _extract_user(entry: Dict[str, Any]) -> Optional[str]:
        """
        Extract user identifier from entry.

        Args:
            entry: Log entry dictionary

        Returns:
            User identifier or None
        """
        # Direct fields
        for key in ['user_identifier', 'user', 'username', 'user_id', 'userid',
                    'uid', 'account', 'actor', 'principal']:
            if key in entry and entry[key]:
                user = str(entry[key]).strip()
                if user and user.lower() not in ('none', 'null', '-'):
                    return user

        # Check nested in raw_data
        raw_data = entry.get('raw_data', {})
        if isinstance(raw_data, dict):
            for key in ['user', 'username', 'user_id', 'userid', 'uid']:
                if key in raw_data and raw_data[key]:
                    user = str(raw_data[key]).strip()
                    if user and user.lower() not in ('none', 'null', '-'):
                        return user

        return None

    @staticmethod
    def _extract_ip(entry: Dict[str, Any]) -> Optional[str]:
        """
        Extract IP address from entry.

        Args:
            entry: Log entry dictionary

        Returns:
            IP address string or None
        """
        # Direct fields
        for key in ['source_ip', 'ip', 'src_ip', 'client_ip', 'remote_ip',
                    'address', 'source_address', 'src_address', 'host']:
            if key in entry and entry[key]:
                ip = str(entry[key]).strip()
                if ip and ip.lower() not in ('none', 'null', '-', 'localhost'):
                    return ip

        # Check nested in raw_data
        raw_data = entry.get('raw_data', {})
        if isinstance(raw_data, dict):
            for key in ['ip', 'source_ip', 'src_ip', 'client_ip']:
                if key in raw_data and raw_data[key]:
                    ip = str(raw_data[key]).strip()
                    if ip and ip.lower() not in ('none', 'null', '-', 'localhost'):
                        return ip

        return None

    @staticmethod
    def _standardize_description(entry: Dict[str, Any]) -> str:
        """
        Standardize event description.

        Args:
            entry: Log entry dictionary

        Returns:
            Standardized description string
        """
        # Use existing description if present
        description = entry.get('description')
        if description:
            desc_str = str(description).strip()
            if desc_str and desc_str.lower() not in ('none', 'null', '-'):
                return desc_str

        # Generate description from other fields
        return Normalizer.standardize_event_description(entry)

    @staticmethod
    def _generate_event_id(entry: Dict[str, Any]) -> str:
        """
        Generate a unique event ID if none exists.

        Args:
            entry: Log entry dictionary

        Returns:
            Generated event ID string
        """
        import hashlib

        # Create hash from entry content
        content = str(entry)
        hash_obj = hashlib.md5(content.encode())
        return f"EVT-{hash_obj.hexdigest()[:8].upper()}"

    @staticmethod
    def normalize_batch(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Normalize a batch of log entries.

        Args:
            entries: List of log entry dictionaries

        Returns:
            List of normalized log entry dictionaries
        """
        return [Normalizer.normalize_log_entry(entry) for entry in entries]
