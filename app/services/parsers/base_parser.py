"""
Base Parser - ADFRS
Abstract base class for all log parsers.
"""

from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from datetime import datetime
import os


class BaseParser(ABC):
    """
    Abstract base class for log file parsers.

    All specific parsers (CSV, JSON, TXT) should extend this class
    and implement the parse() method.
    """

    def __init__(self, file_path: str):
        """
        Initialize the parser with a file path.

        Args:
            file_path: Path to the log file to parse
        """
        self.file_path = file_path
        self.filename = os.path.basename(file_path)

    @abstractmethod
    def parse(self) -> List[Dict[str, Any]]:
        """
        Parse the log file and return normalized entries.

        Each entry should contain at least:
        - timestamp: datetime object or None
        - event_id: string or None
        - user_identifier: string or None
        - source_ip: string or None
        - event_type: string or None
        - description: string or None
        - raw_data: dict containing original data

        Returns:
            List of normalized log entry dictionaries
        """
        pass

    def validate_file_exists(self) -> bool:
        """
        Check if the file exists.

        Returns:
            True if file exists, False otherwise
        """
        return os.path.exists(self.file_path) and os.path.isfile(self.file_path)

    def get_file_size(self) -> int:
        """
        Get the size of the file in bytes.

        Returns:
            File size in bytes
        """
        if self.validate_file_exists():
            return os.path.getsize(self.file_path)
        return 0

    def parse_timestamp(self, timestamp_str: str) -> Optional[datetime]:
        """
        Parse a timestamp string into a datetime object.

        Attempts multiple common timestamp formats.

        Args:
            timestamp_str: String representation of timestamp

        Returns:
            datetime object or None if parsing fails
        """
        if not timestamp_str:
            return None

        # Common timestamp formats to try
        formats = [
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%d %H:%M:%S.%f',
            '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%dT%H:%M:%S.%f',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%dT%H:%M:%S.%fZ',
            '%d/%m/%Y %H:%M:%S',
            '%m/%d/%Y %H:%M:%S',
            '%Y/%m/%d %H:%M:%S',
            '%b %d %H:%M:%S',
            '%b %d, %Y %H:%M:%S',
            '%d %b %Y %H:%M:%S',
            '%Y-%m-%d',
        ]

        for fmt in formats:
            try:
                return datetime.strptime(str(timestamp_str).strip(), fmt)
            except (ValueError, TypeError):
                continue

        return None

    def extract_ip_address(self, data: Dict[str, Any]) -> Optional[str]:
        """
        Extract IP address from a dictionary of data.

        Looks for common field names that might contain IP addresses.

        Args:
            data: Dictionary of log entry data

        Returns:
            IP address string or None
        """
        ip_fields = ['ip', 'source_ip', 'src_ip', 'client_ip', 'remote_ip',
                     'address', 'source_address', 'src_address', 'host']

        for field in ip_fields:
            if field in data and data[field]:
                ip = str(data[field]).strip()
                # Basic IP validation
                if self._is_valid_ip(ip):
                    return ip

        return None

    def _is_valid_ip(self, ip: str) -> bool:
        """
        Basic validation for IP addresses.

        Args:
            ip: IP address string

        Returns:
            True if appears to be a valid IP
        """
        if not ip:
            return False

        # Simple check for IPv4 format
        parts = ip.split('.')
        if len(parts) == 4:
            try:
                return all(0 <= int(p) <= 255 for p in parts)
            except ValueError:
                return False

        # Simple check for IPv6 format (contains colons)
        if ':' in ip:
            parts = ip.split(':')
            return len(parts) <= 8

        return False

    def extract_user_identifier(self, data: Dict[str, Any]) -> Optional[str]:
        """
        Extract user identifier from a dictionary of data.

        Looks for common field names that might contain user identifiers.

        Args:
            data: Dictionary of log entry data

        Returns:
            User identifier string or None
        """
        user_fields = ['user', 'username', 'user_id', 'userid', 'uid',
                       'account', 'actor', 'principal', 'subject',
                       'authenticated_user', 'login', 'email']

        for field in user_fields:
            if field in data and data[field]:
                return str(data[field]).strip()

        return None

    def normalize_event_type(self, event_type: str) -> str:
        """
        Normalize an event type string to a standard format.

        Args:
            event_type: Raw event type string

        Returns:
            Normalized event type string
        """
        if not event_type:
            return 'UNKNOWN'

        event_type = str(event_type).upper().strip()

        # Common event type mappings
        mappings = {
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
            'ACCESS': 'ACCESS',
            'FILE_ACCESS': 'FILE_ACCESS',
            'FILE_READ': 'FILE_ACCESS',
            'FILE_WRITE': 'FILE_WRITE',
            'FILE_DELETE': 'FILE_DELETE',
            'PRIVILEGE_ESCALATION': 'PRIVILEGE_ESCALATION',
            'PRIVILEGE_CHANGE': 'PRIVILEGE_ESCALATION',
            'PERMISSION_CHANGE': 'PRIVILEGE_ESCALATION',
            'DATA_TRANSFER': 'DATA_TRANSFER',
            'DATA_EXPORT': 'DATA_TRANSFER',
            'DATA_EXFILTRATION': 'DATA_TRANSFER',
            'ERROR': 'ERROR',
            'WARNING': 'WARNING',
            'INFO': 'INFO',
        }

        return mappings.get(event_type, event_type)

    def create_normalized_entry(self, raw_data: Dict[str, Any],
                                 timestamp: Optional[str] = None,
                                 event_id: Optional[str] = None,
                                 user_identifier: Optional[str] = None,
                                 source_ip: Optional[str] = None,
                                 event_type: Optional[str] = None,
                                 description: Optional[str] = None) -> Dict[str, Any]:
        """
        Create a normalized log entry dictionary.

        Args:
            raw_data: Original raw log data
            timestamp: Raw timestamp string
            event_id: Event identifier
            user_identifier: User identifier
            source_ip: Source IP address
            event_type: Event type
            description: Event description

        Returns:
            Normalized log entry dictionary
        """
        parsed_timestamp = self.parse_timestamp(timestamp) if timestamp else None

        # Extract fields from raw_data if not provided
        if not user_identifier:
            user_identifier = self.extract_user_identifier(raw_data)
        if not source_ip:
            source_ip = self.extract_ip_address(raw_data)

        normalized = {
            'timestamp': parsed_timestamp,
            'event_id': event_id,
            'user_identifier': user_identifier,
            'source_ip': source_ip,
            'event_type': self.normalize_event_type(event_type) if event_type else None,
            'description': description,
            'raw_data': raw_data
        }

        return normalized
