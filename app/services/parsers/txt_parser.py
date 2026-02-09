"""
TXT Parser - ADFRS
Parses plain text log files using regex patterns.
"""

import re
from typing import List, Dict, Any, Optional, Pattern
from datetime import datetime
from app.services.parsers.base_parser import BaseParser


class TXTParser(BaseParser):
    """
    Parser for plain text log files.

    Supports common log formats including:
    - Apache access logs
    - Apache error logs
    - Nginx access logs
    - Syslog format
    - Windows Event Log format
    - Generic timestamp-based logs
    """

    def __init__(self, file_path: str, log_format: str = 'auto'):
        """
        Initialize the TXT parser.

        Args:
            file_path: Path to the text file
            log_format: Format hint ('auto', 'apache_access', 'apache_error',
                                     'nginx', 'syslog', 'windows', 'generic')
        """
        super().__init__(file_path)
        self.log_format = log_format
        self.compiled_patterns = self._compile_patterns()

    def _compile_patterns(self) -> Dict[str, Pattern]:
        """
        Compile regex patterns for log parsing.

        Returns:
            Dictionary of compiled regex patterns
        """
        patterns = {
            # Apache access log format
            'apache_access': re.compile(
                r'(?P<ip>\d+\.\d+\.\d+\.\d+) - (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] '
                r'"(?P<method>\w+) (?P<path>\S+) (?P<protocol>\S+)" (?P<status>\d+) '
                r'(?P<size>\d+|-)(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?'
            ),

            # Apache error log format
            'apache_error': re.compile(
                r'\[(?P<timestamp>[^\]]+)\] \[(?P<level>\w+)\](?: \[client (?P<ip>\d+\.\d+\.\d+\.\d+)\])? '
                r'(?P<message>.*)'
            ),

            # Nginx access log format
            'nginx': re.compile(
                r'(?P<ip>\d+\.\d+\.\d+\.\d+) - (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] '
                r'"(?P<method>\w+) (?P<path>\S+) (?P<protocol>\S+)" (?P<status>\d+) '
                r'(?P<size>\d+) "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"'
            ),

            # Syslog format (RFC 3164)
            'syslog': re.compile(
                r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) (?P<host>\S+) '
                r'(?P<process>\S+?)(\[(?P<pid>\d+)\])?: (?P<message>.*)'
            ),

            # Syslog format (RFC 5424)
            'syslog5424': re.compile(
                r'<(?P<prival>\d+)>(?P<version>\d+) (?P<timestamp>\S+) (?P<host>\S+) '
                r'(?P<app>\S+) (?P<procid>\S+) (?P<msgid>\S+) (?P<structured>\[.*?\])? '
                r'(?P<message>.*)'
            ),

            # Windows Event Log format
            'windows': re.compile(
                r'(?P<timestamp>\d{2}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+[AP]M)\s+'
                r'(?:LogName=(?P<log_name>\S+)\s+)?'
                r'(?:Source=(?P<source>\S+)\s+)?'
                r'(?:EventID=(?P<event_id>\d+)\s+)?'
                r'(?:User=(?P<user>\S+)\s+)?'
                r'(?:Computer=(?P<computer>\S+)\s+)?'
                r'(?P<message>.*)'
            ),

            # Generic timestamp + message format
            'generic': re.compile(
                r'(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+'
                r'(?:\[(?P<level>\w+)\]\s+)?'
                r'(?:\[(?P<user>\w+)\]\s+)?'
                r'(?:\[(?P<ip>[\d.]+)\]\s+)?'
                r'(?P<message>.*)'
            ),

            # Generic login/logout pattern
            'auth': re.compile(
                r'(?P<timestamp>[\d\-T:\s\.]+)(?:Z|\s+[+-]\d{2}:\d{2})?\s+'
                r'(?:user\s+)?(?:"?(?P<user>\w+)"?)\s+'
                r'(?P<action>logged\s+(?:in|out)|login|logout|authentication\s+(?:succeeded|failed))\s+'
                r'(?:from\s+(?P<ip>[\d.]+))?',
                re.IGNORECASE
            ),

            # SSH authentication pattern
            'ssh': re.compile(
                r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+'
                r'(?P<message>(?:(?P<action>Accepted|Failed)\s+(?P<method>\w+)\s+for\s+(?P<user>\S+)\s+'
                r'from\s+(?P<ip>[\d.]+) port\s+(?P<port>\d+)(?:\s+\w+)?))'
            ),

            # Failed password pattern
            'failed_auth': re.compile(
                r'(?P<timestamp>[\d\-T:\s\.]+)(?:Z|\s+[+-]\d{2}:\d{2})?\s+'
                r'.*?(?:(?P<user>\S+)\s+)?(?:failed|invalid|incorrect|denied).*?(?:password|authentication|login)'
                r'.*?(?:from\s+)?(?:(?P<ip>[\d.]+)|host\s+\S+)?',
                re.IGNORECASE
            )
        }

        return patterns

    def parse(self) -> List[Dict[str, Any]]:
        """
        Parse the text file and return normalized entries.

        Returns:
            List of normalized log entry dictionaries
        """
        if not self.validate_file_exists():
            raise FileNotFoundError(f"File not found: {self.file_path}")

        entries = []

        try:
            with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
                line_number = 0
                for line in f:
                    line_number += 1
                    line = line.strip()

                    # Skip empty lines and comments
                    if not line or line.startswith('#'):
                        continue

                    normalized = self._parse_line(line, line_number)
                    if normalized:
                        entries.append(normalized)

        except Exception as e:
            raise ValueError(f"Error parsing text file: {str(e)}")

        return entries

    def _parse_line(self, line: str, line_number: int) -> Optional[Dict[str, Any]]:
        """
        Parse a single log line into a normalized entry.

        Args:
            line: Log line to parse
            line_number: Line number for generating event IDs

        Returns:
            Normalized log entry dictionary or None
        """
        # Try each pattern until one matches
        patterns_to_try = self._get_patterns_to_try()

        for pattern_name in patterns_to_try:
            pattern = self.compiled_patterns.get(pattern_name)
            if not pattern:
                continue

            match = pattern.match(line)
            if match:
                return self._process_match(match, pattern_name, line, line_number)

        # If no pattern matches, create a basic entry
        return self._create_generic_entry(line, line_number)

    def _get_patterns_to_try(self) -> List[str]:
        """
        Get list of patterns to try, in order.

        Returns:
            List of pattern names
        """
        if self.log_format == 'auto':
            # Try most specific patterns first
            return ['apache_access', 'nginx', 'apache_error', 'ssh', 'syslog5424',
                    'syslog', 'windows', 'auth', 'failed_auth', 'generic']
        else:
            # Use specified format
            return [self.log_format, 'generic']

    def _process_match(self, match: re.Match, pattern_name: str,
                       raw_line: str, line_number: int) -> Optional[Dict[str, Any]]:
        """
        Process a regex match into a normalized entry.

        Args:
            match: Regex match object
            pattern_name: Name of the pattern that matched
            raw_line: Original log line
            line_number: Line number

        Returns:
            Normalized log entry dictionary
        """
        groups = match.groupdict()

        # Extract common fields based on pattern
        timestamp = groups.get('timestamp', '')
        event_id = groups.get('event_id', f'EVT-{line_number}')
        user_identifier = groups.get('user', '') or groups.get('user_identifier', '')
        source_ip = groups.get('ip', '') or groups.get('client', '') or groups.get('source_ip', '')
        message = groups.get('message', '')

        # Determine event type based on pattern and content
        event_type = self._determine_event_type(pattern_name, groups, message)

        # Create description
        description = self._create_description(pattern_name, groups, message)

        # Build raw data
        raw_data = {'raw_line': raw_line, 'format': pattern_name}
        raw_data.update({k: v for k, v in groups.items() if v is not None})

        return self.create_normalized_entry(
            raw_data=raw_data,
            timestamp=timestamp,
            event_id=event_id,
            user_identifier=user_identifier,
            source_ip=source_ip,
            event_type=event_type,
            description=description
        )

    def _determine_event_type(self, pattern_name: str, groups: Dict[str, str],
                              message: str) -> str:
        """
        Determine the event type from pattern match groups.

        Args:
            pattern_name: Name of the pattern that matched
            groups: Match groups
            message: Message content

        Returns:
            Normalized event type string
        """
        message_lower = message.lower() if message else ''

        # Check for authentication events
        if 'action' in groups:
            action = groups['action'].lower()
            if 'failed' in action or 'denied' in action:
                return 'LOGIN_FAILED'
            elif 'accepted' in action or 'succeeded' in action:
                return 'LOGIN'

        # Check message content
        if any(word in message_lower for word in ['failed login', 'login failed', 'authentication failed',
                                                    'invalid password', 'incorrect password']):
            return 'LOGIN_FAILED'
        elif any(word in message_lower for word in ['login', 'logged in', 'authentication succeeded']):
            return 'LOGIN'
        elif any(word in message_lower for word in ['logout', 'logged out', 'session closed']):
            return 'LOGOUT'
        elif any(word in message_lower for word in ['privilege', 'permission', 'escalation']):
            return 'PRIVILEGE_ESCALATION'
        elif any(word in message_lower for word in ['access denied', 'forbidden', 'unauthorized']):
            return 'ACCESS_DENIED'
        elif any(word in message_lower for word in ['error', 'critical', 'exception']):
            return 'ERROR'
        elif pattern_name in ['apache_access', 'nginx']:
            status = groups.get('status', '')
            if status and int(status) >= 400:
                return 'ACCESS_DENIED'
            return 'ACCESS'

        return 'INFO'

    def _create_description(self, pattern_name: str, groups: Dict[str, str],
                           message: str) -> str:
        """
        Create a human-readable description from parsed groups.

        Args:
            pattern_name: Name of the pattern that matched
            groups: Match groups
            message: Message content

        Returns:
            Description string
        """
        if message:
            return message

        # Build description from groups
        parts = []

        if 'method' in groups and 'path' in groups:
            parts.append(f"{groups['method']} {groups['path']}")

        if 'status' in groups:
            parts.append(f"Status: {groups['status']}")

        if 'level' in groups:
            parts.append(f"Level: {groups['level']}")

        return ' - '.join(parts) if parts else pattern_name

    def _create_generic_entry(self, line: str, line_number: int) -> Optional[Dict[str, Any]]:
        """
        Create a basic entry for unmatched lines.

        Args:
            line: Unmatched log line
            line_number: Line number

        Returns:
            Basic normalized entry
        """
        raw_data = {'raw_line': line, 'format': 'unknown'}

        return self.create_normalized_entry(
            raw_data=raw_data,
            timestamp=None,
            event_id=f'EVT-{line_number}',
            user_identifier=None,
            source_ip=None,
            event_type=None,
            description=line[:200]  # Truncate long lines
        )
