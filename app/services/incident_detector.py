"""
Incident Detector Service - ADFRS
Detects security incidents from normalized log entries.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from collections import defaultdict
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.models.log_entry import LogEntry


class IncidentDetector:
    """
    Detects security incidents from log entries using rule-based patterns.

    Implements detection rules for:
    1. Brute force attacks (multiple failed logins from same IP)
    2. Privilege escalation (sudden admin access)
    3. Multiple failed authentication (pattern across users)
    4. Off-hours access (access outside business hours)
    5. Unusual data transfer (large file operations)
    """

    # Business hours for off-hours detection (9 AM - 6 PM, Monday-Friday)
    BUSINESS_HOURS_START = 9
    BUSINESS_HOURS_END = 18
    BUSINESS_DAYS = [0, 1, 2, 3, 4]  # Monday-Friday (0=Monday)

    # Thresholds for detection
    BRUTE_FORCE_THRESHOLD = 5  # Failed logins from same IP
    BRUTE_FORCE_TIMEWINDOW_MINUTES = 10

    LARGE_FILE_THRESHOLD_MB = 100  # Size threshold for unusual data transfer
    DATA_TRANSFER_TIMEWINDOW_MINUTES = 30

    def __init__(self):
        """Initialize the incident detector."""
        self.detected_incidents = []

    def detect_incidents(self, log_file_id: int, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Run all detection rules on log entries.

        Args:
            log_file_id: ID of the log file being analyzed
            entries: List of normalized log entries

        Returns:
            List of detected incident dictionaries
        """
        incidents = []

        # Run each detection rule
        incidents.extend(self._detect_brute_force(log_file_id, entries))
        incidents.extend(self._detect_privilege_escalation(log_file_id, entries))
        incidents.extend(self._detect_off_hours_access(log_file_id, entries))
        incidents.extend(self._detect_unusual_data_transfer(log_file_id, entries))
        incidents.extend(self._detect_multiple_failed_auth(log_file_id, entries))
        incidents.extend(self._detect_account_anomalies(log_file_id, entries))

        self.detected_incidents = incidents
        return incidents

    def _detect_brute_force(self, log_file_id: int, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect brute force attacks (5+ failed logins from same IP).

        Args:
            log_file_id: ID of the log file
            entries: List of normalized log entries

        Returns:
            List of detected incident dictionaries
        """
        incidents = []

        # Group failed logins by IP
        ip_failed_logins = defaultdict(list)

        for entry in entries:
            if entry.get('event_type') == 'LOGIN_FAILED' and entry.get('source_ip'):
                ip_failed_logins[entry['source_ip']].append(entry)

        # Check for brute force patterns
        for ip, failed_entries in ip_failed_logins.items():
            if len(failed_entries) >= self.BRUTE_FORCE_THRESHOLD:
                # Calculate time window
                timestamps = [e.get('timestamp') for e in failed_entries if e.get('timestamp')]
                if timestamps:
                    timestamps.sort()
                    time_span = (timestamps[-1] - timestamps[0]).total_seconds() / 60

                    # Only flag if within time window or persistent attempts
                    if time_span <= self.BRUTE_FORCE_TIMEWINDOW_MINUTES or len(failed_entries) >= 10:
                        affected_users = list(set([
                            e.get('user_identifier') for e in failed_entries
                            if e.get('user_identifier')
                        ]))

                        incident = {
                            'log_file_id': log_file_id,
                            'incident_type': 'BRUTE_FORCE_ATTACK',
                            'severity': IncidentSeverity.HIGH if len(failed_entries) >= 10 else IncidentSeverity.MEDIUM,
                            'description': (
                                f'Detected {len(failed_entries)} failed login attempts from IP address {ip}. '
                                f'Attacked users: {", ".join(affected_users) if affected_users else "multiple users"}. '
                                f'Time span: {time_span:.1f} minutes.'
                            ),
                            'affected_users': affected_users,
                            'timeline_start': timestamps[0],
                            'timeline_end': timestamps[-1],
                            'related_events': [e.get('event_id') for e in failed_entries if e.get('event_id')]
                        }
                        incidents.append(incident)

        return incidents

    def _detect_privilege_escalation(self, log_file_id: int, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect privilege escalation events.

        Args:
            log_file_id: ID of the log file
            entries: List of normalized log entries

        Returns:
            List of detected incident dictionaries
        """
        incidents = []

        for entry in entries:
            event_type = entry.get('event_type', '')

            # Look for privilege escalation events
            if event_type in ['PRIVILEGE_ESCALATION', 'PERMISSION_CHANGE', 'GRANT']:
                user = entry.get('user_identifier', 'Unknown')
                description = entry.get('description', '')

                incident = {
                    'log_file_id': log_file_id,
                    'incident_type': 'PRIVILEGE_ESCALATION',
                    'severity': IncidentSeverity.HIGH,
                    'description': f'Privilege escalation detected for user {user}. {description}',
                    'affected_users': [user] if user else [],
                    'timeline_start': entry.get('timestamp'),
                    'timeline_end': entry.get('timestamp'),
                    'related_events': [entry.get('event_id')] if entry.get('event_id') else []
                }
                incidents.append(incident)

        return incidents

    def _detect_off_hours_access(self, log_file_id: int, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect access outside business hours.

        Args:
            log_file_id: ID of the log file
            entries: List of normalized log entries

        Returns:
            List of detected incident dictionaries
        """
        incidents = []

        # Group by user to identify patterns
        user_access_times = defaultdict(list)

        for entry in entries:
            if entry.get('event_type') == 'LOGIN' and entry.get('timestamp'):
                user = entry.get('user_identifier', 'Unknown')
                user_access_times[user].append(entry)

        # Check for off-hours access patterns
        for user, access_entries in user_access_times.items():
            off_hours_entries = []

            for entry in access_entries:
                timestamp = entry.get('timestamp')
                if timestamp and self._is_off_hours(timestamp):
                    off_hours_entries.append(entry)

            # Flag if multiple off-hours access events
            if len(off_hours_entries) >= 3:
                timestamps = [e.get('timestamp') for e in off_hours_entries]
                timestamps.sort()

                incident = {
                    'log_file_id': log_file_id,
                    'incident_type': 'OFF_HOURS_ACCESS',
                    'severity': IncidentSeverity.LOW,
                    'description': (
                        f'Detected {len(off_hours_entries)} off-hours access events by user {user}. '
                        f'Access occurred outside normal business hours (9AM-6PM, Mon-Fri).'
                    ),
                    'affected_users': [user] if user else [],
                    'timeline_start': timestamps[0],
                    'timeline_end': timestamps[-1],
                    'related_events': [e.get('event_id') for e in off_hours_entries if e.get('event_id')]
                }
                incidents.append(incident)

        return incidents

    def _detect_unusual_data_transfer(self, log_file_id: int, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect unusual data transfer activity.

        Args:
            log_file_id: ID of the log file
            entries: List of normalized log entries

        Returns:
            List of detected incident dictionaries
        """
        incidents = []

        for entry in entries:
            event_type = entry.get('event_type', '')
            description = entry.get('description', '').lower()

            # Look for data transfer events
            if event_type == 'DATA_TRANSFER' or any(keyword in description for keyword in
                                                      ['upload', 'download', 'export', 'transfer', 'exfiltrate']):
                # Check for large file indicators in description
                size_mb = self._extract_file_size(description)

                if size_mb and size_mb >= self.LARGE_FILE_THRESHOLD_MB:
                    user = entry.get('user_identifier', 'Unknown')

                    incident = {
                        'log_file_id': log_file_id,
                        'incident_type': 'UNUSUAL_DATA_TRANSFER',
                        'severity': IncidentSeverity.HIGH,
                        'description': (
                            f'Detected unusual data transfer activity by user {user}. '
                            f'File size: {size_mb:.1f} MB exceeds threshold of {self.LARGE_FILE_THRESHOLD_MB} MB. '
                            f'This may indicate data exfiltration.'
                        ),
                        'affected_users': [user] if user else [],
                        'timeline_start': entry.get('timestamp'),
                        'timeline_end': entry.get('timestamp'),
                        'related_events': [entry.get('event_id')] if entry.get('event_id') else []
                    }
                    incidents.append(incident)

        return incidents

    def _detect_multiple_failed_auth(self, log_file_id: int, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect multiple failed authentication attempts across users.

        Args:
            log_file_id: ID of the log file
            entries: List of normalized log entries

        Returns:
            List of detected incident dictionaries
        """
        incidents = []

        # Group failed logins by time windows
        time_window_minutes = 60
        window_start = None
        failed_entries_in_window = []

        for entry in sorted(entries, key=lambda x: x.get('timestamp') or datetime.min):
            if entry.get('event_type') != 'LOGIN_FAILED':
                continue

            timestamp = entry.get('timestamp')
            if not timestamp:
                continue

            if window_start is None:
                window_start = timestamp
                failed_entries_in_window = [entry]
            elif (timestamp - window_start).total_seconds() <= time_window_minutes * 60:
                failed_entries_in_window.append(entry)
            else:
                # Check the window
                if len(failed_entries_in_window) >= 15:  # 15+ failed attempts in an hour
                    unique_users = set([
                        e.get('user_identifier') for e in failed_entries_in_window
                        if e.get('user_identifier')
                    ])

                    if len(unique_users) >= 5:  # Affecting 5+ different users
                        incident = {
                            'log_file_id': log_file_id,
                            'incident_type': 'WIDESPREAD_AUTH_FAILURE',
                            'severity': IncidentSeverity.MEDIUM,
                            'description': (
                                f'Detected widespread authentication failure affecting '
                                f'{len(unique_users)} users with {len(failed_entries_in_window)} '
                                f'failed attempts within {time_window_minutes} minutes. '
                                f'This may indicate a credential stuffing attack or system issue.'
                            ),
                            'affected_users': list(unique_users),
                            'timeline_start': window_start,
                            'timeline_end': failed_entries_in_window[-1].get('timestamp'),
                            'related_events': [e.get('event_id') for e in failed_entries_in_window if e.get('event_id')]
                        }
                        incidents.append(incident)

                # Start new window
                window_start = timestamp
                failed_entries_in_window = [entry]

        # Check final window
        if len(failed_entries_in_window) >= 15:
            unique_users = set([
                e.get('user_identifier') for e in failed_entries_in_window
                if e.get('user_identifier')
            ])

            if len(unique_users) >= 5:
                incident = {
                    'log_file_id': log_file_id,
                    'incident_type': 'WIDESPREAD_AUTH_FAILURE',
                    'severity': IncidentSeverity.MEDIUM,
                    'description': (
                        f'Detected widespread authentication failure affecting '
                        f'{len(unique_users)} users with {len(failed_entries_in_window)} '
                        f'failed attempts within {time_window_minutes} minutes.'
                    ),
                    'affected_users': list(unique_users),
                    'timeline_start': window_start,
                    'timeline_end': failed_entries_in_window[-1].get('timestamp'),
                    'related_events': [e.get('event_id') for e in failed_entries_in_window if e.get('event_id')]
                }
                incidents.append(incident)

        return incidents

    def _detect_account_anomalies(self, log_file_id: int, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect account-related anomalies.

        Args:
            log_file_id: ID of the log file
            entries: List of normalized log entries

        Returns:
            List of detected incident dictionaries
        """
        incidents = []

        for entry in entries:
            event_type = entry.get('event_type', '')

            # Look for account-related events
            if event_type in ['ACCOUNT_LOCKED', 'ACCOUNT_DELETED', 'PASSWORD_RESET']:
                user = entry.get('user_identifier', 'Unknown')
                severity = IncidentSeverity.MEDIUM

                if event_type == 'ACCOUNT_DELETED':
                    severity = IncidentSeverity.HIGH

                incident = {
                    'log_file_id': log_file_id,
                    'incident_type': event_type,
                    'severity': severity,
                    'description': f'{event_type.replace("_", " ").title()} event detected for user {user}.',
                    'affected_users': [user] if user else [],
                    'timeline_start': entry.get('timestamp'),
                    'timeline_end': entry.get('timestamp'),
                    'related_events': [entry.get('event_id')] if entry.get('event_id') else []
                }
                incidents.append(incident)

        return incidents

    def _is_off_hours(self, timestamp: datetime) -> bool:
        """
        Check if a timestamp is outside business hours.

        Args:
            timestamp: Datetime to check

        Returns:
            True if off-hours, False otherwise
        """
        # Weekend check (Saturday=5, Sunday=6)
        if timestamp.weekday() >= 5:
            return True

        # Outside business hours check
        hour = timestamp.hour
        if hour < self.BUSINESS_HOURS_START or hour >= self.BUSINESS_HOURS_END:
            return True

        return False

    def _extract_file_size(self, description: str) -> Optional[float]:
        """
        Extract file size from description text.

        Args:
            description: Description text

        Returns:
            File size in MB or None
        """
        import re

        # Look for patterns like "100 MB", "1.5 GB", etc.
        patterns = [
            r'(\d+\.?\d*)\s*(?:MB|Mb|megabyte)',
            r'(\d+\.?\d*)\s*(?:GB|Gb|gigabyte)',
            r'(\d+\.?\d*)\s*(?:KB|Kb|kilobyte)'
        ]

        for pattern in patterns:
            match = re.search(pattern, description, re.IGNORECASE)
            if match:
                size = float(match.group(1))

                # Convert to MB
                if 'GB' in pattern or 'gigabyte' in pattern.lower():
                    return size * 1024
                elif 'KB' in pattern or 'kilobyte' in pattern.lower():
                    return size / 1024
                else:
                    return size

        return None

    @staticmethod
    def classify_severity(incident_data: Dict[str, Any]) -> IncidentSeverity:
        """
        Classify incident severity based on available information.

        Args:
            incident_data: Incident data dictionary

        Returns:
            IncidentSeverity value
        """
        # If severity is already determined, use it
        if 'severity' in incident_data and isinstance(incident_data['severity'], IncidentSeverity):
            return incident_data['severity']

        # Otherwise, classify based on incident type and other factors
        incident_type = incident_data.get('incident_type', '').upper()

        # High severity incidents
        if incident_type in ['BRUTE_FORCE_ATTACK', 'PRIVILEGE_ESCALATION',
                             'UNUSUAL_DATA_TRANSFER', 'ACCOUNT_DELETED']:
            return IncidentSeverity.HIGH

        # Medium severity incidents
        if incident_type in ['WIDESPREAD_AUTH_FAILURE', 'OFF_HOURS_ACCESS',
                             'ACCOUNT_LOCKED']:
            return IncidentSeverity.MEDIUM

        # Default to low
        return IncidentSeverity.LOW

    def create_incident_records(self, log_file_id: int) -> List[Incident]:
        """
        Create Incident model records from detected incidents.

        Args:
            log_file_id: ID of the log file

        Returns:
            List of created Incident instances
        """
        incidents = []

        for incident_data in self.detected_incidents:
            # Ensure severity is properly classified
            severity = self.classify_severity(incident_data)

            incident = Incident.create(
                log_file_id=log_file_id,
                incident_type=incident_data['incident_type'],
                description=incident_data['description'],
                severity=severity,
                affected_users=incident_data.get('affected_users', []),
                timeline_start=incident_data.get('timeline_start'),
                timeline_end=incident_data.get('timeline_end'),
                related_events=incident_data.get('related_events', [])
            )
            incidents.append(incident)

        return incidents
