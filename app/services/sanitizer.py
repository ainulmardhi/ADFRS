"""
Sanitizer Service - ADFRS
Handles PII redaction for PDPA 2010 compliance.
"""

import re
from typing import Dict, Any, List, Optional


class Sanitizer:
    """
    Sanitizes log data by redacting Personally Identifiable Information (PII).

    Supports PDPA 2010 (Personal Data Protection Act 2010) compliance
    by redacting:
    - Email addresses
    - Phone numbers (Malaysian format)
    - IC numbers (Malaysian National Registration ID)
    - IP addresses (partial masking)
    - Names (optional)
    """

    # Regex patterns for PII detection

    # Email pattern: matches common email formats
    EMAIL_PATTERN = re.compile(
        r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    )

    # Malaysian phone number patterns
    # Matches: +60-3-1234-5678, 03-1234-5678, 012-3456789, 0123456789
    PHONE_PATTERN = re.compile(
        r'(?:\+?60[- ]?|0)(?:1[0-9][- ]?\d{7,8}|3\d{8}|[4-9]\d{7}|1[02-9]\d{6,7})'
    )

    # Malaysian IC number pattern (YYMMDD-PB-###G or YYMMDDPB###G)
    # Format: 6 digits (birth date), 2 digits (birth place), 4 digits (serial), 1 digit (gender)
    IC_PATTERN = re.compile(
        r'\b\d{6}[- ]?\d{2}[- ]?\d{4}[- ]?\d\d?\b'
    )

    # IP address patterns (IPv4)
    IP_PATTERN = re.compile(
        r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    )

    # Common name patterns (simple heuristic)
    # Matches titles followed by capitalized words
    NAME_PATTERN = re.compile(
        r'\b(?:Mr|Mrs|Ms|Miss|Dr|Prof|Datuk|Dato|Datuk Seri|Dato\' Seri|Tan Sri|Tun)\.?\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\b'
    )

    # Credit card pattern (basic detection)
    CREDIT_CARD_PATTERN = re.compile(
        r'\b(?:\d{4}[- ]?){3}\d{4}\b'
    )

    def __init__(self, redact_names: bool = False):
        """
        Initialize the sanitizer.

        Args:
            redact_names: Whether to redact names (default: False, as names are optional)
        """
        self.redact_names = redact_names

    def redact_pii(self, text: str, redact_names: bool = None) -> str:
        """
        Redact all PII from a text string.

        Args:
            text: Input text
            redact_names: Override name redaction setting

        Returns:
            Text with PII redacted
        """
        if not text:
            return text

        redacted = text

        # Redact in order of specificity
        redacted = self.redact_credit_cards(redacted)
        redacted = self.redact_ic_number(redacted)
        redacted = self.redact_email(redacted)
        redacted = self.redact_phone(redacted)
        redacted = self.redact_ip_address(redacted)

        # Names are optional
        if redact_names or self.redact_names:
            redacted = self.redact_name(redacted)

        return redacted

    def redact_email(self, text: str) -> str:
        """
        Redact email addresses.

        Args:
            text: Input text

        Returns:
            Text with email addresses redacted
        """
        if not text:
            return text

        def replace_email(match):
            email = match.group(0)
            # Keep first character of local part and domain
            parts = email.split('@')
            if len(parts) == 2:
                local, domain = parts
                if len(local) > 0:
                    masked_local = local[0] + '*' * (len(local) - 1)
                    domain_parts = domain.split('.')
                    if len(domain_parts) >= 2:
                        masked_domain = '*.' + '.'.join(domain_parts[1:])
                        return f"{masked_local}@{masked_domain}"
            return '[REDACTED_EMAIL]'

        return self.EMAIL_PATTERN.sub(replace_email, text)

    def redact_phone(self, text: str) -> str:
        """
        Redact phone numbers.

        Args:
            text: Input text

        Returns:
            Text with phone numbers redacted
        """
        if not text:
            return text

        def replace_phone(match):
            phone = match.group(0)
            # Keep country code and first 2-3 digits
            cleaned = re.sub(r'[^\d]', '', phone)
            if len(cleaned) >= 10:
                # Malaysian format: show area code prefix
                return f"+60-{cleaned[2:4]}-***-****"
            elif len(cleaned) >= 9:
                return f"{cleaned[:2]}-***-****"
            return '[REDACTED_PHONE]'

        return self.PHONE_PATTERN.sub(replace_phone, text)

    def redact_ic_number(self, text: str) -> str:
        """
        Redact Malaysian IC numbers.

        Args:
            text: Input text

        Returns:
            Text with IC numbers redacted
        """
        if not text:
            return text

        def replace_ic(match):
            # Replace with format: ******-**-****
            return '******-**-****'

        return self.IC_PATTERN.sub(replace_ic, text)

    def redact_ip_address(self, text: str, partial: bool = True) -> str:
        """
        Redact IP addresses.

        Args:
            text: Input text
            partial: If True, partially mask IP; if False, fully redact

        Returns:
            Text with IP addresses redacted
        """
        if not text:
            return text

        def replace_ip(match):
            ip = match.group(0)
            if partial:
                # Keep first octet, mask rest
                parts = ip.split('.')
                if len(parts) == 4:
                    return f"{parts[0]}.***.***.***"
            return '[REDACTED_IP]'

        return self.IP_PATTERN.sub(replace_ip, text)

    def redact_name(self, text: str) -> str:
        """
        Redact names (optional - may impact readability).

        Args:
            text: Input text

        Returns:
            Text with names redacted
        """
        if not text:
            return text

        def replace_name(match):
            return '[REDACTED_NAME]'

        return self.NAME_PATTERN.sub(replace_name, text)

    def redact_credit_cards(self, text: str) -> str:
        """
        Redact credit card numbers.

        Args:
            text: Input text

        Returns:
            Text with credit card numbers redacted
        """
        if not text:
            return text

        def replace_cc(match):
            cc = match.group(0)
            # Keep last 4 digits
            cleaned = re.sub(r'[^\d]', '', cc)
            if len(cleaned) >= 13:
                return f"****-****-****-{cleaned[-4:]}"
            return '[REDACTED_CARD]'

        return self.CREDIT_CARD_PATTERN.sub(replace_cc, text)

    def sanitize_log_entry(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Sanitize a single log entry by redacting PII.

        Args:
            entry: Log entry dictionary

        Returns:
            Sanitized log entry dictionary
        """
        if not isinstance(entry, dict):
            return entry

        sanitized = entry.copy()

        # Sanitize description
        if 'description' in sanitized and sanitized['description']:
            sanitized['description'] = self.redact_pii(str(sanitized['description']))

        # Sanitize user identifier (email redaction)
        if 'user_identifier' in sanitized and sanitized['user_identifier']:
            user = str(sanitized['user_identifier'])
            if '@' in user:
                sanitized['user_identifier'] = self.redact_email(user)

        # Sanitize source IP (partial masking)
        if 'source_ip' in sanitized and sanitized['source_ip']:
            sanitized['source_ip'] = self.redact_ip_address(str(sanitized['source_ip']))

        # Sanitize raw data if present
        if 'raw_data' in sanitized and isinstance(sanitized['raw_data'], dict):
            sanitized['raw_data'] = self.sanitize_dict(sanitized['raw_data'])

        return sanitized

    def sanitize_dict(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Sanitize a dictionary by redacting PII in all string values.

        Args:
            data: Dictionary to sanitize

        Returns:
            Sanitized dictionary
        """
        if not isinstance(data, dict):
            return data

        sanitized = {}

        for key, value in data.items():
            if isinstance(value, str):
                sanitized[key] = self.redact_pii(value)
            elif isinstance(value, dict):
                sanitized[key] = self.sanitize_dict(value)
            elif isinstance(value, list):
                sanitized[key] = self.sanitize_list(value)
            else:
                sanitized[key] = value

        return sanitized

    def sanitize_list(self, data: List[Any]) -> List[Any]:
        """
        Sanitize a list by redacting PII in all string values.

        Args:
            data: List to sanitize

        Returns:
            Sanitized list
        """
        if not isinstance(data, list):
            return data

        sanitized = []

        for item in data:
            if isinstance(item, str):
                sanitized.append(self.redact_pii(item))
            elif isinstance(item, dict):
                sanitized.append(self.sanitize_dict(item))
            elif isinstance(item, list):
                sanitized.append(self.sanitize_list(item))
            else:
                sanitized.append(item)

        return sanitized

    def sanitize_incident_data(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        """
        Sanitize incident data for reports.

        Args:
            incident: Incident dictionary

        Returns:
            Sanitized incident dictionary
        """
        if not isinstance(incident, dict):
            return incident

        sanitized = incident.copy()

        # Sanitize description
        if 'description' in sanitized and sanitized['description']:
            sanitized['description'] = self.redact_pii(str(sanitized['description']))

        # Sanitize affected users (email redaction)
        if 'affected_users' in sanitized and isinstance(sanitized['affected_users'], list):
            sanitized['affected_users'] = [
                self.redact_email(user) if '@' in str(user) else user
                for user in sanitized['affected_users']
            ]

        return sanitized

    def generate_sanitization_report(self) -> Dict[str, int]:
        """
        Generate a report of what was sanitized in the last operation.

        Note: This would need to be implemented with counters during
        actual sanitization operations. Currently returns empty report.

        Returns:
            Dictionary with counts of redacted items
        """
        return {
            'emails_redacted': 0,
            'phones_redacted': 0,
            'ic_numbers_redacted': 0,
            'ip_addresses_redacted': 0,
            'names_redacted': 0,
            'credit_cards_redacted': 0
        }
