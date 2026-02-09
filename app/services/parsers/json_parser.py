"""
JSON Parser - ADFRS
Parses JSON format log files.
"""

import json
from typing import List, Dict, Any, Optional
from app.services.parsers.base_parser import BaseParser


class JSONParser(BaseParser):
    """
    Parser for JSON format log files.

    Supports:
    - JSON array of objects
    - JSONL (newline-delimited JSON)
    - Single JSON object representing a log entry
    """

    def __init__(self, file_path: str):
        """
        Initialize the JSON parser.

        Args:
            file_path: Path to the JSON file
        """
        super().__init__(file_path)
        self.format = None  # 'array', 'jsonl', or 'single'

    def detect_format(self) -> str:
        """
        Detect the JSON format of the file.

        Returns:
            'array', 'jsonl', or 'single'
        """
        if not self.validate_file_exists():
            return 'unknown'

        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                # Try reading first character to determine format
                first_char = f.read(1).strip()
                f.seek(0)

                if first_char == '[':
                    return 'array'
                elif first_char == '{':
                    # Check if it's JSONL by looking for multiple lines
                    lines = f.readlines()
                    if len(lines) > 1:
                        # Multiple lines starting with { suggests JSONL
                        return 'jsonl'
                    return 'single'
        except Exception:
            pass

        return 'unknown'

    def parse(self) -> List[Dict[str, Any]]:
        """
        Parse the JSON file and return normalized entries.

        Returns:
            List of normalized log entry dictionaries
        """
        if not self.validate_file_exists():
            raise FileNotFoundError(f"File not found: {self.file_path}")

        self.format = self.detect_format()

        if self.format == 'array':
            return self._parse_array()
        elif self.format == 'jsonl':
            return self._parse_jsonl()
        elif self.format == 'single':
            return self._parse_single()
        else:
            raise ValueError("Unable to detect JSON format")

    def _parse_array(self) -> List[Dict[str, Any]]:
        """
        Parse a JSON array of log entries.

        Returns:
            List of normalized log entry dictionaries
        """
        entries = []

        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)

                if not isinstance(data, list):
                    # Single object wrapped or wrong format
                    if isinstance(data, dict):
                        data = [data]
                    else:
                        raise ValueError("JSON file does not contain a valid array or object")

                for idx, entry in enumerate(data):
                    if isinstance(entry, dict):
                        normalized = self._parse_entry(entry, idx + 1)
                        if normalized:
                            entries.append(normalized)

        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON format: {str(e)}")

        return entries

    def _parse_jsonl(self) -> List[Dict[str, Any]]:
        """
        Parse newline-delimited JSON (JSONL) format.

        Returns:
            List of normalized log entry dictionaries
        """
        entries = []

        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                line_number = 0
                for line in f:
                    line_number += 1
                    line = line.strip()

                    if not line:  # Skip empty lines
                        continue

                    try:
                        entry = json.loads(line)
                        if isinstance(entry, dict):
                            normalized = self._parse_entry(entry, line_number)
                            if normalized:
                                entries.append(normalized)
                    except json.JSONDecodeError:
                        # Skip invalid lines
                        continue

        except Exception as e:
            raise ValueError(f"Error parsing JSONL file: {str(e)}")

        return entries

    def _parse_single(self) -> List[Dict[str, Any]]:
        """
        Parse a single JSON log entry.

        Returns:
            List with one normalized log entry dictionary
        """
        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)

                if isinstance(data, dict):
                    normalized = self._parse_entry(data, 1)
                    return [normalized] if normalized else []
                else:
                    raise ValueError("JSON file does not contain a valid object")

        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON format: {str(e)}")

    def _parse_entry(self, entry: Dict[str, Any], entry_number: int) -> Optional[Dict[str, Any]]:
        """
        Parse a single JSON entry into a normalized format.

        Args:
            entry: Dictionary representing a JSON log entry
            entry_number: Entry number for generating event IDs

        Returns:
            Normalized log entry dictionary or None
        """
        if not isinstance(entry, dict):
            return None

        # Extract common fields
        timestamp = self._get_nested_value(entry, ['timestamp', 'time', 'datetime', 'date',
                                                    '@timestamp', 'event_time', 'created', 'createdAt'])

        event_id = self._get_nested_value(entry, ['event_id', 'eventid', 'id', '_id',
                                                   'event', 'eventID'])

        user_identifier = self._get_nested_value(entry, ['user', 'username', 'user_id', 'userid',
                                                          'uid', 'account', 'actor', 'principal',
                                                          'authenticated_user', 'subject'])

        source_ip = self._get_nested_value(entry, ['ip', 'source_ip', 'src_ip', 'client_ip',
                                                    'remote_ip', 'address', 'source_address',
                                                    'src_address', 'host', 'hostname'])

        event_type = self._get_nested_value(entry, ['event_type', 'eventtype', 'type', 'action',
                                                     'activity', 'operation', 'category',
                                                     'eventCategory'])

        description = self._get_nested_value(entry, ['description', 'desc', 'message', 'details',
                                                      'detail', 'info', 'summary', 'msg'])

        # If no event_id found, generate one
        if not event_id:
            event_id = f'EVT-{entry_number}'

        # Store all raw data
        raw_data = entry

        return self.create_normalized_entry(
            raw_data=raw_data,
            timestamp=str(timestamp) if timestamp else None,
            event_id=event_id,
            user_identifier=user_identifier,
            source_ip=source_ip,
            event_type=event_type,
            description=description
        )

    def _get_nested_value(self, data: Dict[str, Any], keys: List[str]) -> Any:
        """
        Get a value from a dictionary, trying multiple possible keys.

        Args:
            data: Dictionary to search
            keys: List of keys to try (in order)

        Returns:
            First non-None value found or None
        """
        for key in keys:
            value = data.get(key)
            if value is not None:
                # Handle nested keys like 'source.ip'
                if '.' in key:
                    parts = key.split('.')
                    value = data
                    for part in parts:
                        if isinstance(value, dict):
                            value = value.get(part)
                        else:
                            value = None
                            break
                if value is not None:
                    return value
        return None
