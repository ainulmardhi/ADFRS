"""
CSV Parser - ADFRS
Parses CSV format log files.
"""

import csv
from typing import List, Dict, Any, Optional
from app.services.parsers.base_parser import BaseParser


class CSVParser(BaseParser):
    """
    Parser for CSV format log files.

    Supports various CSV formats with different column arrangements.
    Attempts to auto-detect column mappings based on headers.
    """

    def __init__(self, file_path: str, delimiter: str = ','):
        """
        Initialize the CSV parser.

        Args:
            file_path: Path to the CSV file
            delimiter: CSV delimiter character (default: comma)
        """
        super().__init__(file_path)
        self.delimiter = delimiter
        self.column_mappings = None

    def detect_column_mappings(self, reader: csv.DictReader) -> Dict[str, str]:
        """
        Detect column mappings from CSV headers.

        Maps common column name variations to standard field names.

        Args:
            reader: CSV DictReader object

        Returns:
            Dictionary mapping standard names to CSV column names
        """
        if not reader.fieldnames:
            return {}

        fieldnames = [f.lower().strip() for f in reader.fieldnames]

        mappings = {}

        # Timestamp mappings
        for col in fieldnames:
            if col in ['timestamp', 'time', 'datetime', 'date', 'event_time', '@timestamp']:
                mappings['timestamp'] = col
                break

        # Event ID mappings
        for col in fieldnames:
            if col in ['event_id', 'eventid', 'event', 'id', 'eventid']:
                mappings['event_id'] = col
                break

        # User mappings
        for col in fieldnames:
            if col in ['user', 'username', 'user_id', 'userid', 'uid', 'account', 'actor', 'principal']:
                mappings['user_identifier'] = col
                break

        # IP mappings
        for col in fieldnames:
            if col in ['ip', 'source_ip', 'src_ip', 'client_ip', 'remote_ip', 'address', 'host']:
                mappings['source_ip'] = col
                break

        # Event type mappings
        for col in fieldnames:
            if col in ['event_type', 'eventtype', 'type', 'action', 'activity', 'operation']:
                mappings['event_type'] = col
                break

        # Description mappings
        for col in fieldnames:
            if col in ['description', 'desc', 'message', 'details', 'detail', 'info']:
                mappings['description'] = col
                break

        return mappings

    def parse(self) -> List[Dict[str, Any]]:
        """
        Parse the CSV file and return normalized entries.

        Returns:
            List of normalized log entry dictionaries
        """
        if not self.validate_file_exists():
            raise FileNotFoundError(f"File not found: {self.file_path}")

        entries = []

        try:
            with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
                # Detect dialect
                sample = f.read(1024)
                f.seek(0)

                try:
                    dialect = csv.Sniffer().sniff(sample)
                    delimiter = dialect.delimiter
                except csv.Error:
                    delimiter = self.delimiter

                reader = csv.DictReader(f, delimiter=delimiter)

                # Detect column mappings
                self.column_mappings = self.detect_column_mappings(reader)

                row_number = 0
                for row in reader:
                    row_number += 1

                    # Skip empty rows
                    if not row or all(not v.strip() for v in row.values()):
                        continue

                    normalized = self._parse_row(row, row_number)
                    if normalized:
                        entries.append(normalized)

        except Exception as e:
            raise ValueError(f"Error parsing CSV file: {str(e)}")

        return entries

    def _parse_row(self, row: Dict[str, str], row_number: int) -> Optional[Dict[str, Any]]:
        """
        Parse a single CSV row into a normalized entry.

        Args:
            row: Dictionary representing a CSV row
            row_number: Row number for generating event IDs

        Returns:
            Normalized log entry dictionary or None
        """
        if not self.column_mappings:
            # If no mappings detected, use the row as-is
            raw_data = {k: v for k, v in row.items() if v}
            return self.create_normalized_entry(raw_data)

        # Extract values using detected mappings
        timestamp = row.get(self.column_mappings.get('timestamp', ''))
        event_id = row.get(self.column_mappings.get('event_id', ''), f'EVT-{row_number}')
        user_identifier = row.get(self.column_mappings.get('user_identifier', ''))
        source_ip = row.get(self.column_mappings.get('source_ip', ''))
        event_type = row.get(self.column_mappings.get('event_type', ''))
        description = row.get(self.column_mappings.get('description', ''))

        # Store raw data
        raw_data = {k: v for k, v in row.items() if v}

        return self.create_normalized_entry(
            raw_data=raw_data,
            timestamp=timestamp,
            event_id=event_id if event_id else f'EVT-{row_number}',
            user_identifier=user_identifier,
            source_ip=source_ip,
            event_type=event_type,
            description=description
        )

    def get_headers(self) -> List[str]:
        """
        Get the CSV file headers.

        Returns:
            List of column headers
        """
        if not self.validate_file_exists():
            return []

        try:
            with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
                sample = f.read(1024)
                f.seek(0)

                try:
                    dialect = csv.Sniffer().sniff(sample)
                    delimiter = dialect.delimiter
                except csv.Error:
                    delimiter = self.delimiter

                reader = csv.DictReader(f, delimiter=delimiter)
                return reader.fieldnames or []

        except Exception:
            return []
