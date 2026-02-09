"""
Log Controller - ADFRS
Handles log file operations including upload, processing, and analysis.
"""

import os
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime
from flask import current_app
from werkzeug.datastructures import FileStorage

from app.models import db
from app.models.log_file import LogFile, FileStatus
from app.models.log_entry import LogEntry
from app.models.incident import Incident, IncidentSeverity
from app.models.report import Report
from app.services import (
    validate_file_format,
    process_uploaded_file,
    calculate_file_hash
)
from app.services.parsers import CSVParser, JSONParser, TXTParser
from app.services.normalizer import Normalizer
from app.services.incident_detector import IncidentDetector
from app.services.report_integrity import ReportIntegrity


class LogController:
    """
    Controller for log file operations.

    Handles:
    - Log file upload
    - Log parsing and normalization
    - Incident detection
    - Log file retrieval
    """

    @staticmethod
    def get_parser_for_file(file_path: str, filename: str):
        """
        Get appropriate parser for a file based on its extension.

        Args:
            file_path: Path to the file
            filename: Name of the file

        Returns:
            Parser instance
        """
        extension = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''

        if extension == 'csv':
            return CSVParser(file_path)
        elif extension == 'json':
            return JSONParser(file_path)
        else:  # txt, log, or default
            return TXTParser(file_path)

    @staticmethod
    def upload_log(user_id: int, file: FileStorage) -> Tuple[bool, Optional[LogFile], Optional[str]]:
        """
        Upload and process a log file.

        Args:
            user_id: ID of the user uploading the file
            file: Uploaded file object

        Returns:
            Tuple of (success, log_file, error_message)
        """
        # Process the uploaded file
        success, file_info, error = process_uploaded_file(file, user_id)

        if not success:
            return False, None, error

        # Create database record
        try:
            log_file = LogFile.create(
                user_id=user_id,
                filename=file_info['filename'],
                original_filename=file_info['original_filename'],
                file_path=file_info['file_path'],
                file_hash=file_info['file_hash'],
                file_size=file_info['file_size']
            )

            # Process the log file asynchronously or immediately
            LogController._process_log_file(log_file)

            return True, log_file, None

        except Exception as e:
            # Clean up file if database creation fails
            if file_info.get('file_path') and os.path.exists(file_info['file_path']):
                os.remove(file_info['file_path'])

            return False, None, f"Database error: {str(e)}"

    @staticmethod
    def _process_log_file(log_file: LogFile) -> bool:
        """
        Process a log file: parse, normalize, and detect incidents.

        Args:
            log_file: LogFile instance to process

        Returns:
            True if processing succeeded, False otherwise
        """
        try:
            log_file.update_status(FileStatus.PROCESSING)

            # Get appropriate parser
            parser = LogController.get_parser_for_file(
                log_file.file_path,
                log_file.original_filename
            )

            # Parse the file
            parsed_entries = parser.parse()

            if not parsed_entries:
                log_file.update_status(FileStatus.FAILED)
                return False

            # Normalize entries
            normalizer = Normalizer()
            normalized_entries = [
                normalizer.normalize_log_entry(entry)
                for entry in parsed_entries
            ]

            # Save entries to database
            entries_saved = LogController._save_log_entries(
                log_file.id,
                normalized_entries
            )

            # Update entry count
            log_file.set_entry_count(entries_saved)

            # Run incident detection
            detector = IncidentDetector()
            incidents_data = detector.detect_incidents(log_file.id, normalized_entries)

            if incidents_data:
                detector.create_incident_records(log_file.id)

            log_file.update_status(FileStatus.COMPLETED)

            return True

        except Exception as e:
            log_file.update_status(FileStatus.FAILED)
            print(f"Error processing log file: {str(e)}")
            return False

    @staticmethod
    def _save_log_entries(log_file_id: int, entries: List[Dict[str, Any]]) -> int:
        """
        Save normalized log entries to database.

        Args:
            log_file_id: ID of the parent LogFile
            entries: List of normalized log entry dictionaries

        Returns:
            Number of entries saved
        """
        saved_count = 0

        for entry in entries:
            try:
                LogEntry.create(
                    log_file_id=log_file_id,
                    timestamp=entry.get('timestamp'),
                    event_id=entry.get('event_id'),
                    user_identifier=entry.get('user_identifier'),
                    source_ip=entry.get('source_ip'),
                    event_type=entry.get('event_type'),
                    description=entry.get('description'),
                    raw_data=entry.get('raw_data')
                )
                saved_count += 1
            except Exception as e:
                print(f"Error saving entry: {str(e)}")
                continue

        return saved_count

    @staticmethod
    def analyze_log(log_file_id: int) -> Tuple[bool, List[Incident], Optional[str]]:
        """
        Run incident detection on a processed log file.

        Args:
            log_file_id: ID of the LogFile to analyze

        Returns:
            Tuple of (success, incidents, error_message)
        """
        try:
            log_file = LogFile.query.get(log_file_id)

            if not log_file:
                return False, [], "Log file not found"

            if log_file.status != FileStatus.COMPLETED:
                return False, [], "Log file processing not completed"

            # Get all log entries
            entries = LogEntry.get_by_log_file(log_file_id)

            if not entries:
                return False, [], "No log entries found"

            # Convert to dict format for detector
            entry_dicts = [entry.to_dict() for entry in entries]

            # Run detection
            detector = IncidentDetector()
            incidents_data = detector.detect_incidents(log_file_id, entry_dicts)

            if incidents_data:
                # Clear existing incidents for this log file
                Incident.query.filter_by(log_file_id=log_file_id).delete()

                # Create new incident records
                incidents = detector.create_incident_records(log_file_id)
                return True, incidents, None

            return True, [], "No incidents detected"

        except Exception as e:
            return False, [], f"Analysis error: {str(e)}"

    @staticmethod
    def get_log(log_file_id: int, user_id: int) -> Tuple[bool, Optional[LogFile], Optional[str]]:
        """
        Get a log file by ID for a specific user.

        Args:
            log_file_id: ID of the LogFile
            user_id: ID of the user requesting the file

        Returns:
            Tuple of (success, log_file, error_message)
        """
        try:
            log_file = LogFile.query.get(log_file_id)

            if not log_file:
                return False, None, "Log file not found"

            # Check ownership
            if log_file.user_id != user_id:
                return False, None, "Access denied"

            return True, log_file, None

        except Exception as e:
            return False, None, f"Error: {str(e)}"

    @staticmethod
    def list_logs(user_id: int, status: Optional[FileStatus] = None) -> Tuple[bool, List[LogFile], Optional[str]]:
        """
        List all log files for a user.

        Args:
            user_id: ID of the user
            status: Optional status filter

        Returns:
            Tuple of (success, log_files, error_message)
        """
        try:
            query = LogFile.query.filter_by(user_id=user_id)

            if status:
                query = query.filter_by(status=status)

            log_files = query.order_by(LogFile.upload_date.desc()).all()

            return True, log_files, None

        except Exception as e:
            return False, [], f"Error: {str(e)}"

    @staticmethod
    def get_log_entries(log_file_id: int, user_id: int,
                        limit: int = 100, offset: int = 0) -> Tuple[bool, List[LogEntry], Optional[str]]:
        """
        Get log entries for a log file with pagination.

        Args:
            log_file_id: ID of the LogFile
            user_id: ID of the user requesting
            limit: Maximum number of entries to return
            offset: Number of entries to skip

        Returns:
            Tuple of (success, entries, error_message)
        """
        try:
            # Verify ownership
            log_file = LogFile.query.get(log_file_id)
            if not log_file or log_file.user_id != user_id:
                return False, [], "Access denied"

            # Get entries with pagination
            query = LogEntry.query.filter_by(log_file_id=log_file_id)
            entries = query.order_by(LogEntry.timestamp.desc()).offset(offset).limit(limit).all()

            return True, entries, None

        except Exception as e:
            return False, [], f"Error: {str(e)}"

    @staticmethod
    def delete_log(log_file_id: int, user_id: int) -> Tuple[bool, Optional[str]]:
        """
        Delete a log file and all associated data.

        Args:
            log_file_id: ID of the LogFile to delete
            user_id: ID of the user requesting deletion

        Returns:
            Tuple of (success, error_message)
        """
        try:
            log_file = LogFile.query.get(log_file_id)

            if not log_file:
                return False, "Log file not found"

            # Check ownership
            if log_file.user_id != user_id:
                return False, "Access denied"

            # Delete the physical file
            if os.path.exists(log_file.file_path):
                os.remove(log_file.file_path)

            # Delete database record (cascade will delete related records)
            db.session.delete(log_file)
            db.session.commit()

            return True, None

        except Exception as e:
            db.session.rollback()
            return False, f"Error: {str(e)}"

    @staticmethod
    def get_statistics(user_id: int) -> Dict[str, Any]:
        """
        Get statistics about a user's log files.

        Args:
            user_id: ID of the user

        Returns:
            Dictionary containing statistics
        """
        try:
            total_logs = LogFile.query.filter_by(user_id=user_id).count()

            completed_logs = LogFile.query.filter_by(
                user_id=user_id,
                status=FileStatus.COMPLETED
            ).count()

            # Count total incidents across all user's logs
            user_log_ids = [lf.id for lf in LogFile.query.filter_by(user_id=user_id).all()]
            total_incidents = Incident.query.filter(
                Incident.log_file_id.in_(user_log_ids)
            ).count()

            # Count by severity
            high_severity = Incident.query.filter(
                Incident.log_file_id.in_(user_log_ids),
                Incident.severity == IncidentSeverity.HIGH
            ).count()

            return {
                'total_logs': total_logs,
                'completed_logs': completed_logs,
                'total_incidents': total_incidents,
                'high_severity_incidents': high_severity,
                'total_reports': Report.query.filter(
                    Report.log_file_id.in_(user_log_ids)
                ).count()
            }

        except Exception:
            return {
                'total_logs': 0,
                'completed_logs': 0,
                'total_incidents': 0,
                'high_severity_incidents': 0,
                'total_reports': 0
            }
