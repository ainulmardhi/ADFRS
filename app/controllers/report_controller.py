"""
Report Controller - ADFRS
Handles report generation, retrieval, and download operations.
"""

import os
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime

from app.models import db
from app.models.report import Report, ReportType
from app.models.log_file import LogFile
from app.models.incident import Incident
from app.models.log_entry import LogEntry
from app.services.report_generators import PDFGenerator, DOCXGenerator
from app.services.report_integrity import ReportIntegrity
from app.services.sanitizer import Sanitizer
from flask import current_app, send_file


class ReportController:
    """
    Controller for report operations.

    Handles:
    - Report generation (PDF, DOCX)
    - Report retrieval
    - Report download
    - Report deletion
    """

    @staticmethod
    def generate_report(user_id: int, log_file_id: int, report_type: str = 'FULL',
                        format_type: str = 'pdf', sanitize: bool = False) -> Tuple[bool, Optional[Report], Optional[str]]:
        """
        Generate a forensic report for a log file.

        Args:
            user_id: ID of the user requesting the report
            log_file_id: ID of the log file
            report_type: Type of report (MANAGEMENT, TECHNICAL, FULL)
            format_type: Format of report (pdf, docx)
            sanitize: Whether to sanitize PII data

        Returns:
            Tuple of (success, report, error_message)
        """
        try:
            # Get log file
            log_file = LogFile.query.get(log_file_id)

            if not log_file:
                return False, None, "Log file not found"

            # Verify ownership
            if log_file.user_id != user_id:
                return False, None, "Access denied"

            # Check if log file has been processed
            from app.models.log_file import FileStatus
            if log_file.status != FileStatus.COMPLETED:
                return False, None, "Log file processing not completed"

            # Get incidents and entries
            incidents = Incident.get_by_log_file(log_file_id)
            entries = LogEntry.get_by_log_file(log_file_id)

            # Determine report type enum
            try:
                report_type_enum = ReportType[report_type.upper()]
            except KeyError:
                report_type_enum = ReportType.FULL

            # Generate filename
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            extension = 'pdf' if format_type.lower() == 'pdf' else 'docx'
            filename = f"report_{log_file_id}_{timestamp}.{extension}"
            output_path = os.path.join(current_app.config.get('REPORTS_FOLDER', 'reports'), filename)

            # Generate report
            if format_type.lower() == 'pdf':
                generator = PDFGenerator(log_file, incidents, entries, report_type, sanitize)
            else:
                generator = DOCXGenerator(log_file, incidents, entries, report_type, sanitize)

            generator.generate(output_path)

            # Calculate file hash
            file_hash = ReportIntegrity.calculate_hash(output_path)

            # Create report record
            report = Report.create(
                log_file_id=log_file_id,
                user_id=user_id,
                report_type=report_type_enum,
                file_path=output_path,
                file_hash=file_hash,
                is_sanitized=sanitize,
                incident_count=len(incidents),
                log_entries_count=len(entries)
            )

            return True, report, None

        except Exception as e:
            return False, None, f"Error generating report: {str(e)}"

    @staticmethod
    def get_report(report_id: int, user_id: int) -> Tuple[bool, Optional[Report], Optional[str]]:
        """
        Get a specific report by ID.

        Args:
            report_id: ID of the report
            user_id: ID of the user requesting

        Returns:
            Tuple of (success, report, error_message)
        """
        try:
            report = Report.query.get(report_id)

            if not report:
                return False, None, "Report not found"

            # Verify ownership
            if report.user_id != user_id:
                return False, None, "Access denied"

            return True, report, None

        except Exception as e:
            return False, None, f"Error: {str(e)}"

    @staticmethod
    def list_reports(user_id: int, filters: Optional[Dict[str, Any]] = None) -> Tuple[bool, List[Report], Optional[str]]:
        """
        List all reports for a user with optional filtering.

        Args:
            user_id: ID of the user
            filters: Optional filters (report_type, log_file_id, is_sanitized)

        Returns:
            Tuple of (success, reports, error_message)
        """
        try:
            query = Report.query.filter_by(user_id=user_id)

            # Apply filters
            if filters:
                if 'report_type' in filters and filters['report_type']:
                    try:
                        report_type = ReportType[filters['report_type'].upper()]
                        query = query.filter_by(report_type=report_type)
                    except KeyError:
                        pass

                if 'log_file_id' in filters and filters['log_file_id']:
                    query = query.filter_by(log_file_id=filters['log_file_id'])

                if 'is_sanitized' in filters and filters['is_sanitized'] is not None:
                    query = query.filter_by(is_sanitized=filters['is_sanitized'])

            # Order by creation date (newest first)
            reports = query.order_by(Report.created_at.desc()).all()

            return True, reports, None

        except Exception as e:
            return False, [], f"Error: {str(e)}"

    @staticmethod
    def download_report(report_id: int, user_id: int) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Get the file path for downloading a report.

        Args:
            report_id: ID of the report
            user_id: ID of the user requesting download

        Returns:
            Tuple of (success, file_path, error_message)
        """
        try:
            report = Report.query.get(report_id)

            if not report:
                return False, None, "Report not found"

            # Verify ownership
            if report.user_id != user_id:
                return False, None, "Access denied"

            # Check if file exists
            if not os.path.exists(report.file_path):
                return False, None, "Report file not found"

            return True, report.file_path, None

        except Exception as e:
            return False, None, f"Error: {str(e)}"

    @staticmethod
    def delete_report(report_id: int, user_id: int) -> Tuple[bool, Optional[str]]:
        """
        Delete a report.

        Args:
            report_id: ID of the report to delete
            user_id: ID of the user requesting deletion

        Returns:
            Tuple of (success, error_message)
        """
        try:
            report = Report.query.get(report_id)

            if not report:
                return False, "Report not found"

            # Verify ownership
            if report.user_id != user_id:
                return False, "Access denied"

            # Delete the physical file
            if os.path.exists(report.file_path):
                os.remove(report.file_path)

            # Delete database record
            db.session.delete(report)
            db.session.commit()

            return True, None

        except Exception as e:
            db.session.rollback()
            return False, f"Error: {str(e)}"

    @staticmethod
    def verify_report_integrity(report_id: int, user_id: int) -> Tuple[bool, Dict[str, Any], Optional[str]]:
        """
        Verify the integrity of a report file.

        Args:
            report_id: ID of the report
            user_id: ID of the user requesting verification

        Returns:
            Tuple of (success, verification_result, error_message)
        """
        try:
            report = Report.query.get(report_id)

            if not report:
                return False, {}, "Report not found"

            # Verify ownership
            if report.user_id != user_id:
                return False, {}, "Access denied"

            # Check if file exists
            if not os.path.exists(report.file_path):
                return False, {}, "Report file not found"

            # Verify hash
            is_valid = report.verify_integrity(report.file_hash)

            result = {
                'report_id': report.id,
                'file_path': report.file_path,
                'expected_hash': report.file_hash,
                'is_valid': is_valid,
                'verified_at': datetime.utcnow().isoformat()
            }

            return True, result, None

        except Exception as e:
            return False, {}, f"Error: {str(e)}"

    @staticmethod
    def get_reports_by_log_file(user_id: int, log_file_id: int) -> Tuple[bool, List[Report], Optional[str]]:
        """
        Get all reports for a specific log file.

        Args:
            user_id: ID of the user
            log_file_id: ID of the log file

        Returns:
            Tuple of (success, reports, error_message)
        """
        try:
            # Verify ownership of log file
            log_file = LogFile.query.get(log_file_id)
            if not log_file or log_file.user_id != user_id:
                return False, [], "Access denied"

            reports = Report.get_by_log_file(log_file_id)
            return True, reports, None

        except Exception as e:
            return False, [], f"Error: {str(e)}"

    @staticmethod
    def get_report_statistics(user_id: int) -> Dict[str, Any]:
        """
        Get statistics about reports for a user.

        Args:
            user_id: ID of the user

        Returns:
            Dictionary containing report statistics
        """
        try:
            total_reports = Report.query.filter_by(user_id=user_id).count()

            pdf_reports = Report.query.filter_by(user_id=user_id).join(
                LogFile, Report.log_file_id == LogFile.id
            ).filter(
                db.or_(
                    Report.file_path.like('%.pdf'),
                    Report.file_path.like('%.PDF')
                )
            ).count()

            docx_reports = total_reports - pdf_reports

            sanitized_reports = Report.query.filter_by(
                user_id=user_id,
                is_sanitized=True
            ).count()

            # Reports by type
            full_reports = Report.query.filter_by(user_id=user_id, report_type=ReportType.FULL).count()
            management_reports = Report.query.filter_by(user_id=user_id, report_type=ReportType.MANAGEMENT).count()
            technical_reports = Report.query.filter_by(user_id=user_id, report_type=ReportType.TECHNICAL).count()

            return {
                'total': total_reports,
                'by_format': {
                    'pdf': pdf_reports,
                    'docx': docx_reports
                },
                'by_type': {
                    'full': full_reports,
                    'management': management_reports,
                    'technical': technical_reports
                },
                'sanitized': sanitized_reports
            }

        except Exception:
            return {
                'total': 0,
                'by_format': {
                    'pdf': 0,
                    'docx': 0
                },
                'by_type': {
                    'full': 0,
                    'management': 0,
                    'technical': 0
                },
                'sanitized': 0
            }

    @staticmethod
    def regenerate_report(user_id: int, report_id: int) -> Tuple[bool, Optional[Report], Optional[str]]:
        """
        Regenerate an existing report.

        Args:
            user_id: ID of the user
            report_id: ID of the report to regenerate

        Returns:
            Tuple of (success, new_report, error_message)
        """
        try:
            # Get existing report
            report = Report.query.get(report_id)

            if not report:
                return False, None, "Report not found"

            # Verify ownership
            if report.user_id != user_id:
                return False, None, "Access denied"

            # Delete old file
            if os.path.exists(report.file_path):
                os.remove(report.file_path)

            # Generate new report with same settings
            format_type = 'pdf' if report.file_path.lower().endswith('.pdf') else 'docx'
            report_type = report.report_type.value if hasattr(report.report_type, 'value') else 'FULL'

            success, new_report, error = ReportController.generate_report(
                user_id=user_id,
                log_file_id=report.log_file_id,
                report_type=report_type,
                format_type=format_type,
                sanitize=report.is_sanitized
            )

            if success:
                # Delete old record
                db.session.delete(report)
                db.session.commit()

            return success, new_report, error

        except Exception as e:
            db.session.rollback()
            return False, None, f"Error: {str(e)}"
