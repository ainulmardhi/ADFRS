"""
Base Report Generator - ADFRS
Abstract base class for report generators.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from datetime import datetime
from app.models.incident import Incident
from app.models.log_entry import LogEntry
from app.models.log_file import LogFile


class BaseReportGenerator(ABC):
    """
    Abstract base class for report generators.

    Provides common structure and methods for generating
    forensic reports in various formats (PDF, DOCX).

    Follows NIST SP 800-61 (Computer Security Incident Handling Guide)
    structure for incident reporting.
    """

    # Report sections based on NIST SP 800-61
    SECTION_TITLE_PAGE = "Title Page"
    SECTION_EXECUTIVE_SUMMARY = "Executive Summary"
    SECTION_INCIDENT_OVERVIEW = "Incident Overview"
    SECTION_INCIDENT_DETAILS = "Incident Details"
    SECTION_TIMELINE_ANALYSIS = "Timeline Analysis"
    SECTION_EVIDENCE_HASH = "Evidence Hash Verification"
    SECTION_RECOMMENDATIONS = "Recommendations"
    SECTION_APPENDIX = "Appendix"

    def __init__(self, log_file: LogFile, incidents: List[Incident],
                 entries: List[LogEntry], report_type: str = 'FULL',
                 is_sanitized: bool = False):
        """
        Initialize the report generator.

        Args:
            log_file: LogFile object containing metadata
            incidents: List of Incident objects to include
            entries: List of LogEntry objects analyzed
            report_type: Type of report (MANAGEMENT, TECHNICAL, FULL)
            is_sanitized: Whether PII should be redacted
        """
        self.log_file = log_file
        self.incidents = incidents
        self.entries = entries
        self.report_type = report_type
        self.is_sanitized = is_sanitized

    @abstractmethod
    def generate(self, output_path: str) -> str:
        """
        Generate the report and save to output path.

        Args:
            output_path: Path where the report should be saved

        Returns:
            Path to the generated report file
        """
        pass

    def get_report_metadata(self) -> Dict[str, Any]:
        """
        Get metadata about the report.

        Returns:
            Dictionary containing report metadata
        """
        return {
            'report_type': self.report_type,
            'log_file_id': self.log_file.id,
            'log_filename': self.log_file.original_filename,
            'file_hash': self.log_file.file_hash,
            'total_entries': len(self.entries),
            'incident_count': len(self.incidents),
            'generated_at': datetime.utcnow().isoformat(),
            'sanitized': self.is_sanitized
        }

    def get_severity_counts(self) -> Dict[str, int]:
        """
        Get count of incidents by severity level.

        Returns:
            Dictionary with severity counts
        """
        from app.models.incident import IncidentSeverity

        counts = {
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0
        }

        for incident in self.incidents:
            severity = incident.severity.value if isinstance(incident.severity, IncidentSeverity) else incident.severity
            if severity in counts:
                counts[severity] += 1

        return counts

    def get_incident_type_counts(self) -> Dict[str, int]:
        """
        Get count of incidents by type.

        Returns:
            Dictionary with incident type counts
        """
        counts = {}

        for incident in self.incidents:
            incident_type = incident.incident_type
            counts[incident_type] = counts.get(incident_type, 0) + 1

        return counts

    def get_timeline_data(self) -> List[Dict[str, Any]]:
        """
        Get timeline data for incidents.

        Returns:
            List of timeline events sorted by time
        """
        timeline = []

        for incident in self.incidents:
            timeline.append({
                'incident_id': incident.id,
                'incident_type': incident.incident_type,
                'severity': incident.severity.value if hasattr(incident.severity, 'value') else incident.severity,
                'start_time': incident.timeline_start.isoformat() if incident.timeline_start else None,
                'end_time': incident.timeline_end.isoformat() if incident.timeline_end else None,
                'description': incident.description
            })

        # Sort by start time
        timeline.sort(key=lambda x: x['start_time'] or '')

        return timeline

    def get_affected_users(self) -> List[str]:
        """
        Get list of all affected users across incidents.

        Returns:
            List of unique affected user identifiers
        """
        users = set()

        for incident in self.incidents:
            if incident.affected_users:
                for user in incident.affected_users:
                    users.add(user)

        return sorted(list(users))

    def format_timestamp(self, timestamp: Optional[datetime]) -> str:
        """
        Format a timestamp for display.

        Args:
            timestamp: Datetime object

        Returns:
            Formatted timestamp string
        """
        if not timestamp:
            return 'N/A'

        return timestamp.strftime('%Y-%m-%d %H:%M:%S')

    def format_file_size(self, size_bytes: int) -> str:
        """
        Format file size for display.

        Args:
            size_bytes: Size in bytes

        Returns:
            Formatted size string
        """
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.2f} TB"

    def get_severity_color(self, severity: str) -> str:
        """
        Get color code for severity level.

        Args:
            severity: Severity string (HIGH, MEDIUM, LOW)

        Returns:
            Color code (hex or name)
        """
        colors = {
            'HIGH': '#DC3545',      # Red
            'MEDIUM': '#FFC107',    # Yellow/Orange
            'LOW': '#28A745'        # Green
        }
        return colors.get(severity.upper(), '#6C757D')  # Default gray

    def get_executive_summary(self) -> str:
        """
        Generate executive summary text.

        Returns:
            Executive summary string
        """
        total_incidents = len(self.incidents)
        severity_counts = self.get_severity_counts()

        summary = f"""
This forensic analysis report summarizes the findings from the analysis of
{self.log_file.original_filename}, which contained {len(self.entries)} log entries.

A total of {total_incidents} security incidents were detected during analysis:
- {severity_counts['HIGH']} High severity incidents
- {severity_counts['MEDIUM']} Medium severity incidents
- {severity_counts['LOW']} Low severity incidents
"""

        if severity_counts['HIGH'] > 0:
            summary += f"""
The presence of {severity_counts['HIGH']} high severity incidents indicates
significant security concerns that require immediate attention.
"""

        return summary.strip()

    def get_recommendations(self) -> List[str]:
        """
        Generate recommendations based on detected incidents.

        Returns:
            List of recommendation strings
        """
        recommendations = []

        severity_counts = self.get_severity_counts()
        incident_types = self.get_incident_type_counts()

        # General recommendations based on severity
        if severity_counts['HIGH'] > 0:
            recommendations.append(
                "IMMEDIATE ACTION REQUIRED: Address all high severity incidents "
                "within 24 hours to prevent potential damage."
            )

        if incident_types.get('BRUTE_FORCE_ATTACK', 0) > 0:
            recommendations.append(
                "Implement account lockout policies after 5 failed login attempts "
                "to prevent brute force attacks."
            )

        if incident_types.get('PRIVILEGE_ESCALATION', 0) > 0:
            recommendations.append(
                "Review and audit all privilege escalation events. "
                "Implement change management for administrative rights."
            )

        if incident_types.get('OFF_HOURS_ACCESS', 0) > 0:
            recommendations.append(
                "Investigate off-hours access patterns. "
                "Consider implementing time-based access controls."
            )

        if incident_types.get('UNUSUAL_DATA_TRANSFER', 0) > 0:
            recommendations.append(
                "Review data transfer policies. "
                "Implement Data Loss Prevention (DLP) measures."
            )

        # General security recommendations
        recommendations.extend([
            "Regularly review and update security policies.",
            "Conduct periodic security awareness training for all users.",
            "Implement continuous monitoring and alerting for security events.",
            "Maintain regular backups of critical security logs."
        ])

        return recommendations
