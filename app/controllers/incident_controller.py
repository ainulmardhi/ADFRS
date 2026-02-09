"""
Incident Controller - ADFRS
Handles incident operations including retrieval, filtering, and status updates.
"""

from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timedelta

from app.models import db
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.models.log_file import LogFile


class IncidentController:
    """
    Controller for incident operations.

    Handles:
    - Incident retrieval
    - Incident filtering
    - Status updates
    """

    @staticmethod
    def get_incident(incident_id: int, user_id: int) -> Tuple[bool, Optional[Incident], Optional[str]]:
        """
        Get a specific incident by ID.

        Args:
            incident_id: ID of the incident
            user_id: ID of the user requesting

        Returns:
            Tuple of (success, incident, error_message)
        """
        try:
            incident = Incident.query.get(incident_id)

            if not incident:
                return False, None, "Incident not found"

            # Verify ownership through log file
            log_file = LogFile.query.get(incident.log_file_id)
            if not log_file or log_file.user_id != user_id:
                return False, None, "Access denied"

            return True, incident, None

        except Exception as e:
            return False, None, f"Error: {str(e)}"

    @staticmethod
    def get_incidents(user_id: int, filters: Optional[Dict[str, Any]] = None) -> Tuple[bool, List[Incident], Optional[str]]:
        """
        Get all incidents for a user with optional filtering.

        Args:
            user_id: ID of the user
            filters: Optional filters (severity, status, incident_type, log_file_id)

        Returns:
            Tuple of (success, incidents, error_message)
        """
        try:
            # Get user's log file IDs
            user_log_ids = [lf.id for lf in LogFile.query.filter_by(user_id=user_id).all()]

            if not user_log_ids:
                return True, [], None

            # Build query
            query = Incident.query.filter(Incident.log_file_id.in_(user_log_ids))

            # Apply filters
            if filters:
                if 'severity' in filters and filters['severity']:
                    query = query.filter_by(severity=filters['severity'])

                if 'status' in filters and filters['status']:
                    query = query.filter_by(status=filters['status'])

                if 'incident_type' in filters and filters['incident_type']:
                    query = query.filter(Incident.incident_type.like(f"%{filters['incident_type']}%"))

                if 'log_file_id' in filters and filters['log_file_id']:
                    query = query.filter_by(log_file_id=filters['log_file_id'])

            # Order by creation date (newest first)
            incidents = query.order_by(Incident.created_at.desc()).all()

            return True, incidents, None

        except Exception as e:
            return False, [], f"Error: {str(e)}"

    @staticmethod
    def get_incidents_by_severity(user_id: int, severity: IncidentSeverity) -> Tuple[bool, List[Incident], Optional[str]]:
        """
        Get incidents filtered by severity level.

        Args:
            user_id: ID of the user
            severity: Severity level to filter by

        Returns:
            Tuple of (success, incidents, error_message)
        """
        return IncidentController.get_incidents(user_id, {'severity': severity})

    @staticmethod
    def get_incidents_by_status(user_id: int, status: IncidentStatus) -> Tuple[bool, List[Incident], Optional[str]]:
        """
        Get incidents filtered by status.

        Args:
            user_id: ID of the user
            status: Status to filter by

        Returns:
            Tuple of (success, incidents, error_message)
        """
        return IncidentController.get_incidents(user_id, {'status': status})

    @staticmethod
    def get_incidents_by_log_file(user_id: int, log_file_id: int) -> Tuple[bool, List[Incident], Optional[str]]:
        """
        Get all incidents for a specific log file.

        Args:
            user_id: ID of the user
            log_file_id: ID of the log file

        Returns:
            Tuple of (success, incidents, error_message)
        """
        # Verify ownership
        log_file = LogFile.query.get(log_file_id)
        if not log_file or log_file.user_id != user_id:
            return False, [], "Access denied"

        try:
            incidents = Incident.get_by_log_file(log_file_id)
            return True, incidents, None

        except Exception as e:
            return False, [], f"Error: {str(e)}"

    @staticmethod
    def update_status(incident_id: int, user_id: int, new_status: IncidentStatus) -> Tuple[bool, Optional[Incident], Optional[str]]:
        """
        Update the status of an incident.

        Args:
            incident_id: ID of the incident
            user_id: ID of the user requesting update
            new_status: New status to set

        Returns:
            Tuple of (success, incident, error_message)
        """
        try:
            incident = Incident.query.get(incident_id)

            if not incident:
                return False, None, "Incident not found"

            # Verify ownership
            log_file = LogFile.query.get(incident.log_file_id)
            if not log_file or log_file.user_id != user_id:
                return False, None, "Access denied"

            # Update status
            incident.update_status(new_status)

            return True, incident, None

        except Exception as e:
            db.session.rollback()
            return False, None, f"Error: {str(e)}"

    @staticmethod
    def get_incident_statistics(user_id: int) -> Dict[str, Any]:
        """
        Get statistics about incidents for a user.

        Args:
            user_id: ID of the user

        Returns:
            Dictionary containing incident statistics
        """
        try:
            # Get user's log file IDs
            user_log_ids = [lf.id for lf in LogFile.query.filter_by(user_id=user_id).all()]

            if not user_log_ids:
                return IncidentController._empty_statistics()

            query = Incident.query.filter(Incident.log_file_id.in_(user_log_ids))

            total = query.count()

            high = query.filter_by(severity=IncidentSeverity.HIGH).count()
            medium = query.filter_by(severity=IncidentSeverity.MEDIUM).count()
            low = query.filter_by(severity=IncidentSeverity.LOW).count()

            open_status = query.filter_by(status=IncidentStatus.OPEN).count()
            investigating = query.filter_by(status=IncidentStatus.INVESTIGATING).count()
            resolved = query.filter_by(status=IncidentStatus.RESOLVED).count()

            # Incident type breakdown
            incidents = query.all()
            type_counts = {}
            for incident in incidents:
                type_counts[incident.incident_type] = type_counts.get(incident.incident_type, 0) + 1

            # Recent incidents (last 7 days)
            week_ago = datetime.utcnow() - timedelta(days=7)
            recent = query.filter(Incident.created_at >= week_ago).count()

            return {
                'total': total,
                'by_severity': {
                    'high': high,
                    'medium': medium,
                    'low': low
                },
                'by_status': {
                    'open': open_status,
                    'investigating': investigating,
                    'resolved': resolved
                },
                'by_type': type_counts,
                'recent': recent
            }

        except Exception:
            return IncidentController._empty_statistics()

    @staticmethod
    def _empty_statistics() -> Dict[str, Any]:
        """Return empty statistics structure."""
        return {
            'total': 0,
            'by_severity': {
                'high': 0,
                'medium': 0,
                'low': 0
            },
            'by_status': {
                'open': 0,
                'investigating': 0,
                'resolved': 0
            },
            'by_type': {},
            'recent': 0
        }

    @staticmethod
    def get_timeline_data(user_id: int, days: int = 30) -> List[Dict[str, Any]]:
        """
        Get incident timeline data for visualization.

        Args:
            user_id: ID of the user
            days: Number of days to look back

        Returns:
            List of timeline data points
        """
        try:
            # Get user's log file IDs
            user_log_ids = [lf.id for lf in LogFile.query.filter_by(user_id=user_id).all()]

            if not user_log_ids:
                return []

            start_date = datetime.utcnow() - timedelta(days=days)

            incidents = Incident.query.filter(
                Incident.log_file_id.in_(user_log_ids),
                Incident.created_at >= start_date
            ).order_by(Incident.created_at).all()

            timeline = []
            for incident in incidents:
                timeline.append({
                    'date': incident.created_at.isoformat() if incident.created_at else None,
                    'incident_type': incident.incident_type,
                    'severity': incident.severity.value if hasattr(incident.severity, 'value') else incident.severity,
                    'description': incident.description[:100] + '...' if len(incident.description) > 100 else incident.description
                })

            return timeline

        except Exception:
            return []

    @staticmethod
    def get_affected_users_summary(user_id: int) -> List[Dict[str, Any]]:
        """
        Get a summary of affected users across all incidents.

        Args:
            user_id: ID of the user

        Returns:
            List of affected user summaries
        """
        try:
            # Get user's log file IDs
            user_log_ids = [lf.id for lf in LogFile.query.filter_by(user_id=user_id).all()]

            if not user_log_ids:
                return []

            incidents = Incident.query.filter(
                Incident.log_file_id.in_(user_log_ids)
            ).all()

            # Aggregate affected users
            user_incident_counts = {}

            for incident in incidents:
                if incident.affected_users:
                    for user in incident.affected_users:
                        if user not in user_incident_counts:
                            user_incident_counts[user] = {
                                'user': user,
                                'incident_count': 0,
                                'high_severity_count': 0
                            }
                        user_incident_counts[user]['incident_count'] += 1

                        if incident.severity == IncidentSeverity.HIGH:
                            user_incident_counts[user]['high_severity_count'] += 1

            # Convert to list and sort by incident count
            result = list(user_incident_counts.values())
            result.sort(key=lambda x: x['incident_count'], reverse=True)

            return result

        except Exception:
            return []
