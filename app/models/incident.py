"""
Incident Model - ADFRS
Stores detected security incidents.
"""

from datetime import datetime
from enum import Enum
from app.models import db


class IncidentSeverity(Enum):
    """Enumeration for incident severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class IncidentStatus(Enum):
    """Enumeration for incident status."""
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"


class Incident(db.Model):
    """
    Incident model for storing detected security incidents.

    Attributes:
        id: Primary key
        log_file_id: Foreign key to LogFile
        incident_type: Type of incident (BRUTE_FORCE, PRIVILEGE_ESCALATION, etc.)
        severity: Severity level (LOW, MEDIUM, HIGH)
        description: Detailed description of the incident
        affected_users: JSON array of affected user identifiers
        timeline_start: Start time of the incident
        timeline_end: End time of the incident
        related_events: JSON array of related event IDs
        status: Current status of the incident
        created_at: Timestamp when incident was detected
    """

    __tablename__ = 'incidents'

    id = db.Column(db.Integer, primary_key=True)
    log_file_id = db.Column(db.Integer, db.ForeignKey('log_files.id'), nullable=False)
    incident_type = db.Column(db.String(100), nullable=False, index=True)
    severity = db.Column(db.Enum(IncidentSeverity), default=IncidentSeverity.LOW, nullable=False, index=True)
    description = db.Column(db.Text, nullable=False)
    affected_users = db.Column(db.JSON, default=list, nullable=False)
    timeline_start = db.Column(db.DateTime, nullable=False, index=True)
    timeline_end = db.Column(db.DateTime, nullable=True)
    related_events = db.Column(db.JSON, default=list, nullable=False)
    status = db.Column(db.Enum(IncidentStatus), default=IncidentStatus.OPEN, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f'<Incident {self.incident_type} - {self.severity.value}>'

    def to_dict(self):
        """Convert Incident to dictionary representation."""
        return {
            'id': self.id,
            'log_file_id': self.log_file_id,
            'incident_type': self.incident_type,
            'severity': self.severity.value if isinstance(self.severity, IncidentSeverity) else self.severity,
            'description': self.description,
            'affected_users': self.affected_users,
            'timeline_start': self.timeline_start.isoformat() if self.timeline_start else None,
            'timeline_end': self.timeline_end.isoformat() if self.timeline_end else None,
            'related_events': self.related_events,
            'status': self.status.value if isinstance(self.status, IncidentStatus) else self.status,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }

    @classmethod
    def create(cls, log_file_id, incident_type, description, severity=IncidentSeverity.LOW,
               affected_users=None, timeline_start=None, timeline_end=None,
               related_events=None):
        """
        Create a new Incident instance.

        Args:
            log_file_id: ID of the parent LogFile
            incident_type: Type of incident
            description: Detailed description
            severity: Severity level
            affected_users: List of affected user identifiers
            timeline_start: Start time of the incident
            timeline_end: End time of the incident
            related_events: List of related event IDs

        Returns:
            New Incident instance
        """
        incident = cls(
            log_file_id=log_file_id,
            incident_type=incident_type,
            severity=severity,
            description=description,
            affected_users=affected_users or [],
            timeline_start=timeline_start or datetime.utcnow(),
            timeline_end=timeline_end,
            related_events=related_events or [],
            status=IncidentStatus.OPEN
        )
        db.session.add(incident)
        db.session.commit()
        return incident

    @classmethod
    def get_by_log_file(cls, log_file_id):
        """
        Get all incidents for a specific log file.

        Args:
            log_file_id: ID of the LogFile

        Returns:
            List of Incident instances
        """
        return cls.query.filter_by(log_file_id=log_file_id).order_by(cls.created_at.desc()).all()

    @classmethod
    def get_by_severity(cls, severity, log_file_id=None):
        """
        Get all incidents of a specific severity level.

        Args:
            severity: IncidentSeverity value
            log_file_id: Optional log file ID to filter by

        Returns:
            List of Incident instances
        """
        query = cls.query.filter_by(severity=severity)
        if log_file_id:
            query = query.filter_by(log_file_id=log_file_id)
        return query.order_by(cls.created_at.desc()).all()

    @classmethod
    def get_by_status(cls, status, log_file_id=None):
        """
        Get all incidents with a specific status.

        Args:
            status: IncidentStatus value
            log_file_id: Optional log file ID to filter by

        Returns:
            List of Incident instances
        """
        query = cls.query.filter_by(status=status)
        if log_file_id:
            query = query.filter_by(log_file_id=log_file_id)
        return query.order_by(cls.created_at.desc()).all()

    @classmethod
    def get_open_incidents(cls, log_file_id=None):
        """
        Get all open incidents.

        Args:
            log_file_id: Optional log file ID to filter by

        Returns:
            List of Incident instances
        """
        return cls.get_by_status(IncidentStatus.OPEN, log_file_id)

    @classmethod
    def get_high_severity_incidents(cls, log_file_id=None):
        """
        Get all high severity incidents.

        Args:
            log_file_id: Optional log file ID to filter by

        Returns:
            List of Incident instances
        """
        return cls.get_by_severity(IncidentSeverity.HIGH, log_file_id)

    def update_status(self, new_status):
        """
        Update the status of the incident.

        Args:
            new_status: New IncidentStatus value
        """
        self.status = new_status
        db.session.commit()

    def add_affected_user(self, user_identifier):
        """
        Add a user to the affected users list.

        Args:
            user_identifier: User identifier to add
        """
        if user_identifier and user_identifier not in self.affected_users:
            self.affected_users.append(user_identifier)
            db.session.commit()

    def add_related_event(self, event_id):
        """
        Add an event ID to the related events list.

        Args:
            event_id: Event ID to add
        """
        if event_id and event_id not in self.related_events:
            self.related_events.append(event_id)
            db.session.commit()
