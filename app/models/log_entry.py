"""
LogEntry Model - ADFRS
Stores individual parsed log entries.
"""

from datetime import datetime
from app.models import db


class LogEntry(db.Model):
    """
    LogEntry model for storing individual parsed log entries.

    Attributes:
        id: Primary key
        log_file_id: Foreign key to LogFile
        timestamp: Event timestamp
        event_id: Unique event identifier from the log
        user_identifier: User associated with the event
        source_ip: IP address of the event source
        event_type: Type of event (LOGIN, LOGOUT, ACCESS, etc.)
        description: Human-readable description
        raw_data: Original raw log data as JSON
    """

    __tablename__ = 'log_entries'

    id = db.Column(db.Integer, primary_key=True)
    log_file_id = db.Column(db.Integer, db.ForeignKey('log_files.id'), nullable=False)
    timestamp = db.Column(db.DateTime, nullable=True, index=True)
    event_id = db.Column(db.String(100), nullable=True, index=True)
    user_identifier = db.Column(db.String(100), nullable=True, index=True)
    source_ip = db.Column(db.String(45), nullable=True, index=True)
    event_type = db.Column(db.String(50), nullable=True, index=True)
    description = db.Column(db.Text, nullable=True)
    raw_data = db.Column(db.JSON, nullable=True)

    def __repr__(self):
        return f'<LogEntry {self.event_id} - {self.event_type}>'

    def to_dict(self):
        """Convert LogEntry to dictionary representation."""
        return {
            'id': self.id,
            'log_file_id': self.log_file_id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'event_id': self.event_id,
            'user_identifier': self.user_identifier,
            'source_ip': self.source_ip,
            'event_type': self.event_type,
            'description': self.description,
            'raw_data': self.raw_data
        }

    @classmethod
    def create(cls, log_file_id, timestamp=None, event_id=None, user_identifier=None,
               source_ip=None, event_type=None, description=None, raw_data=None):
        """
        Create a new LogEntry instance.

        Args:
            log_file_id: ID of the parent LogFile
            timestamp: Event timestamp
            event_id: Unique event identifier
            user_identifier: User associated with the event
            source_ip: IP address of the event source
            event_type: Type of event
            description: Human-readable description
            raw_data: Original raw log data as JSON

        Returns:
            New LogEntry instance
        """
        log_entry = cls(
            log_file_id=log_file_id,
            timestamp=timestamp,
            event_id=event_id,
            user_identifier=user_identifier,
            source_ip=source_ip,
            event_type=event_type,
            description=description,
            raw_data=raw_data
        )
        db.session.add(log_entry)
        db.session.commit()
        return log_entry

    @classmethod
    def bulk_create(cls, entries):
        """
        Create multiple LogEntry instances in bulk.

        Args:
            entries: List of dictionaries containing entry data

        Returns:
            Number of entries created
        """
        log_entries = [cls(**entry) for entry in entries]
        db.session.bulk_save_objects(log_entries)
        db.session.commit()
        return len(log_entries)

    @classmethod
    def get_by_log_file(cls, log_file_id):
        """
        Get all log entries for a specific log file.

        Args:
            log_file_id: ID of the LogFile

        Returns:
            List of LogEntry instances
        """
        return cls.query.filter_by(log_file_id=log_file_id).order_by(cls.timestamp).all()

    @classmethod
    def get_by_user(cls, user_identifier, log_file_id=None):
        """
        Get all log entries for a specific user.

        Args:
            user_identifier: User identifier
            log_file_id: Optional log file ID to filter by

        Returns:
            List of LogEntry instances
        """
        query = cls.query.filter_by(user_identifier=user_identifier)
        if log_file_id:
            query = query.filter_by(log_file_id=log_file_id)
        return query.order_by(cls.timestamp).all()

    @classmethod
    def get_by_ip(cls, source_ip, log_file_id=None):
        """
        Get all log entries from a specific IP address.

        Args:
            source_ip: Source IP address
            log_file_id: Optional log file ID to filter by

        Returns:
            List of LogEntry instances
        """
        query = cls.query.filter_by(source_ip=source_ip)
        if log_file_id:
            query = query.filter_by(log_file_id=log_file_id)
        return query.order_by(cls.timestamp).all()

    @classmethod
    def get_by_event_type(cls, event_type, log_file_id=None):
        """
        Get all log entries of a specific event type.

        Args:
            event_type: Type of event
            log_file_id: Optional log file ID to filter by

        Returns:
            List of LogEntry instances
        """
        query = cls.query.filter_by(event_type=event_type)
        if log_file_id:
            query = query.filter_by(log_file_id=log_file_id)
        return query.order_by(cls.timestamp).all()

    @classmethod
    def get_failed_logins_by_ip(cls, source_ip, log_file_id=None):
        """
        Get failed login attempts from a specific IP.

        Args:
            source_ip: Source IP address
            log_file_id: Optional log file ID to filter by

        Returns:
            List of LogEntry instances representing failed logins
        """
        query = cls.query.filter_by(
            source_ip=source_ip,
            event_type='LOGIN_FAILED'
        )
        if log_file_id:
            query = query.filter_by(log_file_id=log_file_id)
        return query.order_by(cls.timestamp).all()

    @classmethod
    def get_events_in_timeframe(cls, start_time, end_time, log_file_id=None):
        """
        Get all events within a specific timeframe.

        Args:
            start_time: Start of timeframe
            end_time: End of timeframe
            log_file_id: Optional log file ID to filter by

        Returns:
            List of LogEntry instances
        """
        query = cls.query.filter(
            cls.timestamp >= start_time,
            cls.timestamp <= end_time
        )
        if log_file_id:
            query = query.filter_by(log_file_id=log_file_id)
        return query.order_by(cls.timestamp).all()
