"""
LogFile Model - ADFRS
Stores metadata for uploaded log files.
"""

from datetime import datetime
from enum import Enum
from app.models import db


class FileStatus(Enum):
    """Enumeration for file processing status."""
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class LogFile(db.Model):
    """
    LogFile model for storing uploaded log file metadata.

    Attributes:
        id: Primary key
        user_id: Foreign key to User who uploaded the file
        filename: Stored filename (can be UUID-based)
        original_filename: Original filename from upload
        file_path: Full path to stored file
        file_hash: SHA-256 hash of the file for integrity verification
        upload_date: Timestamp when file was uploaded
        status: Processing status (PENDING, PROCESSING, COMPLETED, FAILED)
        file_size: Size of the file in bytes
        total_entries: Number of log entries parsed from the file
    """

    __tablename__ = 'log_files'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    file_path = db.Column(db.String(500), nullable=False)
    file_hash = db.Column(db.String(64), nullable=False)
    upload_date = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    status = db.Column(db.Enum(FileStatus), default=FileStatus.PENDING, nullable=False)
    file_size = db.Column(db.BigInteger, nullable=True)
    total_entries = db.Column(db.Integer, default=0, nullable=False)

    # Relationships
    user = db.relationship('User', backref=db.backref('log_files', lazy=True, cascade='all, delete-orphan'))
    log_entries = db.relationship('LogEntry', backref=db.backref('log_file', lazy=True), cascade='all, delete-orphan')
    incidents = db.relationship('Incident', backref=db.backref('log_file', lazy=True), cascade='all, delete-orphan')
    reports = db.relationship('Report', backref=db.backref('log_file', lazy=True), cascade='all, delete-orphan')

    def __repr__(self):
        return f'<LogFile {self.original_filename}>'

    def to_dict(self):
        """Convert LogFile to dictionary representation."""
        return {
            'id': self.id,
            'user_id': self.user_id,
            'filename': self.filename,
            'original_filename': self.original_filename,
            'file_hash': self.file_hash,
            'upload_date': self.upload_date.isoformat() if self.upload_date else None,
            'status': self.status.value if isinstance(self.status, FileStatus) else self.status,
            'file_size': self.file_size,
            'total_entries': self.total_entries
        }

    @classmethod
    def create(cls, user_id, filename, original_filename, file_path, file_hash, file_size=None):
        """
        Create a new LogFile instance.

        Args:
            user_id: ID of the user uploading the file
            filename: Stored filename
            original_filename: Original filename from upload
            file_path: Full path to stored file
            file_hash: SHA-256 hash of the file
            file_size: Size of the file in bytes

        Returns:
            New LogFile instance
        """
        log_file = cls(
            user_id=user_id,
            filename=filename,
            original_filename=original_filename,
            file_path=file_path,
            file_hash=file_hash,
            file_size=file_size,
            status=FileStatus.PENDING
        )
        db.session.add(log_file)
        db.session.commit()
        return log_file

    def update_status(self, new_status):
        """
        Update the processing status of the log file.

        Args:
            new_status: New FileStatus value
        """
        self.status = new_status
        db.session.commit()

    def increment_entry_count(self):
        """Increment the total entries count."""
        self.total_entries += 1
        db.session.commit()

    def set_entry_count(self, count):
        """
        Set the total entries count.

        Args:
            count: Total number of entries
        """
        self.total_entries = count
        db.session.commit()
