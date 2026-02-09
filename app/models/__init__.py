from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

# Import all models for proper initialization
from app.models.user import User
from app.models.log_file import LogFile, FileStatus
from app.models.log_entry import LogEntry
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.models.report import Report, ReportType

__all__ = [
    'db',
    'User',
    'LogFile',
    'FileStatus',
    'LogEntry',
    'Incident',
    'IncidentSeverity',
    'IncidentStatus',
    'Report',
    'ReportType'
]