"""
Dashboard Route - ADFRS
Main forensic dashboard route.
"""

from flask import Blueprint, render_template, jsonify
from flask_login import login_required, current_user

from app.controllers.log_controller import LogController
from app.controllers.incident_controller import IncidentController
from app.controllers.report_controller import ReportController

# Create blueprint using the expected pattern
dashboard_bp = Blueprint('dashboard', __name__)
prefix = 'dashboard'
route = dashboard_bp


@route.route('/')
@login_required
def index():
    """Main forensic dashboard."""
    # Get statistics
    log_stats = LogController.get_statistics(current_user.id)
    incident_stats = IncidentController.get_incident_statistics(current_user.id)
    report_stats = ReportController.get_report_statistics(current_user.id)

    # Get recent data
    from app.models.log_file import LogFile
    from app.models.incident import Incident

    recent_logs = LogFile.query.filter_by(user_id=current_user.id).order_by(
        LogFile.upload_date.desc()
    ).limit(5).all()

    recent_incidents = Incident.query.join(
        LogFile, Incident.log_file_id == LogFile.id
    ).filter(
        LogFile.user_id == current_user.id
    ).order_by(
        Incident.created_at.desc()
    ).limit(5).all()

    # Timeline data for charts
    timeline_data = IncidentController.get_timeline_data(current_user.id, days=30)

    # Prepare timeline labels and data
    timeline_labels = []
    timeline_counts = []

    if timeline_data:
        # Group by date
        from collections import defaultdict
        date_counts = defaultdict(int)

        for item in timeline_data:
            if item.get('date'):
                date = item['date'][:10]  # Extract date part
                date_counts[date] += 1

        # Sort by date and prepare chart data
        for date in sorted(date_counts.keys()):
            timeline_labels.append(date)
            timeline_counts.append(date_counts[date])

    # Combine stats
    stats = {
        'total_logs': log_stats.get('total_logs', 0),
        'total_incidents': incident_stats.get('total', 0),
        'total_reports': report_stats.get('total', 0),
        'high_severity_incidents': incident_stats.get('by_severity', {}).get('high', 0),
        'by_severity': incident_stats.get('by_severity', {})
    }

    return render_template(
        'templates/forensic/dashboard.html',
        stats=stats,
        recent_logs=recent_logs,
        recent_incidents=recent_incidents,
        timeline_labels=timeline_labels,
        timeline_data=timeline_counts
    )


@route.route('/api/statistics', methods=['GET'])
@login_required
def api_statistics():
    """Get dashboard statistics as JSON."""
    log_stats = LogController.get_statistics(current_user.id)
    incident_stats = IncidentController.get_incident_statistics(current_user.id)
    report_stats = ReportController.get_report_statistics(current_user.id)

    return jsonify({
        'logs': log_stats,
        'incidents': incident_stats,
        'reports': report_stats
    })
