"""
Incident Routes - ADFRS
Routes for incident management.
"""

from flask import Blueprint, render_template, request, jsonify, redirect, url_for, flash
from flask_login import login_required, current_user

from app.controllers.incident_controller import IncidentController
from app.models.incident import IncidentSeverity, IncidentStatus

# Create blueprint using the expected pattern
incidents_bp = Blueprint('incidents', __name__)
prefix = 'incidents'
route = incidents_bp


@route.route('/')
@login_required
def list_incidents():
    """List all incidents for the current user."""
    try:
        filters = {}

        # Apply filters from query parameters
        if request.args.get('severity'):
            try:
                filters['severity'] = IncidentSeverity[request.args.get('severity').upper()]
            except KeyError:
                pass

        if request.args.get('status'):
            try:
                filters['status'] = IncidentStatus[request.args.get('status').upper()]
            except KeyError:
                pass

        if request.args.get('log_file_id'):
            filters['log_file_id'] = int(request.args.get('log_file_id'))

        success, incidents, error = IncidentController.get_incidents(current_user.id, filters)

        if not success:
            flash(error, 'error')

        # Get statistics
        stats = IncidentController.get_incident_statistics(current_user.id)

        return render_template(
            'templates/forensic/incidents.html',
            incidents=incidents if success else [],
            stats=stats,
            filters=request.args
        )

    except Exception as e:
        flash(f'Error loading incidents: {str(e)}', 'error')
        return render_template('templates/forensic/incidents.html', incidents=[], stats={})


@route.route('/<int:incident_id>')
@login_required
def view(incident_id):
    """View details of a specific incident."""
    try:
        success, incident, error = IncidentController.get_incident(incident_id, current_user.id)

        if not success:
            flash(error, 'error')
            return redirect(url_for('incidents.list_incidents'))

        # Get related log file
        from app.models.log_file import LogFile
        log_file = LogFile.query.get(incident.log_file_id)

        # Get related log entries if available
        from app.models.log_entry import LogEntry
        related_entries = []
        if incident.related_events:
            entry_ids = incident.related_events[:10]  # Limit to 10
            related_entries = LogEntry.query.filter(
                LogEntry.event_id.in_(entry_ids),
                LogEntry.log_file_id == incident.log_file_id
            ).all()

        return render_template(
            'templates/forensic/incident_detail.html',
            incident=incident,
            log_file=log_file,
            related_entries=related_entries
        )

    except Exception as e:
        flash(f'Error loading incident: {str(e)}', 'error')
        return redirect(url_for('incidents.list_incidents'))


@route.route('/<int:incident_id>/status', methods=['PATCH', 'POST'])
@login_required
def update_status(incident_id):
    """Update the status of an incident."""
    try:
        data = request.get_json() if request.is_json else request.form

        new_status_str = data.get('status')
        if not new_status_str:
            if request.is_json:
                return jsonify({'success': False, 'error': 'Status is required'}), 400
            flash('Status is required', 'error')
            return redirect(url_for('incidents.view', incident_id=incident_id))

        try:
            new_status = IncidentStatus[new_status_str.upper()]
        except KeyError:
            if request.is_json:
                return jsonify({'success': False, 'error': 'Invalid status'}), 400
            flash('Invalid status', 'error')
            return redirect(url_for('incidents.view', incident_id=incident_id))

        success, incident, error = IncidentController.update_status(
            incident_id, current_user.id, new_status
        )

        if request.is_json:
            if not success:
                return jsonify({'success': False, 'error': error}), 404
            return jsonify({
                'success': True,
                'incident': incident.to_dict(),
                'message': 'Status updated successfully'
            })

        if not success:
            flash(error, 'error')
        else:
            flash('Status updated successfully', 'success')

        return redirect(url_for('incidents.view', incident_id=incident_id))

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 500
        flash(f'Error updating status: {str(e)}', 'error')
        return redirect(url_for('incidents.view', incident_id=incident_id))


@route.route('/statistics', methods=['GET'])
@login_required
def statistics():
    """Get incident statistics."""
    try:
        stats = IncidentController.get_incident_statistics(current_user.id)
        return jsonify({'success': True, 'statistics': stats})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@route.route('/timeline', methods=['GET'])
@login_required
def timeline():
    """Get incident timeline data for visualization."""
    try:
        days = request.args.get('days', 30, type=int)
        timeline_data = IncidentController.get_timeline_data(current_user.id, days)

        return jsonify({
            'success': True,
            'timeline': timeline_data
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@route.route('/affected-users', methods=['GET'])
@login_required
def affected_users():
    """Get summary of affected users."""
    try:
        summary = IncidentController.get_affected_users_summary(current_user.id)

        return jsonify({
            'success': True,
            'affected_users': summary
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@route.route('/severity/<severity>', methods=['GET'])
@login_required
def by_severity(severity):
    """Get incidents filtered by severity."""
    try:
        try:
            severity_enum = IncidentSeverity[severity.upper()]
        except KeyError:
            return jsonify({'success': False, 'error': 'Invalid severity level'}), 400

        success, incidents, error = IncidentController.get_incidents_by_severity(
            current_user.id, severity_enum
        )

        if not success:
            return jsonify({'success': False, 'error': error}), 404

        return jsonify({
            'success': True,
            'incidents': [i.to_dict() for i in incidents],
            'severity': severity.upper()
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
