"""
Log Routes - ADFRS
Routes for log file management.
"""

from flask import Blueprint, render_template, request, jsonify, redirect, url_for, flash
from flask_login import login_required, current_user

from app.controllers.log_controller import LogController
from app.models.log_file import FileStatus

# Create blueprint using the expected pattern
logs_bp = Blueprint('logs', __name__)
prefix = 'logs'
route = logs_bp


@route.route('/upload', methods=['GET', 'POST'])
@login_required
def upload():
    """Handle log file upload."""
    if request.method == 'GET':
        return render_template('templates/forensic/upload.html')

    try:
        if 'file' not in request.files:
            if request.is_json:
                return jsonify({'success': False, 'error': 'No file provided'}), 400
            flash('No file provided', 'error')
            return redirect(url_for('logs.upload'))

        file = request.files['file']

        if file.filename == '':
            if request.is_json:
                return jsonify({'success': False, 'error': 'No file selected'}), 400
            flash('No file selected', 'error')
            return redirect(url_for('logs.upload'))

        # Upload and process the file
        success, log_file, error = LogController.upload_log(current_user.id, file)

        if not success:
            if request.is_json:
                return jsonify({'success': False, 'error': error}), 400
            flash(error, 'error')
            return redirect(url_for('logs.upload'))

        if request.is_json:
            return jsonify({
                'success': True,
                'log_file': log_file.to_dict(),
                'message': 'File uploaded successfully'
            })

        flash('File uploaded successfully', 'success')
        return redirect(url_for('logs.view', log_id=log_file.id))

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 500
        flash(f'Error uploading file: {str(e)}', 'error')
        return redirect(url_for('logs.upload'))


@route.route('/')
@login_required
def list_logs():
    """List all log files for the current user."""
    try:
        status_filter = request.args.get('status')
        status = FileStatus[status_filter.upper()] if status_filter else None

        success, log_files, error = LogController.list_logs(current_user.id, status)

        if not success:
            flash(error, 'error')

        # Get statistics
        stats = LogController.get_statistics(current_user.id)

        return render_template(
            'templates/forensic/logs.html',
            log_files=log_files if success else [],
            stats=stats,
            current_status=status_filter
        )

    except Exception as e:
        flash(f'Error loading logs: {str(e)}', 'error')
        return render_template('templates/forensic/logs.html', log_files=[], stats={})


@route.route('/<int:log_id>')
@login_required
def view(log_id):
    """View details of a specific log file."""
    try:
        success, log_file, error = LogController.get_log(log_id, current_user.id)

        if not success:
            flash(error, 'error')
            return redirect(url_for('logs.list_logs'))

        # Get incidents for this log file
        from app.controllers.incident_controller import IncidentController
        _, incidents, _ = IncidentController.get_incidents_by_log_file(current_user.id, log_id)

        # Get reports for this log file
        from app.controllers.report_controller import ReportController
        _, reports, _ = ReportController.get_reports_by_log_file(current_user.id, log_id)

        return render_template(
            'templates/forensic/log_detail.html',
            log_file=log_file,
            incidents=incidents,
            reports=reports
        )

    except Exception as e:
        flash(f'Error loading log: {str(e)}', 'error')
        return redirect(url_for('logs.list_logs'))


@route.route('/<int:log_id>/entries', methods=['GET'])
@login_required
def entries(log_id):
    """Get log entries with pagination."""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 50, type=int)

        offset = (page - 1) * per_page

        success, entries, error = LogController.get_log_entries(
            log_id, current_user.id, per_page, offset
        )

        if request.is_json:
            if not success:
                return jsonify({'success': False, 'error': error}), 404
            return jsonify({
                'success': True,
                'entries': [e.to_dict() for e in entries],
                'page': page,
                'per_page': per_page
            })

        # For HTML requests, render partial template or redirect
        if not success:
            flash(error, 'error')
            return redirect(url_for('logs.view', log_id=log_id))

        return render_template(
            'templates/forensic/log_entries.html',
            entries=entries,
            log_id=log_id,
            page=page
        )

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 500
        flash(f'Error loading entries: {str(e)}', 'error')
        return redirect(url_for('logs.view', log_id=log_id))


@route.route('/<int:log_id>/analyze', methods=['POST'])
@login_required
def analyze(log_id):
    """Trigger incident detection on a log file."""
    try:
        success, incidents, error = LogController.analyze_log(log_id)

        if request.is_json:
            if not success:
                return jsonify({'success': False, 'error': error}), 400

            return jsonify({
                'success': True,
                'incidents': [i.to_dict() for i in incidents],
                'message': f'Analysis complete. {len(incidents)} incidents detected.'
            })

        if not success:
            flash(error, 'error')
        else:
            flash(f'Analysis complete. {len(incidents)} incidents detected.', 'success')

        return redirect(url_for('logs.view', log_id=log_id))

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 500
        flash(f'Error analyzing log: {str(e)}', 'error')
        return redirect(url_for('logs.view', log_id=log_id))


@route.route('/<int:log_id>', methods=['DELETE'])
@login_required
def delete(log_id):
    """Delete a log file."""
    try:
        success, error = LogController.delete_log(log_id, current_user.id)

        if request.is_json:
            if not success:
                return jsonify({'success': False, 'error': error}), 404
            return jsonify({'success': True, 'message': 'Log file deleted'})

        if not success:
            flash(error, 'error')
        else:
            flash('Log file deleted successfully', 'success')

        return redirect(url_for('logs.list_logs'))

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 500
        flash(f'Error deleting log: {str(e)}', 'error')
        return redirect(url_for('logs.list_logs'))


@route.route('/<int:log_id>/status', methods=['GET'])
@login_required
def status(log_id):
    """Get the processing status of a log file."""
    try:
        success, log_file, error = LogController.get_log(log_id, current_user.id)

        if not success:
            return jsonify({'success': False, 'error': error}), 404

        return jsonify({
            'success': True,
            'status': log_file.status.value if hasattr(log_file.status, 'value') else log_file.status,
            'total_entries': log_file.total_entries,
            'file_size': log_file.file_size
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
