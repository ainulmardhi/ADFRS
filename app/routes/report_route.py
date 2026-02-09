"""
Report Routes - ADFRS
Routes for report generation and management.
"""

import os
from flask import Blueprint, render_template, request, jsonify, redirect, url_for, flash, send_file, current_app
from flask_login import login_required, current_user

from app.controllers.report_controller import ReportController

# Create blueprint using the expected pattern
reports_bp = Blueprint('reports', __name__)
prefix = 'reports'
route = reports_bp


@route.route('/generate/<int:log_id>', methods=['POST'])
@login_required
def generate(log_id):
    """Generate a forensic report for a log file."""
    try:
        data = request.get_json() if request.is_json else request.form

        report_type = data.get('report_type', 'FULL')
        format_type = data.get('format', 'pdf')
        sanitize = data.get('sanitize', 'false').lower() == 'true'

        success, report, error = ReportController.generate_report(
            user_id=current_user.id,
            log_file_id=log_id,
            report_type=report_type,
            format_type=format_type,
            sanitize=sanitize
        )

        if not success:
            if request.is_json:
                return jsonify({'success': False, 'error': error}), 400
            flash(error, 'error')
            return redirect(url_for('logs.view', log_id=log_id))

        if request.is_json:
            return jsonify({
                'success': True,
                'report': report.to_dict(),
                'message': 'Report generated successfully'
            })

        flash('Report generated successfully', 'success')
        return redirect(url_for('reports.view', report_id=report.id))

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 500
        flash(f'Error generating report: {str(e)}', 'error')
        return redirect(url_for('logs.view', log_id=log_id))


@route.route('/')
@login_required
def list_reports():
    """List all reports for the current user."""
    try:
        filters = {}

        # Apply filters from query parameters
        if request.args.get('report_type'):
            filters['report_type'] = request.args.get('report_type')

        if request.args.get('log_file_id'):
            filters['log_file_id'] = int(request.args.get('log_file_id'))

        if request.args.get('is_sanitized') is not None:
            filters['is_sanitized'] = request.args.get('is_sanitized').lower() == 'true'

        success, reports, error = ReportController.list_reports(current_user.id, filters)

        if not success:
            flash(error, 'error')

        # Get statistics
        stats = ReportController.get_report_statistics(current_user.id)

        return render_template(
            'templates/forensic/reports.html',
            reports=reports if success else [],
            stats=stats,
            filters=request.args
        )

    except Exception as e:
        flash(f'Error loading reports: {str(e)}', 'error')
        return render_template('templates/forensic/reports.html', reports=[], stats={})


@route.route('/<int:report_id>')
@login_required
def view(report_id):
    """View details of a specific report."""
    try:
        success, report, error = ReportController.get_report(report_id, current_user.id)

        if not success:
            flash(error, 'error')
            return redirect(url_for('reports.list_reports'))

        # Get related log file
        from app.models.log_file import LogFile
        log_file = LogFile.query.get(report.log_file_id)

        return render_template(
            'templates/forensic/report_detail.html',
            report=report,
            log_file=log_file
        )

    except Exception as e:
        flash(f'Error loading report: {str(e)}', 'error')
        return redirect(url_for('reports.list_reports'))


@route.route('/download/<int:report_id>')
@login_required
def download(report_id):
    """Download a report file."""
    try:
        success, file_path, error = ReportController.download_report(report_id, current_user.id)

        if not success:
            flash(error, 'error')
            return redirect(url_for('reports.list_reports'))

        # Get file extension for content type
        if file_path.endswith('.pdf'):
            return send_file(
                file_path,
                as_attachment=True,
                download_name=os.path.basename(file_path),
                mimetype='application/pdf'
            )
        else:  # docx
            return send_file(
                file_path,
                as_attachment=True,
                download_name=os.path.basename(file_path),
                mimetype='application/vnd.openxmlformats-officedocument.wordprocessingml.document'
            )

    except Exception as e:
        flash(f'Error downloading report: {str(e)}', 'error')
        return redirect(url_for('reports.list_reports'))


@route.route('/<int:report_id>', methods=['DELETE'])
@login_required
def delete(report_id):
    """Delete a report."""
    try:
        success, error = ReportController.delete_report(report_id, current_user.id)

        if request.is_json:
            if not success:
                return jsonify({'success': False, 'error': error}), 404
            return jsonify({'success': True, 'message': 'Report deleted'})

        if not success:
            flash(error, 'error')
        else:
            flash('Report deleted successfully', 'success')

        return redirect(url_for('reports.list_reports'))

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 500
        flash(f'Error deleting report: {str(e)}', 'error')
        return redirect(url_for('reports.list_reports'))


@route.route('/<int:report_id>/verify', methods=['GET'])
@login_required
def verify(report_id):
    """Verify the integrity of a report."""
    try:
        success, result, error = ReportController.verify_report_integrity(report_id, current_user.id)

        if not success:
            return jsonify({'success': False, 'error': error}), 404

        return jsonify({
            'success': True,
            'verification': result
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@route.route('/<int:report_id>/regenerate', methods=['POST'])
@login_required
def regenerate(report_id):
    """Regenerate an existing report."""
    try:
        success, new_report, error = ReportController.regenerate_report(report_id, current_user.id)

        if request.is_json:
            if not success:
                return jsonify({'success': False, 'error': error}), 400
            return jsonify({
                'success': True,
                'report': new_report.to_dict(),
                'message': 'Report regenerated successfully'
            })

        if not success:
            flash(error, 'error')
        else:
            flash('Report regenerated successfully', 'success')
            return redirect(url_for('reports.view', report_id=new_report.id))

        return redirect(request.referrer or url_for('reports.list_reports'))

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 500
        flash(f'Error regenerating report: {str(e)}', 'error')
        return redirect(request.referrer or url_for('reports.list_reports'))


@route.route('/statistics', methods=['GET'])
@login_required
def statistics():
    """Get report statistics."""
    try:
        stats = ReportController.get_report_statistics(current_user.id)
        return jsonify({'success': True, 'statistics': stats})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
