"""
DOCX Report Generator - ADFRS
Generates DOCX forensic reports using python-docx.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn

from app.services.report_generators.base import BaseReportGenerator
from app.models.log_file import LogFile
from app.models.incident import Incident
from app.models.log_entry import LogEntry
from app.services.sanitizer import Sanitizer


class DOCXGenerator(BaseReportGenerator):
    """
    Generates DOCX forensic reports using python-docx.

    Follows the same NIST SP 800-61 structure as the PDF generator.
    """

    def __init__(self, log_file: LogFile, incidents: List[Incident],
                 entries: List[LogEntry], report_type: str = 'FULL',
                 is_sanitized: bool = False):
        """
        Initialize the DOCX generator.

        Args:
            log_file: LogFile object containing metadata
            incidents: List of Incident objects to include
            entries: List of LogEntry objects analyzed
            report_type: Type of report (MANAGEMENT, TECHNICAL, FULL)
            is_sanitized: Whether PII should be redacted
        """
        super().__init__(log_file, incidents, entries, report_type, is_sanitized)
        self.sanitizer = Sanitizer() if is_sanitized else None
        self.document = Document()

    def generate(self, output_path: str) -> str:
        """
        Generate the DOCX report and save to output path.

        Args:
            output_path: Path where the DOCX should be saved

        Returns:
            Path to the generated DOCX file
        """
        # Add sections based on report type
        if self.report_type in ['FULL', 'MANAGEMENT']:
            self._add_title_page()
            self._add_page_break()
            self._add_executive_summary()
            self._add_page_break()

        if self.report_type in ['FULL', 'TECHNICAL']:
            self._add_incident_overview()
            self._add_page_break()
            self._add_detailed_incidents()
            self._add_page_break()
            self._add_timeline_analysis()
            self._add_page_break()

        if self.report_type == 'FULL':
            self._add_evidence_verification()
            self._add_page_break()
            self._add_recommendations()
            self._add_page_break()
            self._add_appendix()

        # Save the document
        self.document.save(output_path)
        return output_path

    def _add_page_break(self):
        """Add a page break to the document."""
        self.document.add_page_break()

    def _add_heading(self, text: str, level: int = 1):
        """Add a heading to the document."""
        heading = self.document.add_heading(text, level=level)

        # Style the heading
        run = heading.runs[0]
        if level == 1:
            run.font.size = Pt(16)
            run.font.color.rgb = RGBColor(44, 62, 80)
        elif level == 2:
            run.font.size = Pt(14)
            run.font.color.rgb = RGBColor(52, 73, 94)
        else:
            run.font.size = Pt(12)
            run.font.color.rgb = RGBColor(127, 140, 141)

    def _add_paragraph(self, text: str, bold: bool = False):
        """Add a paragraph to the document."""
        para = self.document.add_paragraph()
        run = para.add_run(text)
        run.bold = bold
        run.font.size = Pt(10)
        return para

    def _add_title_page(self):
        """Add the title page section."""
        # Add some spacing
        for _ in range(3):
            self.document.add_paragraph()

        # Main title
        title = self.document.add_paragraph()
        title.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = title.add_run('FORENSIC ANALYSIS REPORT')
        run.font.size = Pt(24)
        run.font.color.rgb = RGBColor(44, 62, 80)
        run.bold = True

        # Subtitle
        subtitle = self.document.add_paragraph()
        subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = subtitle.add_run('Automated Digital Forensic Reporting System')
        run.font.size = Pt(14)
        run.font.color.rgb = RGBColor(52, 73, 94)

        # Add spacing
        for _ in range(4):
            self.document.add_paragraph()

        # Metadata table
        table = self.document.add_table(rows=6, cols=2)
        table.style = 'Light Grid Accent 1'

        metadata = [
            ('Report Type:', self.report_type),
            ('Generated:', datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')),
            ('Log File:', self.log_file.original_filename),
            ('Total Entries:', str(len(self.entries))),
            ('Incidents Detected:', str(len(self.incidents))),
            ('Data Sanitized:', 'Yes' if self.is_sanitized else 'No')
        ]

        for idx, (label, value) in enumerate(metadata):
            row = table.rows[idx]
            row.cells[0].text = label
            row.cells[1].text = value
            # Bold the labels
            for paragraph in row.cells[0].paragraphs:
                for run in paragraph.runs:
                    run.bold = True
                    run.font.size = Pt(10)

        # Add spacing
        for _ in range(3):
            self.document.add_paragraph()

        # Disclaimer
        disclaimer = self.document.add_paragraph()
        disclaimer.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = disclaimer.add_run('CONFIDENTIAL - FORENSIC EVIDENCE\n\n')
        run.bold = True
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(192, 57, 43)

        run = disclaimer.add_run(
            'This report contains sensitive information and is intended only for '
            'authorized personnel. Unauthorized distribution is prohibited.'
        )
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(127, 140, 141)

    def _add_executive_summary(self):
        """Add the executive summary section."""
        self._add_heading('1. EXECUTIVE SUMMARY')

        # Summary text
        summary_text = self.get_executive_summary()
        for para in summary_text.split('\n\n'):
            self._add_paragraph(para)

        # Severity breakdown
        self.document.add_paragraph()
        self._add_paragraph('Incident Severity Breakdown:', bold=True)

        severity_counts = self.get_severity_counts()

        table = self.document.add_table(rows=4, cols=3)
        table.style = 'Medium Grid 1 Accent 1'

        # Header row
        header_row = table.rows[0]
        header_row.cells[0].text = 'Severity Level'
        header_row.cells[1].text = 'Count'
        header_row.cells[2].text = 'Status'

        for cell in header_row.cells:
            for paragraph in cell.paragraphs:
                for run in paragraph.runs:
                    run.bold = True
                    run.font.size = Pt(10)

        # Data rows
        rows_data = [
            ('High', severity_counts['HIGH'], 'Critical'),
            ('Medium', severity_counts['MEDIUM'], 'Warning'),
            ('Low', severity_counts['LOW'], 'Monitor')
        ]

        for idx, (severity, count, status) in enumerate(rows_data, 1):
            row = table.rows[idx]
            row.cells[0].text = severity
            row.cells[1].text = str(count)
            row.cells[2].text = status

            # Color-code based on severity
            bg_color = None
            if idx == 1:  # High - Red
                bg_color = RGBColor(231, 76, 60)
            elif idx == 2:  # Medium - Orange
                bg_color = RGBColor(243, 156, 18)
            else:  # Low - Green
                bg_color = RGBColor(39, 174, 96)

            for cell in row.cells:
                shading_elm = cell._element.get_or_add_tcPr().get_or_add_shd()
                shading_elm.set(qn('w:fill'), 'FF{:02X}{:02X}{:02X}'.format(
                    bg_color[0], bg_color[1], bg_color[2]))

                for paragraph in cell.paragraphs:
                    for run in paragraph.runs:
                        run.font.color.rgb = RGBColor(255, 255, 255)
                        run.bold = True
                        run.font.size = Pt(10)

    def _add_incident_overview(self):
        """Add the incident overview section."""
        self._add_heading('2. INCIDENT OVERVIEW')

        if not self.incidents:
            self._add_paragraph('No incidents were detected during analysis.')
            return

        # Incident type counts
        incident_types = self.get_incident_type_counts()

        self._add_paragraph('Incidents by Type:', bold=True)

        table = self.document.add_table(rows=len(incident_types) + 1, cols=2)
        table.style = 'Light Grid Accent 1'

        # Header row
        header_row = table.rows[0]
        header_row.cells[0].text = 'Incident Type'
        header_row.cells[1].text = 'Count'

        for cell in header_row.cells:
            for paragraph in cell.paragraphs:
                for run in paragraph.runs:
                    run.bold = True
                    run.font.size = Pt(10)

        # Data rows
        for idx, (incident_type, count) in enumerate(incident_types.items(), 1):
            row = table.rows[idx]
            type_name = incident_type.replace('_', ' ').title()
            row.cells[0].text = type_name
            row.cells[1].text = str(count)

        # Affected users
        self.document.add_paragraph()
        affected_users = self.get_affected_users()
        if affected_users:
            users_text = ', '.join(affected_users[:20])
            if len(affected_users) > 20:
                users_text += f"... and {len(affected_users) - 20} more"
            self._add_paragraph(f'Affected Users ({len(affected_users)}):', bold=True)
            self._add_paragraph(users_text)

    def _add_detailed_incidents(self):
        """Add the detailed incident analysis section."""
        self._add_heading('3. DETAILED INCIDENT ANALYSIS')

        if not self.incidents:
            self._add_paragraph('No incidents were detected during analysis.')
            return

        for idx, incident in enumerate(self.incidents, 1):
            # Incident header
            severity = incident.severity.value if hasattr(incident.severity, 'value') else incident.severity
            severity_color = self._get_severity_rgb(severity)

            incident_heading = self.document.add_heading(
                f'Incident #{idx}: {incident.incident_type.replace("_", " ").title()}',
                level=3
            )
            run = incident_heading.runs[0]
            run.font.color.rgb = severity_color

            # Incident details table
            details = [
                ('Severity:', severity),
                ('Status:', incident.status.value if hasattr(incident.status, 'value') else incident.status),
                ('Detected:', self.format_timestamp(incident.created_at)),
                ('Timeline Start:', self.format_timestamp(incident.timeline_start)),
                ('Timeline End:', self.format_timestamp(incident.timeline_end)),
            ]

            if incident.affected_users:
                details.append(('Affected Users:', ', '.join(incident.affected_users[:5])))

            if incident.related_events:
                details.append(('Related Events:', f"{len(incident.related_events)} events"))

            table = self.document.add_table(rows=len(details), cols=2)
            table.style = 'Light Grid Accent 1'

            for row_idx, (label, value) in enumerate(details):
                row = table.rows[row_idx]
                row.cells[0].text = label
                row.cells[1].text = str(value)

                for paragraph in row.cells[0].paragraphs:
                    for run in paragraph.runs:
                        run.bold = True
                        run.font.size = Pt(9)

                for paragraph in row.cells[1].paragraphs:
                    for run in paragraph.runs:
                        run.font.size = Pt(9)

            # Description
            self.document.add_paragraph()
            self._add_paragraph('Description:', bold=True)

            desc_text = incident.description
            if self.sanitizer:
                desc_text = self.sanitizer.redact_pii(desc_text)

            self._add_paragraph(desc_text)

            # Add spacing between incidents
            if idx < len(self.incidents):
                self.document.add_paragraph()

    def _add_timeline_analysis(self):
        """Add the timeline analysis section."""
        self._add_heading('4. TIMELINE ANALYSIS')

        timeline_data = self.get_timeline_data()

        if not timeline_data:
            self._add_paragraph('No timeline data available.')
            return

        # Create timeline table
        table = self.document.add_table(rows=len(timeline_data) + 1, cols=4)
        table.style = 'Light Grid Accent 1'

        # Header row
        header_row = table.rows[0]
        headers = ['Time', 'Incident Type', 'Severity', 'Description']
        for idx, header in enumerate(headers):
            header_row.cells[idx].text = header
            for paragraph in header_row.cells[idx].paragraphs:
                for run in paragraph.runs:
                    run.bold = True
                    run.font.size = Pt(9)

        # Data rows
        for idx, item in enumerate(timeline_data, 1):
            row = table.rows[idx]

            time_str = item['start_time'] or 'N/A'
            if 'T' in time_str:
                time_str = time_str.replace('T', ' ')[:19]

            type_name = item['incident_type'].replace('_', ' ').title()

            # Truncate description for table
            description = item['description'][:80] + '...' if len(item['description']) > 80 else item['description']
            if self.sanitizer:
                description = self.sanitizer.redact_pii(description)

            row.cells[0].text = time_str
            row.cells[1].text = type_name
            row.cells[2].text = item['severity']
            row.cells[3].text = description

            for cell in row.cells:
                for paragraph in cell.paragraphs:
                    for run in paragraph.runs:
                        run.font.size = Pt(8)

    def _add_evidence_verification(self):
        """Add the evidence hash verification section."""
        self._add_heading('5. EVIDENCE HASH VERIFICATION')

        self._add_paragraph(
            'The following hash values ensure the integrity of analyzed evidence:'
        )

        # Hash information table
        table = self.document.add_table(rows=3, cols=2)
        table.style = 'Light Grid Accent 1'

        hash_data = [
            ('Evidence Type', 'Hash Value (SHA-256)'),
            ('Log File', self.log_file.file_hash),
            ('Report Generated', datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')),
        ]

        for row_idx, (label, value) in enumerate(hash_data):
            row = table.rows[row_idx]
            row.cells[0].text = label
            row.cells[1].text = value

            for paragraph in row.cells[0].paragraphs:
                for run in paragraph.runs:
                    run.bold = True
                    run.font.size = Pt(9)

            for paragraph in row.cells[1].paragraphs:
                for run in paragraph.runs:
                    run.font.size = Pt(9)

        self.document.add_paragraph()
        self._add_paragraph('Verification Instructions:', bold=True)
        self._add_paragraph(
            'To verify the integrity of the original log file, compute its SHA-256 hash '
            'and compare with the value shown above. Any discrepancy indicates the file '
            'may have been altered.'
        )

    def _add_recommendations(self):
        """Add the recommendations section."""
        self._add_heading('6. RECOMMENDATIONS')

        recommendations = self.get_recommendations()

        for idx, rec in enumerate(recommendations, 1):
            self._add_paragraph(f'{idx}. {rec}')

    def _add_appendix(self):
        """Add the appendix section."""
        self._add_heading('7. APPENDIX')

        # Report methodology
        self._add_heading('A. Report Methodology', level=2)
        methodology = '''
This report was generated automatically by the Automated Digital Forensic Reporting
System (ADFRS). The system employs rule-based incident detection algorithms to
identify potential security incidents within log data.

Detection rules include:
- Brute Force Attack Detection (5+ failed logins from same IP)
- Privilege Escalation Detection
- Off-Hours Access Detection
- Unusual Data Transfer Detection
- Account Anomaly Detection

All incidents are classified by severity level (High, Medium, Low) based on
potential impact and urgency.
'''
        for para in methodology.strip().split('\n\n'):
            self._add_paragraph(para)

        # NIST SP 800-61 compliance
        self._add_heading('B. NIST SP 800-61 Compliance', level=2)
        compliance = '''
This report follows the structure recommended by NIST Special Publication 800-61
(Computer Security Incident Handling Guide), providing:
- Executive Summary for management
- Detailed technical analysis
- Timeline reconstruction
- Evidence verification
- Actionable recommendations
'''
        for para in compliance.strip().split('\n\n'):
            self._add_paragraph(para)

        # Data sanitization notice
        if self.is_sanitized:
            self._add_heading('C. Data Sanitization', level=2)
            sanitization = '''
This report has been sanitized in accordance with PDPA 2010 requirements.
Personally Identifiable Information (PII) has been redacted including:
- Email addresses (partially masked)
- Phone numbers (partially masked)
- IC numbers (fully masked)
- IP addresses (partially masked)
'''
            for para in sanitization.strip().split('\n\n'):
                self._add_paragraph(para)

    def _get_severity_rgb(self, severity: str) -> RGBColor:
        """Get RGB color for severity level."""
        colors = {
            'HIGH': RGBColor(220, 53, 69),      # Red
            'MEDIUM': RGBColor(255, 193, 7),    # Yellow/Orange
            'LOW': RGBColor(40, 167, 69)        # Green
        }
        return colors.get(severity.upper(), RGBColor(108, 117, 125))  # Default gray
