"""
PDF Report Generator - ADFRS
Generates PDF forensic reports using ReportLab.
"""

import os
from typing import Dict, Any, List, Optional
from datetime import datetime
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, KeepTogether
)
from reportlab.lib.utils import ImageReader
from io import BytesIO

from app.services.report_generators.base import BaseReportGenerator
from app.models.log_file import LogFile
from app.models.incident import Incident
from app.models.log_entry import LogEntry
from app.services.sanitizer import Sanitizer


class PDFGenerator(BaseReportGenerator):
    """
    Generates PDF forensic reports using ReportLab.

    Follows NIST SP 800-61 structure with:
    - Title Page
    - Executive Summary
    - Incident Overview
    - Detailed Incident Analysis
    - Timeline Analysis
    - Evidence Hash Verification
    - Recommendations
    - Appendix
    """

    def __init__(self, log_file: LogFile, incidents: List[Incident],
                 entries: List[LogEntry], report_type: str = 'FULL',
                 is_sanitized: bool = False):
        """
        Initialize the PDF generator.

        Args:
            log_file: LogFile object containing metadata
            incidents: List of Incident objects to include
            entries: List of LogEntry objects analyzed
            report_type: Type of report (MANAGEMENT, TECHNICAL, FULL)
            is_sanitized: Whether PII should be redacted
        """
        super().__init__(log_file, incidents, entries, report_type, is_sanitized)
        self.sanitizer = Sanitizer() if is_sanitized else None
        self.styles = self._create_styles()

    def _create_styles(self) -> Dict[str, ParagraphStyle]:
        """Create custom paragraph styles for the report."""
        styles = getSampleStyleSheet()

        # Custom title style
        styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#2C3E50'),
            spaceAfter=30,
            alignment=TA_CENTER
        ))

        # Custom heading style
        styles.add(ParagraphStyle(
            name='CustomHeading',
            parent=styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#34495E'),
            spaceAfter=12,
            spaceBefore=20
        ))

        # Custom subheading style
        styles.add(ParagraphStyle(
            name='CustomSubheading',
            parent=styles['Heading3'],
            fontSize=12,
            textColor=colors.HexColor('#7F8C8D'),
            spaceAfter=10,
            spaceBefore=10
        ))

        # Normal text style
        styles.add(ParagraphStyle(
            name='CustomNormal',
            parent=styles['Normal'],
            fontSize=10,
            leading=14
        ))

        # Footer style
        styles.add(ParagraphStyle(
            name='Footer',
            parent=styles['Normal'],
            fontSize=8,
            textColor=colors.HexColor('#95A5A6')
        ))

        return styles

    def generate(self, output_path: str) -> str:
        """
        Generate the PDF report and save to output path.

        Args:
            output_path: Path where the PDF should be saved

        Returns:
            Path to the generated PDF file
        """
        # Create the PDF document
        doc = SimpleDocTemplate(
            output_path,
            pagesize=A4,
            rightMargin=0.75 * inch,
            leftMargin=0.75 * inch,
            topMargin=0.75 * inch,
            bottomMargin=0.75 * inch
        )

        # Build the report content
        story = []

        # Add sections based on report type
        if self.report_type in ['FULL', 'MANAGEMENT']:
            story.extend(self._create_title_page())
            story.append(PageBreak())
            story.extend(self._create_executive_summary())
            story.append(PageBreak())

        if self.report_type in ['FULL', 'TECHNICAL']:
            story.extend(self._create_incident_overview())
            story.append(PageBreak())
            story.extend(self._create_detailed_incidents())
            story.append(PageBreak())
            story.extend(self._create_timeline_analysis())
            story.append(PageBreak())

        if self.report_type == 'FULL':
            story.extend(self._create_evidence_verification())
            story.append(PageBreak())
            story.extend(self._create_recommendations())
            story.append(PageBreak())
            story.extend(self._create_appendix())

        # Build the PDF
        doc.build(story, onFirstPage=self._add_page_header_footer,
                  onLaterPages=self._add_page_header_footer)

        return output_path

    def _create_title_page(self) -> List:
        """Create the title page section."""
        story = []

        # Add spacing
        story.append(Spacer(1, 1.5 * inch))

        # Title
        title = Paragraph("FORENSIC ANALYSIS REPORT", self.styles['CustomTitle'])
        story.append(title)
        story.append(Spacer(1, 0.5 * inch))

        # Subtitle
        subtitle = Paragraph(
            f"Automated Digital Forensic Reporting System",
            self.styles['CustomHeading']
        )
        story.append(subtitle)
        story.append(Spacer(1, 1 * inch))

        # Report metadata table
        metadata = [
            ['Report Type:', self.report_type],
            ['Generated:', datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')],
            ['Log File:', self.log_file.original_filename],
            ['Total Entries:', str(len(self.entries))],
            ['Incidents Detected:', str(len(self.incidents))],
            ['Data Sanitized:', 'Yes' if self.is_sanitized else 'No']
        ]

        metadata_table = Table(metadata, colWidths=[1.5 * inch, 4 * inch])
        metadata_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor('#2C3E50')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#BDC3C7')),
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#ECF0F1')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('ROWBACKGROUNDS', (0, 0), (-1, -1), [colors.white, colors.HexColor('#F8F9FA')])
        ]))

        story.append(metadata_table)
        story.append(Spacer(1, 1 * inch))

        # Disclaimer
        disclaimer = Paragraph(
            "<b>CONFIDENTIAL - FORENSIC EVIDENCE</b><br/>"
            "This report contains sensitive information and is intended only for "
            "authorized personnel. Unauthorized distribution is prohibited.",
            self.styles['CustomNormal']
        )
        story.append(disclaimer)

        return story

    def _create_executive_summary(self) -> List:
        """Create the executive summary section."""
        story = []

        # Section heading
        heading = Paragraph(
            "1. EXECUTIVE SUMMARY",
            self.styles['CustomHeading']
        )
        story.append(heading)

        # Summary text
        summary_text = self.get_executive_summary()
        summary_para = Paragraph(summary_text, self.styles['CustomNormal'])
        story.append(summary_para)
        story.append(Spacer(1, 0.25 * inch))

        # Severity breakdown table
        severity_counts = self.get_severity_counts()

        story.append(Paragraph("<b>Incident Severity Breakdown:</b>", self.styles['CustomSubheading']))

        severity_data = [
            ['Severity Level', 'Count', 'Status'],
            ['High', str(severity_counts['HIGH']), 'Critical'],
            ['Medium', str(severity_counts['MEDIUM']), 'Warning'],
            ['Low', str(severity_counts['LOW']), 'Monitor']
        ]

        severity_table = Table(severity_data, colWidths=[2 * inch, 1 * inch, 2.5 * inch])
        severity_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2C3E50')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#E74C3C')),
            ('BACKGROUND', (0, 2), (-1, 2), colors.HexColor('#F39C12')),
            ('BACKGROUND', (0, 3), (-1, 3), colors.HexColor('#27AE60')),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.white),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica-Bold'),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('FONTSIZE', (0, 0), (-1, -1), 10)
        ]))

        story.append(severity_table)

        return story

    def _create_incident_overview(self) -> List:
        """Create the incident overview section."""
        story = []

        heading = Paragraph(
            "2. INCIDENT OVERVIEW",
            self.styles['CustomHeading']
        )
        story.append(heading)

        if not self.incidents:
            story.append(Paragraph("No incidents were detected during analysis.", self.styles['CustomNormal']))
            return story

        # Incident type counts
        incident_types = self.get_incident_type_counts()

        story.append(Paragraph("<b>Incidents by Type:</b>", self.styles['CustomSubheading']))

        type_data = [['Incident Type', 'Count']]
        for incident_type, count in incident_types.items():
            type_name = incident_type.replace('_', ' ').title()
            type_data.append([type_name, str(count)])

        type_table = Table(type_data, colWidths=[3 * inch, 1.5 * inch])
        type_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#34495E')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#BDC3C7')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('FONTSIZE', (0, 0), (-1, -1), 10)
        ]))

        story.append(type_table)
        story.append(Spacer(1, 0.25 * inch))

        # Affected users
        affected_users = self.get_affected_users()
        if affected_users:
            story.append(Paragraph(f"<b>Affected Users ({len(affected_users)}):</b>", self.styles['CustomSubheading']))
            users_text = ', '.join(affected_users[:20])
            if len(affected_users) > 20:
                users_text += f"... and {len(affected_users) - 20} more"
            story.append(Paragraph(users_text, self.styles['CustomNormal']))

        return story

    def _create_detailed_incidents(self) -> List:
        """Create the detailed incident analysis section."""
        story = []

        heading = Paragraph(
            "3. DETAILED INCIDENT ANALYSIS",
            self.styles['CustomHeading']
        )
        story.append(heading)

        if not self.incidents:
            story.append(Paragraph("No incidents were detected during analysis.", self.styles['CustomNormal']))
            return story

        for idx, incident in enumerate(self.incidents, 1):
            # Incident header
            severity = incident.severity.value if hasattr(incident.severity, 'value') else incident.severity
            severity_color = self.get_severity_color(severity)

            incident_heading = Paragraph(
                f"<font color='{severity_color}'><b>Incident #{idx}: {incident.incident_type.replace('_', ' ').title()}</b></font>",
                self.styles['CustomSubheading']
            )
            story.append(incident_heading)

            # Incident details table
            details = [
                ['Severity:', severity],
                ['Status:', incident.status.value if hasattr(incident.status, 'value') else incident.status],
                ['Detected:', self.format_timestamp(incident.created_at)],
                ['Timeline Start:', self.format_timestamp(incident.timeline_start)],
                ['Timeline End:', self.format_timestamp(incident.timeline_end)],
            ]

            if incident.affected_users:
                details.append(['Affected Users:', ', '.join(incident.affected_users[:5])])

            if incident.related_events:
                details.append(['Related Events:', f"{len(incident.related_events)} events"])

            details_table = Table(details, colWidths=[1.5 * inch, 4 * inch])
            details_table.setStyle(TableStyle([
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#ECF0F1')),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))

            story.append(details_table)

            # Description
            desc_text = incident.description
            if self.sanitizer:
                desc_text = self.sanitizer.redact_pii(desc_text)

            story.append(Spacer(1, 0.1 * inch))
            story.append(Paragraph("<b>Description:</b>", self.styles['CustomNormal']))
            story.append(Paragraph(desc_text, self.styles['CustomNormal']))
            story.append(Spacer(1, 0.25 * inch))

        return story

    def _create_timeline_analysis(self) -> List:
        """Create the timeline analysis section."""
        story = []

        heading = Paragraph(
            "4. TIMELINE ANALYSIS",
            self.styles['CustomHeading']
        )
        story.append(heading)

        timeline_data = self.get_timeline_data()

        if not timeline_data:
            story.append(Paragraph("No timeline data available.", self.styles['CustomNormal']))
            return story

        # Create timeline table
        table_data = [['Time', 'Incident Type', 'Severity', 'Description']]

        for item in timeline_data:
            time_str = item['start_time'] or 'N/A'
            if 'T' in time_str:
                time_str = time_str.replace('T', ' ')[:19]

            type_name = item['incident_type'].replace('_', ' ').title()

            # Truncate description for table
            description = item['description'][:80] + '...' if len(item['description']) > 80 else item['description']
            if self.sanitizer:
                description = self.sanitizer.redact_pii(description)

            table_data.append([time_str, type_name, item['severity'], description])

        timeline_table = Table(table_data, colWidths=[1.5 * inch, 2 * inch, 1 * inch, 2.5 * inch])
        timeline_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#34495E')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#BDC3C7')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('ROWBACKGROUNDS', (0, 0), (-1, -1), [colors.white, colors.HexColor('#F8F9FA')])
        ]))

        story.append(timeline_table)

        return story

    def _create_evidence_verification(self) -> List:
        """Create the evidence hash verification section."""
        story = []

        heading = Paragraph(
            "5. EVIDENCE HASH VERIFICATION",
            self.styles['CustomHeading']
        )
        story.append(heading)

        story.append(Paragraph(
            "The following hash values ensure the integrity of analyzed evidence:",
            self.styles['CustomNormal']
        ))
        story.append(Spacer(1, 0.25 * inch))

        # Hash information table
        hash_data = [
            ['Evidence Type', 'Hash Value (SHA-256)'],
            ['Log File', self.log_file.file_hash],
            ['Report Generated:', datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')],
        ]

        hash_table = Table(hash_data, colWidths=[2 * inch, 4 * inch])
        hash_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#BDC3C7')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#ECF0F1')),
        ]))

        story.append(hash_table)
        story.append(Spacer(1, 0.25 * inch))

        story.append(Paragraph(
            "<b>Verification Instructions:</b><br/>"
            "To verify the integrity of the original log file, compute its SHA-256 hash "
            "and compare with the value shown above. Any discrepancy indicates the file "
            "may have been altered.",
            self.styles['CustomNormal']
        ))

        return story

    def _create_recommendations(self) -> List:
        """Create the recommendations section."""
        story = []

        heading = Paragraph(
            "6. RECOMMENDATIONS",
            self.styles['CustomHeading']
        )
        story.append(heading)

        recommendations = self.get_recommendations()

        for idx, rec in enumerate(recommendations, 1):
            rec_para = Paragraph(f"{idx}. {rec}", self.styles['CustomNormal'])
            story.append(rec_para)
            story.append(Spacer(1, 0.1 * inch))

        return story

    def _create_appendix(self) -> List:
        """Create the appendix section."""
        story = []

        heading = Paragraph(
            "7. APPENDIX",
            self.styles['CustomHeading']
        )
        story.append(heading)

        # Report methodology
        story.append(Paragraph("<b>A. Report Methodology</b>", self.styles['CustomSubheading']))
        methodology = """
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
"""
        story.append(Paragraph(methodology, self.styles['CustomNormal']))
        story.append(Spacer(1, 0.25 * inch))

        # NIST SP 800-61 compliance
        story.append(Paragraph("<b>B. NIST SP 800-61 Compliance</b>", self.styles['CustomSubheading']))
        compliance = """
This report follows the structure recommended by NIST Special Publication 800-61
(Computer Security Incident Handling Guide), providing:
- Executive Summary for management
- Detailed technical analysis
- Timeline reconstruction
- Evidence verification
- Actionable recommendations
"""
        story.append(Paragraph(compliance, self.styles['CustomNormal']))
        story.append(Spacer(1, 0.25 * inch))

        # Data sanitization notice
        if self.is_sanitized:
            story.append(Paragraph("<b>C. Data Sanitization</b>", self.styles['CustomSubheading']))
            sanitization = """
This report has been sanitized in accordance with PDPA 2010 requirements.
Personally Identifiable Information (PII) has been redacted including:
- Email addresses (partially masked)
- Phone numbers (partially masked)
- IC numbers (fully masked)
- IP addresses (partially masked)
"""
            story.append(Paragraph(sanitization, self.styles['CustomNormal']))

        return story

    def _add_page_header_footer(self, canvas, doc):
        """Add header and footer to each page."""
        # Save canvas state
        canvas.saveState()

        # Header
        header = "ADFRS - Forensic Analysis Report"
        canvas.setFont('Helvetica', 9)
        canvas.drawString(inch, A4[1] - 0.5 * inch, header)

        # Footer
        footer = f"Page {doc.page} | Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Confidential"
        canvas.setFont('Helvetica', 8)
        canvas.setTextColor(colors.HexColor('#95A5A6'))
        canvas.drawCentredString(A4[0] / 2, 0.5 * inch, footer)

        # Restore canvas state
        canvas.restoreState()
