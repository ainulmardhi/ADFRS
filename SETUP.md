# ADFRS - Automated Digital Forensic Reporting System

## Setup Instructions

### Prerequisites

1. **Python 3.8+**
2. **MySQL Server** (running with root user, empty password)
3. **pip** (Python package manager)

### Database Setup

1. Start MySQL server
2. Create the database:

```sql
CREATE DATABASE adfrs_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

### Application Setup

1. **Install dependencies:**

```bash
pip install -r requirements.txt
```

2. **Initialize the database:**

```bash
python -c "from app import init_app; app = init_app(); print('Database initialized')"
```

Or run:

```bash
python wsgi.py
```

The database tables will be created automatically on first run.

3. **Run the application:**

```bash
python wsgi.py
```

The application will start on `http://localhost:5000`

### First Time Usage

1. **Register a user account:**
   - Navigate to `http://localhost:5000/users/register`
   - Create a new account

2. **Upload your first log file:**
   - Navigate to the Dashboard
   - Click "Upload Log"
   - Select a log file (CSV, JSON, TXT, or LOG format)

3. **View detected incidents:**
   - After upload, the log will be automatically processed
   - View detected incidents on the dashboard or logs page

4. **Generate reports:**
   - Go to a log file detail page
   - Click "Generate Report"
   - Choose report type (Full, Management, Technical)
   - Select format (PDF or DOCX)
   - Choose whether to sanitize PII data

### Demo Log Files

Demo log files with security incidents are available in the `/demo_logs/` directory:

- `security_incidents.csv` - CSV format with various security incidents
- `security_incidents.json` - JSON format log
- `security_incidents.log` - Plain text syslog format

These files contain simulated security incidents including:
- Brute force attacks
- Privilege escalation
- Data exfiltration
- Off-hours access
- Account anomalies

Upload any of these files to see the incident detection in action.

### Features

- **Log Upload:** Drag-and-drop or browse to upload CSV, JSON, TXT, or LOG files
- **Automatic Parsing:** Supports multiple log formats with auto-detection
- **Incident Detection:** Rule-based detection for common security patterns
- **Severity Classification:** Incidents classified as High, Medium, or Low severity
- **Report Generation:** NIST SP 800-61 compliant forensic reports
- **PII Sanitization:** PDPA 2010 compliant data redaction
- **Dashboard:** Real-time statistics and visualization

### Troubleshooting

**MySQL Connection Error:**
- Ensure MySQL is running: `sudo service mysql start` (Linux) or use MySQL Workbench
- Verify root user has no password or update the connection string in `app/config.py`

**Import Errors:**
- Make sure all dependencies are installed: `pip install -r requirements.txt`

**File Upload Issues:**
- Check file size limit (max 16MB) in `app/config.py`
- Verify uploads directory exists: `app/uploads/`
- Verify reports directory exists: `app/reports/`

### Database Connection String

The default MySQL connection string is:

```
mysql+pymysql://root:@localhost/adfrs_db
```

To modify:
1. Edit `app/config.py`
2. Update `SQLALCHEMY_DATABASE_URI` with your MySQL credentials
3. Format: `mysql+pymysql://username:password@host/database`

### Development

- **Framework:** Flask with SQLAlchemy ORM
- **Frontend:** Bootstrap 5 with Chart.js
- **Report Generation:** ReportLab (PDF), python-docx (DOCX)
- **File Processing:** pandas, python-magic

### File Structure

```
ADFRS/
├── app/
│   ├── models/           # Database models
│   ├── controllers/      # Business logic
│   ├── routes/          # URL routing
│   ├── services/        # Processing services
│   │   ├── parsers/     # Log file parsers
│   │   └── report_generators/
│   └── views/          # HTML templates
├── demo_logs/          # Demo log files
├── uploads/            # User uploaded logs (auto-created)
├── reports/            # Generated reports (auto-created)
└── requirements.txt    # Python dependencies
```

### Security Notes

This is a demo/development environment. For production:
- Change secret keys in `app/config.py`
- Use strong database passwords
- Enable HTTPS
- Implement rate limiting
- Add input validation
- Use environment variables for sensitive config
