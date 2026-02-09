# Statement for enabling the development environment
DEBUG = True

# Define the application directory
import os
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
PARENT_DIR = os.path.dirname(BASE_DIR)

# Define the database - MySQL for ADFRS
SQLALCHEMY_TRACK_MODIFICATIONS = False
SQLALCHEMY_DATABASE_URI = 'mysql+pymysql://root:@localhost/adfrs_db'
DATABASE_CONNECT_OPTIONS = {}

# Application threads. A common general assumption is
# using 2 per available processor cores - to handle
# incoming requests using one and performing background
# operations using the other.
THREADS_PER_PAGE = 2

# Enable protection agains *Cross-site Request Forgery (CSRF)*
CSRF_ENABLED = True

# Use a secure, unique and absolutely secret key for
# signing the data.
CSRF_SESSION_KEY = "secret"

# Secret key for signing cookies
SECRET_KEY = "secret"

# ADFRS Configuration
# Upload folder for log files
UPLOAD_FOLDER = os.path.join(PARENT_DIR, 'uploads')
# Generated reports folder
REPORTS_FOLDER = os.path.join(PARENT_DIR, 'reports')
# Maximum file upload size (16MB)
MAX_CONTENT_LENGTH = 16 * 1024 * 1024
# Allowed file extensions for log uploads
ALLOWED_LOG_EXTENSIONS = {'csv', 'json', 'txt', 'log'}

# Ensure directories exist
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORTS_FOLDER, exist_ok=True)