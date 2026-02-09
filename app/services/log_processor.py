"""
Log Processor Service - ADFRS
Handles log file upload, validation, and storage operations.
"""

import os
import hashlib
import uuid
from werkzeug.utils import secure_filename
from werkzeug.datastructures import FileStorage
from flask import current_app
from typing import Tuple, Optional
import magic


def get_file_extension(filename: str) -> str:
    """
    Get the file extension from a filename.

    Args:
        filename: The filename to extract extension from

    Returns:
        Lowercase file extension without dot
    """
    return filename.rsplit('.', 1)[1].lower() if '.' in filename else ''


def allowed_file(filename: str) -> bool:
    """
    Check if a file has an allowed extension.

    Args:
        filename: The filename to check

    Returns:
        True if file extension is allowed, False otherwise
    """
    return get_file_extension(filename) in current_app.config.get('ALLOWED_LOG_EXTENSIONS', {'csv', 'json', 'txt', 'log'})


def validate_file_format(file: FileStorage) -> Tuple[bool, Optional[str]]:
    """
    Validate that an uploaded file is in an acceptable format.

    Checks both file extension and actual file content using magic bytes.

    Args:
        file: The uploaded file object

    Returns:
        Tuple of (is_valid, error_message)
    """
    if not file:
        return False, "No file provided"

    if file.filename == '':
        return False, "No file selected"

    if not allowed_file(file.filename):
        return False, f"Invalid file type. Allowed types: {', '.join(current_app.config.get('ALLOWED_LOG_EXTENSIONS', []))}"

    # Read the file content to check actual file type
    try:
        file.seek(0)
        content = file.read(2048)
        file.seek(0)  # Reset file pointer

        mime = magic.from_buffer(content, mime=True)

        # Validate based on extension
        ext = get_file_extension(file.filename)

        if ext == 'csv':
            # CSV can be text/plain or various CSV MIME types
            if mime not in ['text/plain', 'text/csv', 'application/csv', 'inode/x-empty']:
                return False, f"File content does not appear to be a valid CSV file (detected: {mime})"

        elif ext == 'json':
            if mime not in ['application/json', 'text/plain', 'inode/x-empty']:
                return False, f"File content does not appear to be a valid JSON file (detected: {mime})"

        elif ext in ['txt', 'log']:
            if mime not in ['text/plain', 'inode/x-empty']:
                return False, f"File content does not appear to be a valid text file (detected: {mime})"

    except Exception as e:
        return False, f"Error reading file: {str(e)}"

    return True, None


def calculate_file_hash(file_path: str) -> str:
    """
    Calculate SHA-256 hash of a file.

    Args:
        file_path: Path to the file

    Returns:
        Hexadecimal SHA-256 hash string
    """
    sha256_hash = hashlib.sha256()

    with open(file_path, 'rb') as f:
        # Read and update hash string value in blocks of 4K
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)

    return sha256_hash.hexdigest()


def save_uploaded_file(file: FileStorage, user_id: int) -> Tuple[bool, Optional[str], Optional[str], Optional[int]]:
    """
    Save an uploaded file to the uploads directory.

    Generates a unique filename to prevent collisions and maintains
    the original filename for display purposes.

    Args:
        file: The uploaded file object
        user_id: ID of the user uploading the file

    Returns:
        Tuple of (success, filename, file_path, file_size)
    """
    try:
        # Get the original filename
        original_filename = secure_filename(file.filename)

        # Generate unique filename using UUID
        file_extension = get_file_extension(original_filename)
        unique_filename = f"{uuid.uuid4().hex}.{file_extension}"

        # Create upload directory if it doesn't exist
        upload_folder = current_app.config.get('UPLOAD_FOLDER', 'uploads')
        os.makedirs(upload_folder, exist_ok=True)

        # Save the file
        file_path = os.path.join(upload_folder, unique_filename)
        file.save(file_path)

        # Get file size
        file_size = os.path.getsize(file_path)

        return True, unique_filename, file_path, file_size

    except Exception as e:
        return False, None, None, None


def process_uploaded_file(file: FileStorage, user_id: int) -> Tuple[bool, Optional[dict], Optional[str]]:
    """
    Complete workflow for processing an uploaded file.

    Validates, saves, and hashes an uploaded file.

    Args:
        file: The uploaded file object
        user_id: ID of the user uploading the file

    Returns:
        Tuple of (success, file_info, error_message)
        file_info contains: filename, original_filename, file_path, file_hash, file_size
    """
    # Validate file format
    is_valid, error_msg = validate_file_format(file)
    if not is_valid:
        return False, None, error_msg

    # Save the file
    success, filename, file_path, file_size = save_uploaded_file(file, user_id)
    if not success:
        return False, None, "Failed to save file"

    # Calculate file hash
    try:
        file_hash = calculate_file_hash(file_path)
    except Exception as e:
        # Clean up saved file if hashing fails
        if os.path.exists(file_path):
            os.remove(file_path)
        return False, None, f"Failed to calculate file hash: {str(e)}"

    file_info = {
        'filename': filename,
        'original_filename': secure_filename(file.filename),
        'file_path': file_path,
        'file_hash': file_hash,
        'file_size': file_size
    }

    return True, file_info, None


def delete_file(file_path: str) -> bool:
    """
    Delete a file from the filesystem.

    Args:
        file_path: Path to the file to delete

    Returns:
        True if file was deleted, False otherwise
    """
    try:
        if os.path.exists(file_path):
            os.remove(file_path)
            return True
        return False
    except Exception:
        return False
