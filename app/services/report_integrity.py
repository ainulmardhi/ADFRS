"""
Report Integrity Service - ADFRS
Handles hash calculation and verification for report integrity.
"""

import hashlib
import os
from typing import Optional, Dict, Any


class ReportIntegrity:
    """
    Provides integrity checking for generated reports.

    Uses SHA-256 hashing to ensure reports haven't been tampered with
    and maintain forensic chain of custody.
    """

    @staticmethod
    def calculate_hash(file_path: str, algorithm: str = 'sha256') -> Optional[str]:
        """
        Calculate hash of a file.

        Args:
            file_path: Path to the file
            algorithm: Hash algorithm to use (default: sha256)

        Returns:
            Hexadecimal hash string or None if error occurs
        """
        if not os.path.exists(file_path):
            return None

        try:
            # Get the appropriate hash function
            if algorithm.lower() == 'sha256':
                hash_func = hashlib.sha256()
            elif algorithm.lower() == 'sha512':
                hash_func = hashlib.sha512()
            elif algorithm.lower() == 'md5':
                hash_func = hashlib.md5()
            elif algorithm.lower() == 'sha1':
                hash_func = hashlib.sha1()
            else:
                raise ValueError(f"Unsupported hash algorithm: {algorithm}")

            # Read file in chunks and update hash
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    hash_func.update(chunk)

            return hash_func.hexdigest()

        except Exception:
            return None

    @staticmethod
    def calculate_hash_from_content(content: bytes, algorithm: str = 'sha256') -> str:
        """
        Calculate hash of content bytes.

        Args:
            content: Content to hash
            algorithm: Hash algorithm to use (default: sha256)

        Returns:
            Hexadecimal hash string
        """
        if algorithm.lower() == 'sha256':
            hash_func = hashlib.sha256(content)
        elif algorithm.lower() == 'sha512':
            hash_func = hashlib.sha512(content)
        elif algorithm.lower() == 'md5':
            hash_func = hashlib.md5(content)
        elif algorithm.lower() == 'sha1':
            hash_func = hashlib.sha1(content)
        else:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")

        return hash_func.hexdigest()

    @staticmethod
    def verify_hash(file_path: str, expected_hash: str, algorithm: str = 'sha256') -> bool:
        """
        Verify a file's hash matches the expected value.

        Args:
            file_path: Path to the file
            expected_hash: Expected hash value
            algorithm: Hash algorithm used (default: sha256)

        Returns:
            True if hashes match, False otherwise
        """
        calculated_hash = ReportIntegrity.calculate_hash(file_path, algorithm)

        if calculated_hash is None:
            return False

        return calculated_hash.lower() == expected_hash.lower()

    @staticmethod
    def generate_checksum(data: Dict[str, Any], algorithm: str = 'sha256') -> str:
        """
        Generate a checksum from a dictionary of data.

        Useful for creating a fingerprint of report metadata.

        Args:
            data: Dictionary to generate checksum from
            algorithm: Hash algorithm to use (default: sha256)

        Returns:
            Hexadecimal checksum string
        """
        import json

        # Sort keys for consistent hashing
        sorted_data = json.dumps(data, sort_keys=True)
        return ReportIntegrity.calculate_hash_from_content(
            sorted_data.encode('utf-8'),
            algorithm
        )

    @staticmethod
    def generate_integrity_report(report_path: str, metadata: Dict[str, Any]) -> Dict[str, str]:
        """
        Generate a comprehensive integrity report for a file.

        Includes file hash, size, and metadata checksum.

        Args:
            report_path: Path to the report file
            metadata: Report metadata dictionary

        Returns:
            Dictionary with integrity information
        """
        file_hash = ReportIntegrity.calculate_hash(report_path)
        metadata_hash = ReportIntegrity.generate_checksum(metadata)

        file_size = 0
        if os.path.exists(report_path):
            file_size = os.path.getsize(report_path)

        return {
            'file_hash': file_hash or 'N/A',
            'metadata_hash': metadata_hash,
            'file_size': file_size,
            'algorithm': 'SHA-256'
        }

    @staticmethod
    def verify_integrity(report_path: str, expected_hash: str,
                        metadata: Optional[Dict[str, Any]] = None,
                        expected_metadata_hash: Optional[str] = None) -> Dict[str, bool]:
        """
        Verify the integrity of a report file.

        Args:
            report_path: Path to the report file
            expected_hash: Expected file hash
            metadata: Optional metadata to verify
            expected_metadata_hash: Optional expected metadata hash

        Returns:
            Dictionary with verification results
        """
        results = {
            'file_valid': False,
            'metadata_valid': True,
            'overall_valid': False
        }

        # Verify file hash
        results['file_valid'] = ReportIntegrity.verify_hash(report_path, expected_hash)

        # Verify metadata hash if provided
        if metadata and expected_metadata_hash:
            calculated_metadata_hash = ReportIntegrity.generate_checksum(metadata)
            results['metadata_valid'] = calculated_metadata_hash.lower() == expected_metadata_hash.lower()

        # Overall validity
        results['overall_valid'] = results['file_valid'] and results['metadata_valid']

        return results

    @staticmethod
    def create_hash_verification_string(file_path: str, algorithm: str = 'sha256') -> str:
        """
        Create a formatted hash verification string for display.

        Args:
            file_path: Path to the file
            algorithm: Hash algorithm used

        Returns:
            Formatted hash verification string
        """
        file_hash = ReportIntegrity.calculate_hash(file_path, algorithm)
        filename = os.path.basename(file_path)

        if file_hash is None:
            return f"Hash verification failed for: {filename}"

        lines = [
            f"File: {filename}",
            f"Algorithm: {algorithm.upper()}",
            f"Hash: {file_hash}",
            f"Verification: {filename}.*\n  SHA256={file_hash}"
        ]

        return '\n'.join(lines)
