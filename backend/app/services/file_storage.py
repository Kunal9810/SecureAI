"""
Local file storage for scan source files.
Persists scanned file content to uploads/{scan_id}/ so the file viewer
can serve them after temp dirs are cleaned up.
"""

import os
from pathlib import Path
from typing import Optional
from app.core.logging import get_logger

logger = get_logger("file_storage")

# Base directory for persisted uploads (relative to backend/)
UPLOADS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "uploads")


def get_upload_dir(scan_id: str) -> str:
    """Return the uploads directory for a given scan."""
    return os.path.join(UPLOADS_DIR, str(scan_id))


def save_scan_file(scan_id: str, file_path: str, content: str) -> str:
    """Save a file's content to uploads/{scan_id}/{file_path}.

    Returns the full path where the file was saved.
    """
    # Normalize and prevent traversal
    normalized = file_path.replace("\\", "/").lstrip("/")
    parts = normalized.split("/")
    if ".." in parts:
        logger.warning("path_traversal_blocked", file_path=file_path)
        return ""

    full_path = os.path.join(get_upload_dir(scan_id), normalized)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)

    with open(full_path, "w", encoding="utf-8", errors="ignore") as f:
        f.write(content)

    logger.debug("file_saved", path=full_path, scan_id=scan_id)
    return full_path


def save_scan_files_bulk(scan_id: str, files) -> int:
    """Save all IngestedFile objects to disk. Returns count saved."""
    count = 0
    for f in files:
        if f.content and f.path:
            try:
                save_scan_file(scan_id, f.path, f.content)
                count += 1
            except Exception as e:
                logger.error("file_save_failed", path=f.path, error=str(e))
    if count:
        logger.info("scan_files_saved", scan_id=scan_id, count=count)
    return count


def read_scan_file(scan_id: str, file_path: str) -> Optional[str]:
    """Read a file from uploads/{scan_id}/{file_path}.

    Returns file content as string, or None if not found.
    """
    normalized = file_path.replace("\\", "/").lstrip("/")
    parts = normalized.split("/")
    if ".." in parts:
        logger.warning("path_traversal_blocked_read", file_path=file_path)
        return None

    full_path = os.path.join(get_upload_dir(scan_id), normalized)

    # Ensure resolved path stays under uploads dir
    real_path = os.path.realpath(full_path)
    real_uploads = os.path.realpath(UPLOADS_DIR)
    if not real_path.startswith(real_uploads):
        logger.warning("path_traversal_blocked_resolve", file_path=file_path, resolved=real_path)
        return None

    if not os.path.isfile(full_path):
        logger.debug("file_not_found", path=full_path, scan_id=scan_id)
        return None

    try:
        with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        logger.debug("file_fetched", path=full_path, scan_id=scan_id)
        return content
    except Exception as e:
        logger.error("file_read_failed", path=full_path, error=str(e))
        return None
