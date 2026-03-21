"""
Simplified Synchronous GitHub Scan Endpoint — Demo/Hackathon Ready.

Flow: User → Clone (subprocess) → Scan (engine) → Return Results
No background workers, no queues, no async cloning.
"""

import os
import shutil
import subprocess
import time
import uuid
from typing import List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.services.ingestion import (
    IngestedFile,
    _should_ignore,
    _is_code_file,
    _is_binary_file,
    _validate_file,
)
from engine import scan_files
from app.scanner.aggregator import aggregate_findings
from app.scanner.risk_engine import assess_risk
from app.core.logging import get_logger

logger = get_logger("github_scan")

router = APIRouter(prefix="/scan", tags=["GitHub Scan (Sync)"])

# Base directory for cloned repos
REPOS_BASE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "repos")

# Limits
MAX_FILES = 5000
MAX_FILE_SIZE_BYTES = 1_048_576  # 1 MB per file

# Allowed GitHub URL patterns
ALLOWED_HOSTS = {"github.com"}

IGNORED_DIRS = {
    "node_modules", "dist", "build", ".next", "__pycache__", ".git",
    ".svn", "vendor", "venv", ".venv", "env", ".mypy_cache", ".pytest_cache",
    "coverage", ".nyc_output", ".cache", "target", "bin", "obj",
    ".gradle", ".cargo", "bower_components", ".terraform", ".tox",
    ".eggs", ".bundle", "packages", "out",
}


# ── Request / Response Models ────────────────────────────────

class GitHubScanRequest(BaseModel):
    repo_url: str = Field(..., description="Full GitHub repo URL, e.g. https://github.com/user/repo")
    branch: Optional[str] = Field(None, description="Branch to clone (default: repo default branch)")


class VulnItem(BaseModel):
    rule_id: str
    vulnerability_type: str
    severity: str
    confidence: float
    line: int
    file_name: str
    description: str
    category: str
    owasp: str


class GitHubScanResponse(BaseModel):
    status: str
    scan_id: str
    repo: str
    branch: Optional[str]
    total_files: int
    total_vulnerabilities: int
    security_score: float
    grade: str
    severity_counts: dict
    duration: float
    vulnerabilities: List[VulnItem]


# ── Helpers ──────────────────────────────────────────────────

def _validate_repo_url(url: str) -> str:
    """Validate and sanitize the GitHub repo URL."""
    parsed = urlparse(url)
    if parsed.scheme not in ("https",):
        raise HTTPException(status_code=400, detail="Only HTTPS GitHub URLs are allowed")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise HTTPException(status_code=400, detail="Only github.com repositories are supported")
    # Path must be /owner/repo or /owner/repo.git
    path_parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(path_parts) < 2:
        raise HTTPException(status_code=400, detail="Invalid repo URL: must be https://github.com/owner/repo")

    owner = path_parts[0]
    repo = path_parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]

    # Rebuild a clean URL — no credentials, no query params
    clean_url = f"https://github.com/{owner}/{repo}.git"
    return clean_url


def _get_repo_name(url: str) -> str:
    """Extract owner/repo from a GitHub URL."""
    parsed = urlparse(url)
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    repo = parts[1] if len(parts) >= 2 else "unknown"
    if repo.endswith(".git"):
        repo = repo[:-4]
    return f"{parts[0]}/{repo}" if len(parts) >= 2 else repo


def _walk_and_ingest(root_dir: str) -> List[IngestedFile]:
    """Walk cloned repo directory and ingest code files."""
    files: List[IngestedFile] = []
    real_root = os.path.realpath(root_dir)

    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        # Remove ignored directories in-place
        dirnames[:] = [
            d for d in dirnames
            if d not in IGNORED_DIRS and not os.path.islink(os.path.join(dirpath, d))
        ]

        for fname in filenames:
            if len(files) >= MAX_FILES:
                logger.warning("File limit reached: %d", MAX_FILES)
                return files

            fpath = os.path.join(dirpath, fname)

            # Skip symlinks
            if os.path.islink(fpath):
                continue

            # Path traversal protection
            real_path = os.path.realpath(fpath)
            if not real_path.startswith(real_root):
                continue

            rel_path = os.path.relpath(fpath, root_dir)

            if _should_ignore(rel_path):
                continue
            if not _is_code_file(rel_path):
                continue

            try:
                file_size = os.path.getsize(fpath)
                if file_size > MAX_FILE_SIZE_BYTES:
                    continue
                if file_size == 0:
                    continue

                with open(fpath, "rb") as f:
                    raw = f.read()

                if _is_binary_file(raw):
                    continue

                content = raw.decode("utf-8", errors="ignore")
                ext = os.path.splitext(fname)[1].lower()

                files.append(IngestedFile(
                    filename=os.path.basename(fname),
                    path=rel_path,
                    extension=ext,
                    content=content,
                    size=file_size,
                    errors=_validate_file(content, fname),
                ))
            except Exception as e:
                logger.warning("Failed to read file %s: %s", rel_path, str(e))

    return files


# ── Endpoint ─────────────────────────────────────────────────

@router.post("/github", response_model=GitHubScanResponse)
def scan_github_repo(body: GitHubScanRequest):
    """
    Synchronous GitHub repo scan.

    1. Validates repo URL
    2. Clones repo (shallow, subprocess.run)
    3. Walks and ingests code files
    4. Runs scan engine
    5. Returns results immediately
    """
    start_time = time.time()
    scan_id = uuid.uuid4().hex[:12]

    # 1. Validate URL
    clean_url = _validate_repo_url(body.repo_url)
    repo_name = _get_repo_name(body.repo_url)
    logger.info("Scan %s: repo=%s, branch=%s", scan_id, repo_name, body.branch)

    # 2. Prepare local path
    repos_base = os.path.abspath(REPOS_BASE_DIR)
    os.makedirs(repos_base, exist_ok=True)
    local_path = os.path.join(repos_base, scan_id)

    # 3. Clean old data if folder exists
    if os.path.exists(local_path):
        logger.info("Scan %s: Cleaning existing folder %s", scan_id, local_path)
        shutil.rmtree(local_path, ignore_errors=True)

    # 4. Clone repo synchronously
    logger.info("Scan %s: Cloning started — %s", scan_id, repo_name)
    clone_cmd = ["git", "clone", "--depth=1"]
    if body.branch:
        clone_cmd.extend(["--branch", body.branch])
    clone_cmd.extend([clean_url, local_path])

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"

    try:
        result = subprocess.run(
            clone_cmd,
            check=True,
            timeout=60,
            capture_output=True,
            text=True,
            env=env,
        )
        logger.info("Scan %s: Cloning completed", scan_id)
    except subprocess.TimeoutExpired:
        shutil.rmtree(local_path, ignore_errors=True)
        logger.error("Scan %s: Clone timed out after 60s", scan_id)
        raise HTTPException(status_code=504, detail="Repository clone timed out (60s limit)")
    except subprocess.CalledProcessError as e:
        shutil.rmtree(local_path, ignore_errors=True)
        # Sanitize error — never leak file paths or tokens
        stderr_safe = (e.stderr or "")[:200]
        logger.error("Scan %s: Clone failed — %s", scan_id, stderr_safe)
        raise HTTPException(status_code=400, detail=f"Failed to clone repository: {stderr_safe}")

    # 5. Remove .git directory to save space
    git_dir = os.path.join(local_path, ".git")
    if os.path.isdir(git_dir):
        shutil.rmtree(git_dir, ignore_errors=True)

    # 6. Walk and ingest files
    logger.info("Scan %s: Scanning started — loading files from %s", scan_id, local_path)
    ingested_files = _walk_and_ingest(local_path)

    if not ingested_files:
        shutil.rmtree(local_path, ignore_errors=True)
        raise HTTPException(status_code=400, detail="No scannable code files found in repository")

    logger.info("Scan %s: Loaded %d files for scanning", scan_id, len(ingested_files))

    # 7. Run scan engine (existing logic — no changes)
    rule_findings = scan_files(ingested_files)

    # 8. Aggregate and assess risk
    aggregated = aggregate_findings(rule_findings)
    risk = assess_risk(aggregated, len(ingested_files))

    duration = round(time.time() - start_time, 2)
    logger.info(
        "Scan %s: Scanning completed — %d vulnerabilities, score=%s, grade=%s, duration=%.2fs",
        scan_id, len(aggregated), risk["security_score"], risk["grade"], duration,
    )

    # 9. Build response
    vulnerabilities = [
        VulnItem(
            rule_id=f.rule_id,
            vulnerability_type=f.vulnerability_type,
            severity=f.severity,
            confidence=f.confidence,
            line=f.line,
            file_name=f.file_name,
            description=f.description,
            category=f.category,
            owasp=f.owasp,
        )
        for f in aggregated
    ]

    return GitHubScanResponse(
        status="completed",
        scan_id=scan_id,
        repo=repo_name,
        branch=body.branch,
        total_files=len(ingested_files),
        total_vulnerabilities=len(aggregated),
        security_score=risk["security_score"],
        grade=risk["grade"],
        severity_counts=risk["severity_distribution"],
        duration=duration,
        vulnerabilities=vulnerabilities,
    )
