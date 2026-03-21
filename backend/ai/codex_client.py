"""Codex CLI client — executes OpenAI Codex locally via subprocess.

No API keys required. Codex runs in the user's terminal environment.
Auto-installs codex if the CLI is not found.
"""

import json
import logging
import shutil
import subprocess
import sys
from typing import Optional

logger = logging.getLogger("ai.codex_client")

# ── Installation ─────────────────────────────────────────────────────

def _codex_binary() -> Optional[str]:
    """Return the path to the codex CLI binary, or None if not found."""
    return shutil.which("codex")


def ensure_codex_installed() -> bool:
    """Ensure the Codex CLI is available. Install if missing.

    Returns True if codex is ready, False on failure.
    """
    if _codex_binary():
        return True

    # Visible message — user should see why we are pausing
    print("  [AI] Codex CLI not found — installing via npm ...", flush=True)
    npm = shutil.which("npm")
    if npm:
        try:
            subprocess.run(
                [npm, "install", "-g", "@openai/codex"],
                check=True,
                timeout=120,
            )
            if _codex_binary():
                print("  [AI] Codex CLI installed successfully ✓", flush=True)
                return True
        except subprocess.SubprocessError as exc:
            logger.debug("npm install failed: %s", exc)

    # Fallback: try npx availability (user can still run via npx)
    if shutil.which("npx"):
        print("  [AI] Using npx to run Codex", flush=True)
        return True

    print(
        "  [AI] ERROR: Could not install Codex CLI.\n"
        "  [AI] Please install manually: npm install -g @openai/codex\n"
        "  [AI] Or install Node.js first: https://nodejs.org",
        flush=True,
    )
    return False


# ── Execution ────────────────────────────────────────────────────────

_CODEX_TIMEOUT = 60  # seconds per invocation


def _build_codex_command(prompt: str) -> list:
    """Build the subprocess command list for a codex invocation."""
    binary = _codex_binary()
    if binary:
        return [binary, "-q", "--prompt", prompt]
    # Fallback to npx
    return ["npx", "-y", "@openai/codex", "-q", "--prompt", prompt]


def ask_codex(prompt: str) -> Optional[str]:
    """Send a prompt to the local Codex CLI and return the response text.

    Returns None on any failure (timeout, parse error, missing binary).
    """
    if not ensure_codex_installed():
        return None

    cmd = _build_codex_command(prompt)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_CODEX_TIMEOUT,
        )
        if result.returncode != 0:
            logger.warning(
                "Codex exited with code %d: %s",
                result.returncode,
                result.stderr[:200] if result.stderr else "(no stderr)",
            )
            return None

        output = result.stdout.strip()
        if not output:
            logger.warning("Codex returned empty output")
            return None

        return output

    except subprocess.TimeoutExpired:
        logger.warning("Codex timed out after %ds", _CODEX_TIMEOUT)
        return None
    except FileNotFoundError:
        logger.error("Codex binary not found at execution time")
        return None
    except subprocess.SubprocessError as exc:
        logger.error("Codex subprocess error: %s", exc)
        return None


def ask_codex_json(prompt: str) -> Optional[dict]:
    """Send a prompt and parse the response as JSON.

    Returns None if Codex fails or the response is not valid JSON.
    """
    raw = ask_codex(prompt)
    if raw is None:
        return None

    # Try direct parse
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        pass

    # Try to extract JSON object from surrounding text
    import re
    match = re.search(r"\{.*\}", raw, re.DOTALL)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass

    logger.warning("Could not parse Codex response as JSON")
    return None
