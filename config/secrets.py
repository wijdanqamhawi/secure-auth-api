"""Helpers for safe local secrets and mandatory signing-key validation."""
import os
import re
import secrets
import tempfile
from pathlib import Path

from dotenv import dotenv_values

SECRET_NAMES = ("DJANGO_SECRET_KEY", "JWT_SIGNING_KEY")
_PLACEHOLDER_MARKERS = (
    "replace-with", "your-secret", "your_secret", "change-me", "changeme",
    "placeholder", "example-secret", "secret-key-here", "insecure",
)


def is_placeholder_secret(value):
    if not isinstance(value, str) or len(value.strip()) < 32:
        return True
    normalized = value.strip().lower()
    return any(marker in normalized for marker in _PLACEHOLDER_MARKERS)


def require_secret(name, value):
    if is_placeholder_secret(value):
        raise RuntimeError(f"{name} must be set to a non-placeholder secret of at least 32 characters")
    return value


def _set_env_line(contents, name, value):
    pattern = re.compile(rf"(?m)^\s*{re.escape(name)}\s*=.*$")
    assignment = f"{name}={value}"
    if pattern.search(contents):
        return pattern.sub(assignment, contents)
    separator = "" if not contents or contents.endswith("\n") else "\n"
    return f"{contents}{separator}{assignment}\n"


def ensure_local_secret_file(env_path):
    """Create or repair local signing keys without displaying or returning them."""
    env_path = Path(env_path)
    contents = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
    values = dotenv_values(env_path) if env_path.exists() else {}
    replacements = {}

    for name in SECRET_NAMES:
        # Process-level placeholders cannot be repaired in a file because the
        # environment takes precedence over dotenv; fail closed in that case.
        process_value = os.environ.get(name)
        if process_value is not None and is_placeholder_secret(process_value):
            raise RuntimeError(f"{name} must not contain a placeholder or weak secret")
        file_value = values.get(name)
        if is_placeholder_secret(file_value):
            replacements[name] = secrets.token_urlsafe(48)

    effective = {name: os.environ.get(name, values.get(name)) for name in SECRET_NAMES}
    effective.update(replacements)
    if effective[SECRET_NAMES[0]] and effective[SECRET_NAMES[0]] == effective[SECRET_NAMES[1]]:
        replacements[SECRET_NAMES[1]] = secrets.token_urlsafe(48)

    if replacements:
        for name, value in replacements.items():
            contents = _set_env_line(contents, name, value)
        env_path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(prefix=".env-", suffix=".tmp", dir=env_path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as temporary_file:
                temporary_file.write(contents)
            try:
                os.chmod(temporary_name, 0o600)
            except OSError:
                pass
            os.replace(temporary_name, env_path)
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)

