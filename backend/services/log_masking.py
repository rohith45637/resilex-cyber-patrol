"""Application log privacy filter masking phone numbers, bank accounts, emails, and secrets."""

from __future__ import annotations

import logging
import re

from services.audit import mask_sensitive

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_INLINE_SECRET_RE = re.compile(
    r"((?:password|passwd|secret_key|secret|token|auth_key)\s*[=:]\s*)([^\s,;'\"]+)",
    re.IGNORECASE,
)


def mask_log_text(text: str) -> str:
    """Mask sensitive PII, account numbers, emails, and bearer/secret tokens in log lines."""
    masked = str(mask_sensitive(text))
    masked = _BEARER_RE.sub(r"\1[REDACTED]", masked)
    masked = _INLINE_SECRET_RE.sub(r"\1[REDACTED]", masked)
    return masked


class SensitiveLogFilter(logging.Filter):
    """Logging filter that scrubs PII and secrets before log records are emitted."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            scrubbed = mask_log_text(rendered)
            if scrubbed != rendered:
                record.msg = scrubbed
                record.args = ()
        except Exception:
            # Never break logging if message formatting fails
            pass
        return True


def install_log_masking() -> None:
    """Attach SensitiveLogFilter once to the root logger and standard uvicorn/app loggers."""
    flt = SensitiveLogFilter()
    for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access", "httpx", "fastapi"):
        target = logging.getLogger(name)
        if not any(isinstance(existing, SensitiveLogFilter) for existing in target.filters):
            target.addFilter(flt)
