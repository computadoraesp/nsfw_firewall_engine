"""Secure logging wrapper with automatic PII masking.

Applies PII masking to all log messages automatically.
"""

import logging
from typing import Any
from app.core.pii_masking import mask_pii


class SecureLogAdapter(logging.LoggerAdapter):
    """Logger adapter that automatically masks PII in log messages."""

    def process(self, msg: Any, kwargs: Any) -> tuple[Any, Any]:
        """Process log message to mask PII."""
        if isinstance(msg, str):
            msg = mask_pii(msg)
        return msg, kwargs


def get_secure_logger(name: str) -> logging.Logger:
    """Get a logger with automatic PII masking."""
    logger = logging.getLogger(name)
    return SecureLogAdapter(logger, {})
