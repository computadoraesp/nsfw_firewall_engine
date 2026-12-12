"""Privilege escalation detection layer.

Complements ``app/core/security.py`` (RBAC, API keys, audit). This module adds
the missing piece: behavioural detection of escalation attempts — brute-force
authentication, repeated authorization denials, and rapid probing of
higher-privilege permissions — plus a secondary audit trail for denials.

It does NOT define its own roles or permissions; it observes the existing
``Principal``/``Permission`` model and reports through ``SecurityContext.audit``.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, Optional

logger = logging.getLogger("nsfw_engine.core.privilege_escalation_protection")


@dataclass
class EscalationEvent:
    """A recorded escalation-relevant event."""

    timestamp: float
    subject: str  # client IP or key_id
    event_type: str  # auth_failed | authz_denied | lockout
    detail: str = ""


@dataclass
class EscalationCheckResult:
    """Result of an escalation check."""

    is_suspicious: bool
    reason: str
    strike_count: int = 0


class PrivilegeEscalationProtector:
    """Detects privilege escalation attempts against the auth layer."""

    def __init__(
        self,
        max_auth_failures: int = 5,
        failure_window_seconds: float = 300.0,
        max_denials: int = 10,
        denial_window_seconds: float = 300.0,
        lockout_seconds: float = 900.0,
        max_events: int = 10000,
    ):
        self.max_auth_failures = max_auth_failures
        self.failure_window_seconds = failure_window_seconds
        self.max_denials = max_denials
        self.denial_window_seconds = denial_window_seconds
        self.lockout_seconds = lockout_seconds
        self.max_events = max_events

        self._auth_failures: Dict[str, Deque[float]] = defaultdict(deque)
        # (monotonic_ts, permission) pairs for authorization denials
        self._denials: Dict[str, Deque] = defaultdict(deque)
        self._lockouts: Dict[str, float] = {}
        self.events: Deque[EscalationEvent] = deque(maxlen=max_events)
        # FastAPI runs sync endpoints in a threadpool, so every mutating
        # path below must be serialised - check-then-act on these containers
        # is a race otherwise.
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # Lockout management
    # ------------------------------------------------------------------
    def is_locked_out(self, subject: str) -> bool:
        """Return True while *subject* is inside a lockout window."""
        with self._lock:
            until = self._lockouts.get(subject)
            if until is None:
                return False
            if time.monotonic() >= until:
                del self._lockouts[subject]
                return False
            return True

    def _lock_out(self, subject: str, reason: str) -> None:
        self._lockouts[subject] = time.monotonic() + self.lockout_seconds
        self._record(subject, "lockout", reason)
        logger.warning("Privilege escalation lockout: %s (%s)", subject, reason)

    # ------------------------------------------------------------------
    # Event recording
    # ------------------------------------------------------------------
    def _record(self, subject: str, event_type: str, detail: str = "") -> None:
        self.events.append(
            EscalationEvent(time.time(), subject, event_type, detail)
        )

    @staticmethod
    def _entry_ts(entry) -> float:
        """Extract the monotonic timestamp from a deque entry."""
        return entry[0] if isinstance(entry, tuple) else entry

    def _prune(self, bucket: Deque, window: float) -> None:
        cutoff = time.monotonic() - window
        while bucket and self._entry_ts(bucket[0]) < cutoff:
            bucket.popleft()

    # ------------------------------------------------------------------
    # Authentication failures (brute force / credential stuffing)
    # ------------------------------------------------------------------
    def record_auth_failure(self, subject: str) -> EscalationCheckResult:
        """Record a failed authentication and evaluate lockout."""
        with self._lock:
            if self.is_locked_out(subject):
                return EscalationCheckResult(True, "subject is locked out")

            bucket = self._auth_failures[subject]
            bucket.append(time.monotonic())
            self._prune(bucket, self.failure_window_seconds)
            self._record(subject, "auth_failed")

            if len(bucket) >= self.max_auth_failures:
                self._lock_out(subject, f"{len(bucket)} auth failures in window")
                return EscalationCheckResult(
                    True, "too many authentication failures", len(bucket)
                )
            return EscalationCheckResult(False, "", len(bucket))

    def record_auth_success(self, subject: str) -> None:
        """Clear failure state and any lockout after successful auth."""
        with self._lock:
            self._auth_failures.pop(subject, None)
            self._lockouts.pop(subject, None)

    # ------------------------------------------------------------------
    # Authorization denials (permission probing / escalation)
    # ------------------------------------------------------------------
    def record_authorization_denial(
        self, subject: str, permission: str
    ) -> EscalationCheckResult:
        """Record a 403 and detect systematic permission probing."""
        with self._lock:
            bucket = self._denials[subject]
            bucket.append((time.monotonic(), permission))
            self._record(subject, "authz_denied", permission)
            self._prune(bucket, self.denial_window_seconds)

            if len(bucket) >= self.max_denials:
                distinct = {perm for _, perm in bucket}
                self._lock_out(
                    subject, f"{len(bucket)} denials across {len(distinct)} permissions"
                )
                return EscalationCheckResult(
                    True,
                    f"permission probing detected ({len(distinct)} distinct)",
                    len(bucket),
                )
            return EscalationCheckResult(False, "", len(bucket))

    def record_authorization_success(self, subject: str) -> None:
        """Clear denial state after a successful authorization."""
        with self._lock:
            self._denials.pop(subject, None)

    # ------------------------------------------------------------------
    # Audit helpers
    # ------------------------------------------------------------------
    def get_events(
        self, subject: Optional[str] = None, limit: int = 200
    ) -> list:
        """Return recent escalation events, optionally filtered by subject."""
        with self._lock:
            events = [
                e for e in self.events if subject is None or e.subject == subject
            ]
            return events[-limit:]

    def get_lockouts(self) -> Dict[str, float]:
        """Return active lockouts with their expiry timestamps."""
        with self._lock:
            now = time.monotonic()
            expired = [s for s, until in self._lockouts.items() if now >= until]
            for s in expired:
                del self._lockouts[s]
            return dict(self._lockouts)


# Global protector instance
_protector = PrivilegeEscalationProtector()


def get_privilege_protector() -> PrivilegeEscalationProtector:
    """Get the global privilege escalation protector."""
    return _protector


def record_auth_failure(subject: str) -> EscalationCheckResult:
    return _protector.record_auth_failure(subject)


def record_auth_success(subject: str) -> None:
    _protector.record_auth_success(subject)


def record_authorization_denial(
    subject: str, permission: str
) -> EscalationCheckResult:
    return _protector.record_authorization_denial(subject, permission)


def record_authorization_success(subject: str) -> None:
    _protector.record_authorization_success(subject)


def is_locked_out(subject: str) -> bool:
    return _protector.is_locked_out(subject)
