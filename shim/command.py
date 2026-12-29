"""Admission and timings for a single HTTP command across the worker boundary."""

from threading import Lock
from time import monotonic

from .cloud import CommandError

# HA waits 50 s. Reserve time for one mutation, confirmation and the local reply.
PLUG_SUBMIT_LIMIT = 27  # 6 s mutation + 12 s read-back + 5 s margin
ARM_SUBMIT_LIMIT = 15   # 14 s mutation + 18 s confirmation + 3 s margin


class WriteWindow:
    """Order disconnect and submission once, without interrupting reconciliation."""

    def __init__(self, started, *, arming):
        self.started = started
        self.deadline = started + (ARM_SUBMIT_LIMIT if arming else PLUG_SUBMIT_LIMIT)
        self._lock = Lock()
        self._cancelled = False
        self.submitted = None
        self.responded = None

    def cancel(self):
        with self._lock:
            if self.submitted is None:
                self._cancelled = True

    def _check(self, now):
        if self._cancelled:
            raise CommandError(400, "incomplete_request", stage="client_disconnect", before_write=True)
        if now >= self.deadline:
            raise CommandError(502, "verisure_unavailable", stage="submission_deadline", before_write=True)
        return self.deadline - now

    def remaining(self):
        with self._lock:
            return self._check(monotonic())

    def submit(self):
        """Last safe cancellation point, after the durable pending marker."""
        with self._lock:
            if self.submitted is not None:
                raise RuntimeError("Command already submitted")
            now = monotonic()
            self._check(now)
            self.submitted = now

    def timings(self, admitted):
        finished = monotonic()
        fields = {
            "wait_ms": admitted - self.started,
            "preflight_ms": (self.submitted if self.submitted is not None else finished) - admitted,
            "elapsed_ms": finished - self.started,
        }
        if self.submitted is not None and self.responded is not None:
            fields["mutation_ms"] = self.responded - self.submitted
            fields["confirm_ms"] = finished - self.responded
        return " ".join(f"{key}={round(value * 1000)}" for key, value in fields.items())
