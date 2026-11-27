"""Exception types for the taskisolation finite-state guard checker."""

from __future__ import annotations


class TaskIsolationError(Exception):
    """Base class for errors whose message is safe to put in JSON output."""


class InputError(TaskIsolationError):
    """The supplied program/contract document does not match the schema."""


class ReplayError(TaskIsolationError):
    """An evidence trace cannot be replayed against the supplied model."""
