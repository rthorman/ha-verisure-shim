"""Safe labels shared by the scheduler, account, and provider transport."""

from contextlib import contextmanager
from contextvars import ContextVar
from itertools import count

activity = ContextVar("provider_activity", default=("-", "other", "-"))
poll_ids = count(1)


@contextmanager
def provider_activity(operation, *, site=None, poll_id=None):
    current_site, _, current_poll = activity.get()
    token = activity.set((
        current_site if site is None else site,
        operation,
        current_poll if poll_id is None else poll_id,
    ))
    try:
        yield
    finally:
        activity.reset(token)
