import uuid
from datetime import datetime, timezone


def now_utc() -> str:
    """Timestamp in the contract format, e.g. 2026-12-01T10:15:30Z"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id(prefix: str) -> str:
    """alr_3fa91c2e, inc_..., act_..."""
    return f"{prefix}_{uuid.uuid4().hex[:8]}"
