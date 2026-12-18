"""Cron 5-field timestamp matcher."""

from datetime import datetime
from .fields import parse_field


class CronExpr:
    def __init__(self, spec: str) -> None:
        parts = spec.split()
        if len(parts) != 5:
            raise ValueError(f"expected 5 cron fields, got {len(parts)}")
        _, self.minutes = parse_field(parts[0], 0, 59)
        _, self.hours = parse_field(parts[1], 0, 23)
        self.dom_wild, self.doms = parse_field(parts[2], 1, 31)
        _, self.months = parse_field(parts[3], 1, 12)
        self.dow_wild, self.dows = parse_field(parts[4], 0, 6)

    def matches(self, dt: datetime) -> bool:
        if dt.minute not in self.minutes or dt.hour not in self.hours:
            return False
        if dt.month not in self.months:
            return False
        # Convert Python weekday (Mon=0..Sun=6) to POSIX dow (Sun=0..Sat=6)
        posix_dow = (dt.weekday() + 1) % 7
        # BUG 2: requires BOTH dom AND dow when neither is wildcard instead of POSIX OR
        return (dt.day in self.doms) and (posix_dow in self.dows)
