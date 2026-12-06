"""One-off dates are stored in UTC even in this application's USE_TZ=False mode."""
from datetime import datetime, timezone as dt_timezone
from zoneinfo import ZoneInfo

from django.conf import settings


def utc_now():
    value = datetime.now(dt_timezone.utc)
    return value if settings.USE_TZ else value.replace(tzinfo=None)


def to_storage(local, zone):
    value = local.replace(tzinfo=ZoneInfo(zone)).astimezone(dt_timezone.utc)
    return value if settings.USE_TZ else value.replace(tzinfo=None)


def to_local(value, zone):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt_timezone.utc)
    return value.astimezone(ZoneInfo(zone)).replace(tzinfo=None)
