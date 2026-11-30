"""Set-Cookie parser following the RFC 6265 section 5.2 user-agent algorithm (plus SameSite,
Partitioned and Priority from later drafts).

It parses the way a browser does, not the way a server is supposed to write: the first '='
splits name and value, attribute names are case-insensitive, the last occurrence of an
attribute wins and unparseable attribute values are ignored. Limits: the public-suffix check
and the request-URI based default path/domain are not applied here (the analyzer has the URL).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

_WS = " \t"
_DELIM = re.compile(r"[\x09\x20-\x2f\x3b-\x40\x5b-\x60\x7b-\x7e]+")
_TIME = re.compile(r"^(\d{1,2}):(\d{1,2}):(\d{1,2})(?:\D.*)?$")
_DAY = re.compile(r"^(\d{1,2})(?:\D.*)?$")
_YEAR = re.compile(r"^(\d{2,4})(?:\D.*)?$")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_SAMESITE = {"strict": "Strict", "lax": "Lax", "none": "None"}
_PRIORITY = {"low": "Low", "medium": "Medium", "high": "High"}


@dataclass(frozen=True)
class Cookie:
    name: str
    value: str
    domain: str | None = None  # lowercase, leading dot removed; None = host-only cookie
    path: str | None = None  # None = default path of the request URI
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None  # "Strict" | "Lax" | "None"; None = absent or invalid (browser default)
    same_site_raw: str | None = None  # the attribute value as sent, when the attribute was present
    expires: datetime | None = None
    max_age: int | None = None
    partitioned: bool = False
    priority: str | None = None
    raw: str = ""

    @property
    def persistent(self) -> bool:
        return self.max_age is not None or self.expires is not None

    def expiry(self, now: datetime) -> datetime | None:
        """Effective expiry time; Max-Age takes precedence over Expires. None = session cookie."""
        if self.max_age is not None:
            if self.max_age <= 0:
                return datetime.min.replace(tzinfo=UTC)
            try:
                return now + timedelta(seconds=self.max_age)
            except OverflowError:
                return datetime.max.replace(tzinfo=UTC)
        return self.expires

    def is_deletion(self, now: datetime) -> bool:
        expiry = self.expiry(now)
        return expiry is not None and expiry <= now


def parse_cookie_date(value: str) -> datetime | None:
    """RFC 6265 section 5.1.1 date parser: token based, so every legacy format is accepted."""
    time_part: tuple[int, int, int] | None = None
    day: int | None = None
    month: int | None = None
    year: int | None = None
    for token in _DELIM.split(value):
        if not token:
            continue
        if time_part is None and (m := _TIME.match(token)):
            time_part = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        elif day is None and (m := _DAY.match(token)):
            day = int(m.group(1))
        elif month is None and token[:3].lower() in _MONTHS:
            month = _MONTHS.index(token[:3].lower()) + 1
        elif year is None and (m := _YEAR.match(token)):
            year = int(m.group(1))
    if time_part is None or day is None or month is None or year is None:
        return None
    if 70 <= year <= 99:
        year += 1900
    elif 0 <= year <= 69:
        year += 2000
    hour, minute, second = time_part
    if year < 1601 or not 1 <= day <= 31 or hour > 23 or minute > 59 or second > 59:
        return None
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        return None


def parse_set_cookie(line: str) -> Cookie | None:
    """Parse one Set-Cookie header value. Returns None for a line browsers ignore entirely."""
    pair, _, attr_text = line.partition(";")
    if "=" not in pair:
        return None
    name, _, value = pair.partition("=")
    name, value = name.strip(_WS), value.strip(_WS)
    if not name:
        return None
    fields: dict[str, object] = {}
    for chunk in attr_text.split(";") if attr_text else []:
        attr, _, attr_value = chunk.partition("=")
        attr, attr_value = attr.strip(_WS).lower(), attr_value.strip(_WS)
        if attr == "expires":
            parsed = parse_cookie_date(attr_value)
            if parsed is not None:
                fields["expires"] = parsed
        elif attr == "max-age":
            if re.fullmatch(r"-?\d+", attr_value):
                fields["max_age"] = int(attr_value)
        elif attr == "domain":
            if attr_value:
                fields["domain"] = attr_value.removeprefix(".").lower()
        elif attr == "path":
            fields["path"] = attr_value if attr_value.startswith("/") else None
        elif attr == "secure":
            fields["secure"] = True
        elif attr == "httponly":
            fields["http_only"] = True
        elif attr == "samesite":
            fields["same_site"] = _SAMESITE.get(attr_value.lower())
            fields["same_site_raw"] = attr_value
        elif attr == "partitioned":
            fields["partitioned"] = True
        elif attr == "priority":
            fields["priority"] = _PRIORITY.get(attr_value.lower())
    return Cookie(name=name, value=value, raw=line, **fields)  # type: ignore[arg-type]
