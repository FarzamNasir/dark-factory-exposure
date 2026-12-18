"""Pure rules of the spec: versions, ranges, names, fix-by days and weights."""
import re

VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def parse_version(text):
    """A version as a comparable tuple, or None when `text` is not a version."""
    found = VERSION.fullmatch(text) if isinstance(text, str) else None
    return tuple(int(part) for part in found.groups()) if found else None


def in_range(version, rng):
    """Whether a version tuple lies inside a parsed range (introduced, fixed)."""
    introduced, fixed = rng
    return (introduced is None or version >= introduced) and (fixed is None or version < fixed)


def fix_by(opened_day, severity):
    """The fix-by day of an exposure opened on `opened_day`."""
    return opened_day + next(days for floor, days in BANDS if severity >= floor)


def weight(criticality, severity, exploited, overdue):
    """An open exposure's weight."""
    return criticality * severity * (10 if exploited else 1) * (5 if overdue else 1)
