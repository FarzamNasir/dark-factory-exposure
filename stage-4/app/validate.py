"""Request body validation. Each function returns a normalised body or raises Invalid."""
import ecosystems
from rules import IDENT, PACKAGE


class Invalid(Exception):
    """A body that breaks §4: the answer is 422 validation_failed."""


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def obj(value, fields, optional=()):
    """`value` as a dict with exactly the named fields (`optional` ones may be absent)."""
    if not isinstance(value, dict):
        raise Invalid("expected an object")
    extra = set(value) - set(fields) - set(optional)
    if extra:
        raise Invalid(f"unknown field {sorted(extra)[0]}")
    for name in fields:
        if name not in value:
            raise Invalid(f"missing field {name}")
    return value


def integer(value, low, high=None):
    if not is_int(value) or value < low or (high is not None and value > high):
        raise Invalid("integer out of range")
    return value


def text_matching(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Invalid("malformed name")
    return value


def ecosystem(row):
    """The ecosystem a row names, `plain` when it names none."""
    name = row.get("ecosystem", "plain")
    if name not in ecosystems.ECOSYSTEMS:
        raise Invalid("unknown ecosystem")
    return name


def version(eco, value):
    key = ecosystems.parse(eco, value)
    if key is None:
        raise Invalid("malformed version")
    return key


def windows(value):
    if not isinstance(value, list) or not value or len(set(value)) != len(value):
        raise Invalid("windows must be a non-empty list of distinct days")
    for day in value:
        integer(day, 0, 6)
    return value


MOST_REQUIREMENTS = 10


def version_range(eco, rng):
    """A range object as (published form, parsed bounds)."""
    obj(rng, ("introduced", "fixed"))
    bounds = tuple(None if rng[k] is None else version(eco, rng[k])
                   for k in ("introduced", "fixed"))
    if bounds[0] is not None and bounds[1] is not None and not bounds[0] < bounds[1]:
        raise Invalid("introduced must be older than fixed")
    return {"introduced": rng["introduced"], "fixed": rng["fixed"]}, bounds


def requirements(eco, package, rows):
    """A release's `requires`: [(published form, required package key, parsed range)]."""
    if not isinstance(rows, list) or len(rows) > MOST_REQUIREMENTS:
        raise Invalid("requires holds up to 10 requirements")
    seen, found = set(), []
    for row in rows:
        obj(row, ("package", "range"))
        name = text_matching(row["package"], PACKAGE)
        if name == package or name in seen:
            raise Invalid("a requirement names another package, once")
        seen.add(name)
        published, bounds = version_range(eco, row["range"])
        found.append(({"package": name, "range": published}, (eco, name), bounds))
    return found


def release(body):
    obj(body, ("package", "version", "day"), ("ecosystem", "requires"))
    eco = ecosystem(body)
    package = text_matching(body["package"], PACKAGE)
    return {"ecosystem": eco, "package": package,
            "version": body["version"], "vk": version(eco, body["version"]),
            "day": integer(body["day"], 0),
            "requires": requirements(eco, package, body.get("requires", []))}


def yank(body):
    obj(body, ("package", "version", "day"), ("ecosystem",))
    return release(body)


def ranges(eco, value):
    """An advisory's ranges as (published form, parsed bounds)."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise Invalid("ranges holds 1 to 10 ranges")
    parsed = [version_range(eco, rng)[1] for rng in value]
    return [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in value], parsed


def advisory(body):
    obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
        ("ecosystem",))
    eco = ecosystem(body)
    published, parsed = ranges(eco, body["ranges"])
    return {"advisory_id": text_matching(body["advisory_id"], IDENT), "ecosystem": eco,
            "package": text_matching(body["package"], PACKAGE),
            "ranges": published, "parsed": parsed,
            "severity": integer(body["severity"], 0, 100),
            "likelihood": integer(body["likelihood"], 0, 1000), "day": integer(body["day"], 0)}


def amendment(body, eco):
    """An amendment of an advisory of ecosystem `eco`: `ranges` and/or `severity` change."""
    obj(body, ("day",), ("ranges", "severity"))
    if "ranges" not in body and "severity" not in body:
        raise Invalid("an amendment needs ranges or severity")
    out = {"day": integer(body["day"], 0)}
    if "ranges" in body:
        out["ranges"], out["parsed"] = ranges(eco, body["ranges"])
    if "severity" in body:
        out["severity"] = integer(body["severity"], 0, 100)
    return out


def withdrawal(body):
    obj(body, ("day",))
    return {"day": integer(body["day"], 0)}


def exploited(body):
    obj(body, ("day",), ("since",))
    day = integer(body["day"], 0)
    out = {"day": day}
    if "since" in body:
        out["since"] = integer(body["since"], 0, day)
    return out


def acceptance(body):
    obj(body, ("deployment_id", "advisory_id", "until", "day"))
    day = integer(body["day"], 0)
    return {"deployment_id": text_matching(body["deployment_id"], IDENT),
            "advisory_id": text_matching(body["advisory_id"], IDENT),
            "until": integer(body["until"], day), "day": day}


def scan(body):
    obj(body, ("day", "packages"))
    if not isinstance(body["packages"], list):
        raise Invalid("packages must be a list")
    seen, packages = set(), []
    for row in body["packages"]:
        obj(row, ("package", "version"), ("ecosystem",))
        eco = ecosystem(row)
        key = (eco, text_matching(row["package"], PACKAGE))
        if key in seen:
            raise Invalid("package listed twice")
        seen.add(key)
        packages.append((key, row["version"], version(eco, row["version"])))
    return {"day": integer(body["day"], 0), "packages": packages}


def change(body):
    obj(body, ("day",), ("criticality", "windows"))
    if "criticality" not in body and "windows" not in body:
        raise Invalid("a change needs criticality or windows")
    out = {"day": integer(body["day"], 0)}
    if "criticality" in body:
        out["criticality"] = integer(body["criticality"], 1, 5)
    if "windows" in body:
        out["windows"] = windows(body["windows"])
    return out


def freeze(body):
    obj(body, ("deployment_id", "from", "until", "day"))
    day = integer(body["day"], 0)
    start = integer(body["from"], day)
    return {"deployment_id": text_matching(body["deployment_id"], IDENT), "from": start,
            "until": integer(body["until"], start), "day": day}


def token(body):
    obj(body, ("token", "day"), ("team_id", "role"))
    if ("team_id" in body) == ("role" in body):
        raise Invalid("name exactly one of team_id and role")
    out = {"day": integer(body["day"], 0)}
    if not isinstance(body["token"], str) or not body["token"]:
        raise Invalid("token must be a non-empty string")
    out["token"] = body["token"]
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            raise Invalid("role must be feed or scanner")
        out["role"] = body["role"]
    else:
        out["team_id"] = text_matching(body["team_id"], IDENT)
    return out


def plan(body):
    obj(body, ("day", "slots"))
    return {"day": integer(body["day"], 0), "slots": integer(body["slots"], 0, 1000)}


def reset(body):
    obj(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise Invalid("teams and deployments must be lists")
    tokens = []

    def unique_text(value, seen):
        if not isinstance(value, str) or not value or value in seen:
            raise Invalid("ids and tokens are unique non-empty strings")
        seen.add(value)

    team_ids, deployment_ids = set(), set()
    for team in body["teams"]:
        obj(team, ("team_id", "token"))
        unique_text(team["team_id"], team_ids)
        tokens.append(team["token"])
    for deployment in body["deployments"]:
        obj(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        unique_text(deployment["deployment_id"], deployment_ids)
        if deployment["team_id"] not in team_ids:
            raise Invalid("unknown team")
        integer(deployment["criticality"], 1, 5)
        windows(deployment["windows"])
    tokens += [body[k] for k in ("feed_token", "scanner_token", "ops_token")]
    seen = set()
    for value in tokens:
        unique_text(value, seen)
    return body
