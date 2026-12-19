"""The service's state and every rule of the spec, free of HTTP and of disk.

`Core.handle` answers one request as (status, body, loggable). A request is loggable when it
changed state or recorded an idempotency entry; replaying the loggable requests in order on a
fresh Core rebuilds the exact state, which is how the service survives a restart and how
export/import works.
"""
import bisect
import json
import re

import ecosystems
import planner
import planner_v1
import rules
import validate
from rules import in_range

KEY_LIMIT = 200


class Refusal(Exception):
    """A response that is an error."""

    def __init__(self, status, code, message=""):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message or code


def error(status, code, message=""):
    return status, {"error": {"code": code, "message": message or code}}


# route: (method, regex, handler name, allowed callers); None callers = any known token
ROUTES = [
    ("POST", r"/releases", "release", {"feed"}),
    ("POST", r"/advisories", "advisory", {"feed"}),
    ("POST", r"/advisories/(?P<advisory_id>[^/]+)/exploited", "exploited", {"feed"}),
    ("POST", r"/deployments/(?P<deployment_id>[^/]+)/scans", "scan", {"scanner"}),
    ("POST", r"/deployments/(?P<deployment_id>[^/]+)/changes", "change", {"ops"}),
    ("POST", r"/yanks", "yank", {"feed"}),
    ("POST", r"/freezes", "freeze", {"ops", "team"}),
    ("POST", r"/tokens", "token", {"ops"}),
    ("POST", r"/plans", "plan", {"ops"}),
    ("GET", r"/advisories/(?P<advisory_id>[^/]+)", "get_advisory", {"ops"}),
    ("GET", r"/deployments/(?P<deployment_id>[^/]+)", "get_deployment", {"ops", "team"}),
    ("GET", r"/exposures", "get_exposures", {"ops", "team"}),
    ("GET", r"/summary", "get_summary", {"ops"}),
]
ROUTES = [(m, re.compile(p), h, c) for m, p, h, c in ROUTES]
VALIDATORS = {"release": validate.release, "advisory": validate.advisory,
              "exploited": validate.exploited, "scan": validate.scan,
              "change": validate.change, "yank": validate.yank,
              "freeze": validate.freeze, "token": validate.token, "plan": validate.plan}


class Core:  # pylint: disable=too-many-instance-attributes
    """All state of one service."""

    def __init__(self):
        self.set_fleet({"teams": [], "deployments": [], "feed_token": None,
                        "scanner_token": None, "ops_token": None}, empty=True)

    # ---- state ---------------------------------------------------------------------------

    def set_fleet(self, body, empty=False):
        self.callers = {}                  # token -> ("feed",) | ("scanner",) | ("ops",) | ("team", id)
        self.ever = set()                  # every token any caller has held
        self.teams = {t["team_id"] for t in body["teams"]}
        if not empty:
            for team in body["teams"]:
                self.callers[team["token"]] = ("team", team["team_id"])
            for role in ("feed", "scanner", "ops"):
                self.callers[body[f"{role}_token"]] = (role,)
        self.ever = set(self.callers)
        self.deployments = {d["deployment_id"]: {
            "deployment_id": d["deployment_id"], "team_id": d["team_id"],
            "criticality": d["criticality"], "windows": list(d["windows"]),
            "packages": {}, "last_scan_day": None} for d in body["deployments"]}
        self.versions = {}                 # package key (ecosystem, name) -> sorted version keys
        self.texts = {}                    # (package key, version key) -> text as released
        self.yanked = {}                   # package key -> set of yanked version keys
        self.freezes = {d: [] for d in self.deployments}   # deployment -> [(from, until)]
        self.advisories = {}               # id -> record
        self.by_package = {}               # package key -> [advisory ids]
        self.cover = {}                    # package key -> {version key: frozenset of advisory ids}
        self.legacy = False                # replaying a stage-1 export: stage-1 answers
        self.exposures = {d: {} for d in self.deployments}   # deployment -> advisory -> record
        self.sorted_keys = None
        self.planned = set()
        self.day = 0
        self.idem = {}                     # caller -> key -> (path, body json, status, body)

    def version_text(self, package, vk):
        return self.texts[(package, vk)]

    def frozen(self, deployment_id, day):
        return any(start <= day <= until for start, until in self.freezes[deployment_id])

    def covering(self, package, vt):
        """Ids of the package's advisories whose ranges contain version `vt`."""
        memo = self.cover.setdefault(package, {})
        if vt not in memo:
            memo[vt] = frozenset(a for a in self.by_package.get(package, ())
                                 if any(in_range(vt, r) for r in self.advisories[a]["parsed"]))
        return memo[vt]

    # ---- entry point ---------------------------------------------------------------------

    def handle(self, method, path, token, key, body, query=None, forced=None):
        """Answer one request: (status, body, loggable). `body` is parsed JSON, or the
        `validate.Invalid` class itself when the text was not JSON. `forced` is the
        (status, body) a replayed request answered when it was first made."""
        try:
            if method == "POST" and path == "/_test/reset":
                return self.reset(body)
            return self.route(method, path, token, key, body, query or {}, forced)
        except Refusal as refusal:
            return error(refusal.status, refusal.code, refusal.message) + (False,)

    def reset(self, body):
        if body is validate.Invalid:
            raise Refusal(422, "validation_failed", "body is not JSON")
        try:
            validate.reset(body)
        except validate.Invalid as invalid:
            raise Refusal(422, "validation_failed", str(invalid)) from None
        self.set_fleet(body)
        return 204, None, True

    def route(self, method, path, token, key, body, query, forced=None):
        for verb, pattern, name, allowed in ROUTES:
            found = pattern.fullmatch(path) if verb == method else None
            if found:
                break
        else:
            raise Refusal(404, "not_found", "no such endpoint")
        caller = self.callers.get(token)
        if caller is None:
            raise Refusal(401, "unauthenticated", "missing or unknown token")
        if caller[0] not in allowed:
            raise Refusal(403, "forbidden", "not allowed")
        ids = found.groupdict()
        self.check_path(name, caller, ids)
        if method == "GET":
            return 200, getattr(self, name)(caller, ids, query), False
        return self.mutate(name, caller, path, key, body, ids, forced)

    def check_path(self, name, caller, ids):
        if "advisory_id" in ids and ids["advisory_id"] not in self.advisories:
            raise Refusal(404, "not_found", "unknown advisory")
        if "deployment_id" in ids:
            deployment = self.deployments.get(ids["deployment_id"])
            if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
                raise Refusal(404, "not_found", "unknown deployment")

    def mutate(self, name, caller, path, key, body, ids, forced):
        if not isinstance(key, str) or not 1 <= len(key) <= KEY_LIMIT:
            raise Refusal(422, "validation_failed", "Idempotency-Key must be 1 to 200 characters")
        if body is validate.Invalid:
            raise Refusal(422, "validation_failed", "body is not JSON")
        try:
            parsed = VALIDATORS[name](body)
        except validate.Invalid as invalid:
            raise Refusal(422, "validation_failed", str(invalid)) from None
        seen = self.idem.setdefault(caller, {})
        fingerprint = json.dumps(body, sort_keys=True)
        if key in seen:
            old_path, old_body, status, answer = seen[key]
            if (old_path, old_body) != (path, fingerprint):
                raise Refusal(409, "idempotency_key_reuse", "key used for another request")
            return status, answer, False
        try:
            if parsed["day"] < self.day:
                raise Refusal(409, "stale_time", "day is lower than the highest accepted day")
            status, answer = getattr(self, name)(parsed, ids, caller)
            self.day = max(self.day, parsed["day"])
        except Refusal as refusal:
            status, answer = error(refusal.status, refusal.code, refusal.message)
        if self.legacy:
            answer = without_ecosystem(answer)
        if forced is not None:
            if forced[0] != status:
                raise Refusal(500, "replay_mismatch", "a replayed request answered differently")
            answer = forced[1]
        seen[key] = (path, fingerprint, status, answer)
        return status, answer, True

    # ---- mutations -----------------------------------------------------------------------

    def release(self, body, _ids, _caller):
        package = (body["ecosystem"], body["package"])
        if (package, body["vk"]) in self.texts:
            raise Refusal(409, "already_released", "already released")
        self.texts[(package, body["vk"])] = body["version"]
        versions = self.versions.setdefault(package, [])
        versions.append(body["vk"])
        versions.sort()
        return 201, {"release": self.release_view(package, body["vk"], body["day"])}

    def yank(self, body, _ids, _caller):
        package = (body["ecosystem"], body["package"])
        if (package, body["vk"]) not in self.texts:
            raise Refusal(409, "unknown_release", "that version has not been released")
        gone = self.yanked.setdefault(package, set())
        if body["vk"] in gone:
            raise Refusal(409, "already_yanked", "already yanked")
        gone.add(body["vk"])
        return 200, {"yank": self.release_view(package, body["vk"], body["day"])}

    def freeze(self, body, _ids, caller):
        deployment = self.deployments.get(body["deployment_id"])
        if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
            raise Refusal(404, "not_found", "unknown deployment")
        self.freezes[body["deployment_id"]].append((body["from"], body["until"]))
        return 201, {"freeze": {"deployment_id": body["deployment_id"], "from": body["from"],
                                "until": body["until"], "day": body["day"]}}

    def advisory(self, body, _ids, _caller):
        if body["advisory_id"] in self.advisories:
            raise Refusal(409, "already_exists", "advisory exists")
        package = (body["ecosystem"], body["package"])
        record = {"advisory_id": body["advisory_id"], "package": package,
                  "ranges": body["ranges"], "parsed": body["parsed"],
                  "severity": body["severity"], "likelihood": body["likelihood"],
                  "published_day": body["day"], "exploited_day": None}
        self.advisories[record["advisory_id"]] = record
        self.by_package.setdefault(package, []).append(record["advisory_id"])
        self.cover.pop(package, None)
        for deployment_id, deployment in self.deployments.items():
            if package in deployment["packages"]:
                self.refresh(deployment_id, body["day"])
        return 201, {"advisory": self.advisory_view(record)}

    def exploited(self, body, ids, _caller):
        record = self.advisories[ids["advisory_id"]]
        if record["exploited_day"] is not None:
            raise Refusal(409, "already_exploited", "already flagged")
        record["exploited_day"] = body["day"]
        return 200, {"advisory": self.advisory_view(record)}

    def scan(self, body, ids, _caller):
        for package, text, vk in body["packages"]:
            if (package, vk) not in self.texts:
                raise Refusal(409, "unknown_release",
                              f"{package[0]} {package[1]} {text} is not released")
        deployment = self.deployments[ids["deployment_id"]]
        deployment["packages"] = {p: (text, vk) for p, text, vk in body["packages"]}
        deployment["last_scan_day"] = body["day"]
        self.refresh(deployment["deployment_id"], body["day"])
        return 200, {"deployment": self.deployment_view(deployment)}

    def change(self, body, ids, _caller):
        deployment = self.deployments[ids["deployment_id"]]
        for field in ("criticality", "windows"):
            if field in body:
                deployment[field] = body[field]
        return 200, {"deployment": self.deployment_view(deployment)}

    def token(self, body, _ids, _caller):
        if "team_id" in body and body["team_id"] not in self.teams:
            raise Refusal(404, "not_found", "unknown team")
        if body["token"] in self.ever:
            raise Refusal(409, "token_taken", "token is or was held")
        who = ("team", body["team_id"]) if "team_id" in body else (body["role"],)
        for old in [t for t, c in self.callers.items() if c == who]:
            del self.callers[old]
        self.callers[body["token"]] = who
        self.ever.add(body["token"])
        shown = {"team_id": body["team_id"]} if "team_id" in body else {"role": body["role"]}
        return 200, {"token": {**shown, "day": body["day"]}}

    def plan(self, body, _ids, _caller):
        if body["day"] in self.planned:
            raise Refusal(409, "already_planned", "a plan exists for this day")
        self.planned.add(body["day"])
        build = planner_v1.build_plan if self.legacy else planner.build_plan
        upgrades = build(self, body["day"], body["slots"])
        return 201, {"plan": {"day": body["day"], "slots": body["slots"], "upgrades": upgrades}}

    # ---- exposures -----------------------------------------------------------------------

    def refresh(self, deployment_id, day):
        """Open and close the deployment's exposures to match what it runs (rule 2)."""
        deployment = self.deployments[deployment_id]
        holding = {}
        for package, (_, vk) in deployment["packages"].items():
            for advisory_id in self.covering(package, vk):
                holding[advisory_id] = package
        held = self.exposures[deployment_id]
        changed = False
        for advisory_id in [a for a in held if a not in holding]:
            del held[advisory_id]
            changed = True
        for advisory_id, package in holding.items():
            version = deployment["packages"][package][0]
            if advisory_id in held:
                held[advisory_id]["package"], held[advisory_id]["version"] = package, version
            else:
                severity = self.advisories[advisory_id]["severity"]
                held[advisory_id] = {"package": package, "version": version,
                                     "opened_day": day, "fix_by": rules.fix_by(day, severity)}
                changed = True
        if changed:
            self.sorted_keys = None

    def keys(self):
        if self.sorted_keys is None:
            self.sorted_keys = sorted((d, a) for d, held in self.exposures.items() for a in held)
        return self.sorted_keys

    def exposure_view(self, deployment_id, advisory_id):
        exposure = self.exposures[deployment_id][advisory_id]
        ecosystem, package = exposure["package"]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": ecosystem, "package": package, "version": exposure["version"],
                "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
                "exploited": self.advisories[advisory_id]["exploited_day"] is not None,
                "overdue": self.day > exposure["fix_by"]}

    # ---- views ---------------------------------------------------------------------------

    def release_view(self, package, vk, day):
        return {"ecosystem": package[0], "package": package[1],
                "version": self.texts[(package, vk)], "day": day}

    @staticmethod
    def advisory_view(record):
        return {"advisory_id": record["advisory_id"], "ecosystem": record["package"][0],
                "package": record["package"][1], "ranges": record["ranges"],
                "severity": record["severity"], "likelihood": record["likelihood"],
                "published_day": record["published_day"],
                "exploited_day": record["exploited_day"]}

    @staticmethod
    def deployment_view(deployment):
        return {"deployment_id": deployment["deployment_id"], "team_id": deployment["team_id"],
                "criticality": deployment["criticality"], "windows": deployment["windows"],
                "packages": [{"ecosystem": p[0], "package": p[1],
                              "version": deployment["packages"][p][0]}
                             for p in sorted(deployment["packages"])],
                "last_scan_day": deployment["last_scan_day"]}

    def get_advisory(self, _caller, ids, _query):
        return {"advisory": self.advisory_view(self.advisories[ids["advisory_id"]])}

    def get_deployment(self, _caller, ids, _query):
        return {"deployment": self.deployment_view(self.deployments[ids["deployment_id"]])}

    def get_exposures(self, caller, _ids, query):
        only = query.get("deployment_id")
        if only is not None:
            deployment = self.deployments.get(only)
            if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
                raise Refusal(404, "not_found", "unknown deployment")
        wanted = query.get("ecosystem")
        if wanted is not None and wanted not in ecosystems.ECOSYSTEMS:
            raise Refusal(422, "validation_failed", "unknown ecosystem")
        limit = parse_limit(query.get("limit"))
        after = parse_after(query.get("after"))
        keys = self.keys()
        start = 0
        if after is not None:
            start = bisect.bisect_right(keys, after)
        rows, more = [], False
        for deployment_id, advisory_id in keys[start:]:
            if only is not None and deployment_id != only:
                continue
            if caller[0] == "team" and self.deployments[deployment_id]["team_id"] != caller[1]:
                continue
            if wanted is not None and self.exposures[deployment_id][advisory_id]["package"][0] != wanted:
                continue
            if len(rows) == limit:
                more = True
                break
            rows.append(self.exposure_view(deployment_id, advisory_id))
        return {"exposures": rows, "has_more": more}

    def get_summary(self, _caller, _ids, _query):
        count = overdue = exploited_open = risk = 0
        for deployment_id, held in self.exposures.items():
            criticality = self.deployments[deployment_id]["criticality"]
            for advisory_id, exposure in held.items():
                advisory = self.advisories[advisory_id]
                late = self.day > exposure["fix_by"]
                flagged = advisory["exploited_day"] is not None
                count += 1
                overdue += late
                exploited_open += flagged
                risk += rules.weight(criticality, advisory["severity"],
                                     flagged and advisory["exploited_day"] <= self.day, late)
        return {"day": self.day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}


def parse_limit(text):
    if text is None:
        return 100
    if not re.fullmatch(r"[0-9]{1,6}", text) or not 1 <= int(text) <= 500:
        raise Refusal(422, "validation_failed", "limit must be 1 to 500")
    return int(text)


def parse_after(text):
    if text is None:
        return None
    parts = text.split("/")
    if len(parts) != 2 or not all(rules.IDENT.fullmatch(p) for p in parts):
        raise Refusal(422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
    return tuple(parts)


def without_ecosystem(value):
    """`value` as stage 1 wrote it: no record names an ecosystem."""
    if isinstance(value, dict):
        return {k: without_ecosystem(v) for k, v in value.items() if k != "ecosystem"}
    if isinstance(value, list):
        return [without_ecosystem(v) for v in value]
    return value
