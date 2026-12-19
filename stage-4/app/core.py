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
import history
import planner
import planner_v1
import rules
import validate
from rules import in_range

KEY_LIMIT = 200
LATE_SCAN = 14                  # days a scan may be dated below the highest accepted day
FLOOR_PATH = "/_test/floor"     # log entry: reads of the past start at this day
FRONTIER_PATH = "/_test/frontier"   # log entry: an imported document ends at this day
STRICT_PATH = "/_test/strict"       # log entry: until the frontier, scans may not be late
STAGE_4_FIELDS = ("amended_day", "withdrawn_day", "accepted_until")
EVERYTHING = float("inf")       # a cut that leaves out no request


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
    ("POST", r"/advisories/(?P<advisory_id>[^/]+)/amendments", "amendment", {"feed"}),
    ("POST", r"/advisories/(?P<advisory_id>[^/]+)/withdrawal", "withdrawal", {"feed"}),
    ("POST", r"/acceptances", "acceptance", {"ops", "team"}),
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
              "amendment": validate.amendment, "withdrawal": validate.withdrawal,
              "acceptance": validate.acceptance,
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
        self.requires = {}                 # (package key, version key) -> [(published, key, range)]
        self.yanked = {}                   # package key -> set of yanked version keys
        self.freezes = {d: [] for d in self.deployments}   # deployment -> [(from, until)]
        self.advisories = {}               # id -> record
        self.by_package = {}               # package key -> [advisory ids]
        self.cover = {}                    # package key -> {version key: frozenset of advisory ids}
        self.legacy = 0                    # replaying an export: 3 stage 3's, 1 stage 2's, 2 stage 1's
        self.exposures = {d: {} for d in self.deployments}   # deployment -> advisory -> open record
        self.history = {}                  # (deployment, advisory) -> its exposure records, oldest first
        self.settings = {d: [(0, -1, v["criticality"], list(v["windows"]))]
                         for d, v in self.deployments.items()}   # [(day, seq, criticality, windows)]
        self.scans = {d: [] for d in self.deployments}       # [(day, seq, packages, tops)] by moment
        self.timeline = {d: {} for d in self.deployments}    # see history.py
        self.running = {d: {} for d in self.deployments}     # package -> state after the last scan
        self.runners = {}                  # package key -> deployments that ever ran it
        self.accepts = {}                  # (deployment, advisory) -> [(from, until, seq)]
        self.seq = 0                       # accepted requests so far
        self.highs = []                    # [(day, seq)] each time the highest accepted day rose
        self.high_days = []
        self.stamp = 0                     # counts requests: invalidates read caches
        self.past_cache = None             # ((as_of, cut, stamp), rows) of the last read of the past
        self.shadow = None                 # (cut, history) of the last read of what was known
        self.floor = 0                     # reads of the past before this day are unavailable
        self.frontier = 0                  # scans and `known` before this day are refused
        self.strict = False                # replaying an earlier stage's log: no late scans
        self.sorted_keys = None
        self.planned = set()
        self.plans = {}                    # day -> [(deployment, package key, version key)] planned
        self.day = 0
        self.answer_hint = None            # the answer a replayed request gave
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
                                 if self.advisories[a]["withdrawn_day"] is None
                                 and any(in_range(vt, r) for r in self.advisories[a]["parsed"]))
        return memo[vt]

    # ---- entry point ---------------------------------------------------------------------

    def handle(self, method, path, token, key, body, query=None, forced=None):
        """Answer one request: (status, body, loggable). `body` is parsed JSON, or the
        `validate.Invalid` class itself when the text was not JSON. `forced` is the
        (status, body) a replayed request answered when it was first made."""
        try:
            if method == "POST" and path == "/_test/reset":
                return self.reset(body)
            if method == "POST" and path == FLOOR_PATH:
                if not validate.is_int(body) or body < 0:
                    raise Refusal(422, "validation_failed", "floor must be a day")
                self.floor = body
                return 204, None, True
            if method == "POST" and path == STRICT_PATH:
                self.strict = True
                return 204, None, True
            if method == "POST" and path == FRONTIER_PATH:
                if not validate.is_int(body) or body < 0:
                    raise Refusal(422, "validation_failed", "frontier must be a day")
                self.frontier, self.strict = body, False
                return 204, None, True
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
            if name == "amendment":
                parsed = validate.amendment(body, self.advisories[ids["advisory_id"]]["package"][0])
            else:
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
            late_scan = name == "scan" and not self.strict
            lowest = max(self.day - LATE_SCAN, self.frontier) if late_scan else self.day
            if parsed["day"] < lowest:
                raise Refusal(409, "stale_time", "day is lower than the lowest accepted day")
            self.answer_hint = forced
            status, answer = getattr(self, name)(parsed, ids, caller)
            self.accept(parsed["day"])
        except Refusal as refusal:
            status, answer = error(refusal.status, refusal.code, refusal.message)
        if self.legacy:
            answer = as_exported(answer, self.legacy)
        self.stamp += 1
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
        self.requires[(package, body["vk"])] = body["requires"]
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
        return 200, {"yank": self.release_view(package, body["vk"], body["day"], False)}

    def freeze(self, body, _ids, caller):
        deployment = self.deployments.get(body["deployment_id"])
        if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
            raise Refusal(404, "not_found", "unknown deployment")
        self.freezes[body["deployment_id"]].append((body["from"], body["until"]))
        return 201, {"freeze": {"deployment_id": body["deployment_id"], "from": body["from"],
                                "until": body["until"], "day": body["day"]}}

    def accept(self, day):
        """Count a request as accepted on `day`."""
        if day > self.day:
            self.highs.append((day, self.seq))
            self.high_days.append(day)
            self.day = day
        self.seq += 1

    def advisory(self, body, _ids, _caller):
        if body["advisory_id"] in self.advisories:
            raise Refusal(409, "already_exists", "advisory exists")
        package = (body["ecosystem"], body["package"])
        record = {"advisory_id": body["advisory_id"], "package": package,
                  "ranges": body["ranges"], "parsed": body["parsed"],
                  "severity": body["severity"], "likelihood": body["likelihood"],
                  "published_day": body["day"], "exploited_day": None, "exploited_seq": None,
                  "amended_day": None, "withdrawn_day": None,
                  "coverage": [(body["day"], self.seq, body["parsed"])],
                  "severities": [(body["day"], self.seq, body["severity"])]}
        self.advisories[record["advisory_id"]] = record
        self.by_package.setdefault(package, []).append(record["advisory_id"])
        self.cover.pop(package, None)
        self.rebuild_advisory(record)
        return 201, {"advisory": self.advisory_view(record)}

    def amendment(self, body, ids, _caller):
        record = self.live_advisory(ids["advisory_id"])
        if "ranges" in body:
            record["ranges"], record["parsed"] = body["ranges"], body["parsed"]
            record["coverage"].append((body["day"], self.seq, body["parsed"]))
        if "severity" in body:
            record["severity"] = body["severity"]
            record["severities"].append((body["day"], self.seq, body["severity"]))
        record["amended_day"] = body["day"]
        if "ranges" in body:
            self.cover.pop(record["package"], None)
            self.rebuild_advisory(record)
        return 200, {"advisory": self.advisory_view(record)}

    def withdrawal(self, body, ids, _caller):
        record = self.live_advisory(ids["advisory_id"])
        record["withdrawn_day"] = body["day"]
        record["coverage"].append((body["day"], self.seq, None))
        self.cover.pop(record["package"], None)
        self.rebuild_advisory(record)
        return 200, {"advisory": self.advisory_view(record)}

    def live_advisory(self, advisory_id):
        record = self.advisories[advisory_id]
        if record["withdrawn_day"] is not None:
            raise Refusal(409, "withdrawn", "the advisory is withdrawn")
        return record

    def exploited(self, body, ids, _caller):
        record = self.live_advisory(ids["advisory_id"])
        if record["exploited_day"] is not None:
            raise Refusal(409, "already_exploited", "already flagged")
        since = body.get("since", body["day"])
        if since < record["published_day"]:
            raise Refusal(409, "before_publication", "exploited before it was published")
        record["exploited_day"], record["exploited_seq"] = since, self.seq
        return 200, {"advisory": self.advisory_view(record)}

    def scan(self, body, ids, _caller):
        for package, text, vk in body["packages"]:
            if (package, vk) not in self.texts:
                raise Refusal(409, "unknown_release",
                              f"{package[0]} {package[1]} {text} is not released")
        deployment_id = ids["deployment_id"]
        packages = {p: (text, vk) for p, text, vk in body["packages"]}
        scan = (body["day"], self.seq, packages, self.work_out_tops(packages))
        scans = self.scans[deployment_id]
        if not scans or scan[0] >= scans[-1][0]:
            scans.append(scan)
            changed = history.apply_scan(self.timeline[deployment_id], self.running[deployment_id],
                                         *scan)
        else:                                  # a late scan: only what lies after it is rewritten
            bisect.insort(scans, scan)
            self.timeline[deployment_id], self.running[deployment_id] = history.build_timeline(scans)
            changed = list(self.timeline[deployment_id])
        for package in packages:
            self.runners.setdefault(package, set()).add(deployment_id)
        deployment = self.deployments[deployment_id]
        deployment["packages"], deployment["last_scan_day"] = scans[-1][2], scans[-1][0]
        for package in changed:
            for advisory_id in self.by_package.get(package, ()):
                self.rebuild_pair(deployment_id, self.advisories[advisory_id])
        return 200, {"deployment": self.deployment_view(deployment)}

    def acceptance(self, body, _ids, caller):
        deployment = self.deployments.get(body["deployment_id"])
        if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
            raise Refusal(404, "not_found", "unknown deployment")
        if body["advisory_id"] not in self.exposures[body["deployment_id"]]:
            raise Refusal(409, "not_exposed", "the deployment has no open exposure to it")
        self.accepts.setdefault((body["deployment_id"], body["advisory_id"]), []).append(
            (body["day"], body["until"], self.seq))
        return 201, {"acceptance": {"deployment_id": body["deployment_id"],
                                    "advisory_id": body["advisory_id"],
                                    "from": body["day"], "until": body["until"]}}

    def change(self, body, ids, _caller):
        deployment = self.deployments[ids["deployment_id"]]
        for field in ("criticality", "windows"):
            if field in body:
                deployment[field] = body[field]
        self.settings[ids["deployment_id"]].append(
            (body["day"], self.seq, deployment["criticality"], list(deployment["windows"])))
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
        if self.answer_hint is not None:          # a replayed plan keeps the answer it gave
            answer = self.answer_hint[1]
        else:
            build = planner_v1.build_plan if self.legacy == 2 else planner.build_plan
            answer = {"plan": {"day": body["day"], "slots": body["slots"],
                               "upgrades": build(self, body["day"], body["slots"])}}
        self.plans[body["day"]] = [
            (u["deployment_id"], (u.get("ecosystem", "plain"), u["package"]),
             ecosystems.parse(u.get("ecosystem", "plain"), u["version"]))
            for u in answer["plan"]["upgrades"]]
        return 201, answer

    # ---- exposures -----------------------------------------------------------------------

    def work_out_tops(self, running):
        """{package key: sorted names of the top-level packages that reach it} for the packages
        a scan reports, as {package key: (text, version key)} (stage 3, "Top-level packages")."""
        needs = {p: [d for _, d, _ in self.requires.get((p, vk), ()) if d in running]
                 for p, (_, vk) in running.items()}
        required = {d for found in needs.values() for d in found}
        via = {p: set() for p in running}
        for top in sorted(set(running) - required):
            seen, stack = set(), [top]
            while stack:
                package = stack.pop()
                if package not in seen:
                    seen.add(package)
                    via[package].add(top[1])
                    stack.extend(needs[package])
        return {p: sorted(names) for p, names in via.items()}

    def rebuild_advisory(self, record):
        """Work out again every exposure to an advisory whose coverage changed."""
        for deployment_id in self.runners.get(record["package"], ()):
            self.rebuild_pair(deployment_id, record)

    def rebuild_pair(self, deployment_id, advisory):
        """Work out again the exposures of one deployment to one advisory from the moments."""
        advisory_id = advisory["advisory_id"]
        records = history.walk(deployment_id, advisory_id, advisory["package"],
                               self.timeline[deployment_id][advisory["package"]],
                               advisory["coverage"])
        held = self.exposures[deployment_id]
        was_open = advisory_id in held
        if records:
            self.history[(deployment_id, advisory_id)] = records
        else:
            self.history.pop((deployment_id, advisory_id), None)
        if records and records[-1]["closed_day"] is None:
            held[advisory_id] = records[-1]
        else:
            held.pop(advisory_id, None)
        if was_open != (advisory_id in held):
            self.sorted_keys = None

    def keys(self):
        if self.sorted_keys is None:
            self.sorted_keys = sorted((d, a) for d, held in self.exposures.items() for a in held)
        return self.sorted_keys

    def cut_for(self, known):
        """The sequence number before which the requests are those accepted up to the end of
        day `known`: those before the first request that raised the highest day above it."""
        index = bisect.bisect_right(self.high_days, known)
        return self.highs[index][1] if index < len(self.highs) else EVERYTHING

    def history_before(self, cut):
        """The exposure records as the service knew them, having accepted only the requests
        with a sequence number below `cut`.

        A deployment whose scans left out all come after everything that was accepted needs no
        new work: its records are today's, cut short at the last moment that was accepted. A
        deployment with a scan left out that lies before that moment (a scan that arrived late)
        is worked out again from the scans that were accepted."""
        if cut == EVERYTHING:
            return self.history
        if self.shadow is not None and self.shadow[0] == cut:
            return self.shadow[1]
        coverage = {a: [m for m in r["coverage"] if m[1] < cut]
                    for a, r in self.advisories.items()}
        kept, left_out = {}, {}
        for deployment_id, scans in self.scans.items():
            kept[deployment_id] = [s for s in scans if s[1] < cut]
            left_out[deployment_id] = next((s[:2] for s in scans if s[1] >= cut), None)
        last = max([s[-1][:2] for s in kept.values() if s]
                   + [m[-1][:2] for m in coverage.values() if m], default=(-1, -1))
        late = {d for d, first in left_out.items() if first is not None and first < last}
        found = {}
        for (deployment_id, advisory_id), records in self.history.items():
            if deployment_id not in late:
                records = history.cut_records(records, last)
                if records:
                    found[(deployment_id, advisory_id)] = records
        for deployment_id in late:
            timeline = history.build_timeline(kept[deployment_id])[0]
            for package, changes in timeline.items():
                for advisory_id in self.by_package.get(package, ()):
                    records = history.walk(deployment_id, advisory_id, package, changes,
                                           coverage[advisory_id])
                    if records:
                        found[(deployment_id, advisory_id)] = records
        self.shadow = (cut, found)
        return found

    def visible_at(self, as_of, cut):
        """([(deployment, advisory)] sorted, {pair: record}) open at the end of day `as_of`."""
        stamp = (as_of, cut, self.stamp if cut == EVERYTHING else None)
        if self.past_cache and self.past_cache[0] == stamp:
            return self.past_cache[1]
        found = {}
        for pair, records in self.history_before(cut).items():
            for record in records:
                if record["opened_day"] <= as_of and (
                        record["closed_day"] is None or record["closed_day"] > as_of):
                    found[pair] = record
        rows = (sorted(found), found)
        self.past_cache = (stamp, rows)
        return rows

    def severity_at(self, advisory, day, cut=EVERYTHING):
        """The severity the advisory had at the end of `day`, by the requests below `cut`."""
        for when, seq, severity in reversed(advisory["severities"]):
            if when <= day and seq < cut:
                return severity
        return advisory["severities"][0][2]

    def accepted_until(self, deployment_id, advisory_id, day, cut=EVERYTHING):
        """The highest `until` of the acceptances covering `day`, or None."""
        found = [until for start, until, seq in self.accepts.get((deployment_id, advisory_id), ())
                 if start <= day <= until and seq < cut]
        return max(found, default=None)

    def fix_by_now(self, record):
        """The fix-by day of an open exposure, by the severity the advisory has now."""
        return rules.fix_by(record["opened_day"],
                            self.advisories[record["advisory_id"]]["severity"])

    def exposure_view(self, record, as_of=None, cut=EVERYTHING):
        """An exposure as it is now, or as it stood at the end of day `as_of` (by the requests
        below `cut`)."""
        day = self.day if as_of is None else as_of
        updates = record["updates"]
        _, version, via, _ = updates[-1] if as_of is None \
            else [u for u in updates if u[0] <= as_of][-1]
        ecosystem, package = record["package"]
        advisory = self.advisories[record["advisory_id"]]
        exploited_day = advisory["exploited_day"] if advisory["exploited_seq"] is None \
            or advisory["exploited_seq"] < cut else None
        fix_by = rules.fix_by(record["opened_day"], self.severity_at(advisory, day, cut))
        accepted = self.accepted_until(record["deployment_id"], record["advisory_id"], day, cut)
        return {"deployment_id": record["deployment_id"], "advisory_id": record["advisory_id"],
                "ecosystem": ecosystem, "package": package, "version": version, "via": via,
                "opened_day": record["opened_day"], "fix_by": fix_by,
                "exploited": exploited_day is not None and exploited_day <= day,
                "overdue": accepted is None and day > fix_by, "accepted_until": accepted}

    def setting_at(self, deployment_id, as_of, cut=EVERYTHING):
        """(criticality, windows) the deployment had at the end of day `as_of`."""
        return [(c, w) for d, seq, c, w in self.settings[deployment_id]
                if d <= as_of and seq < cut][-1]

    # ---- views ---------------------------------------------------------------------------

    def release_view(self, package, vk, day, with_requires=True):
        view = {"ecosystem": package[0], "package": package[1],
                "version": self.texts[(package, vk)], "day": day}
        if with_requires:
            view["requires"] = [published for published, _, _ in self.requires[(package, vk)]]
        return view

    @staticmethod
    def advisory_view(record):
        return {"advisory_id": record["advisory_id"], "ecosystem": record["package"][0],
                "package": record["package"][1], "ranges": record["ranges"],
                "severity": record["severity"], "likelihood": record["likelihood"],
                "published_day": record["published_day"],
                "exploited_day": record["exploited_day"],
                "amended_day": record["amended_day"], "withdrawn_day": record["withdrawn_day"]}

    @staticmethod
    def deployment_view(deployment):
        return {"deployment_id": deployment["deployment_id"], "team_id": deployment["team_id"],
                "criticality": deployment["criticality"], "windows": deployment["windows"],
                "packages": [{"ecosystem": p[0], "package": p[1],
                              "version": deployment["packages"][p][0]}
                             for p in sorted(deployment["packages"])],
                "last_scan_day": deployment["last_scan_day"]}

    def deployment_view_at(self, deployment_id, as_of):
        criticality, windows = self.setting_at(deployment_id, as_of)
        scans = [s for s in self.scans[deployment_id] if s[0] <= as_of]
        last_day, packages = (scans[-1][0], scans[-1][2]) if scans else (None, {})
        return {"deployment_id": deployment_id,
                "team_id": self.deployments[deployment_id]["team_id"],
                "criticality": criticality, "windows": windows,
                "packages": [{"ecosystem": p[0], "package": p[1], "version": packages[p][0]}
                             for p in sorted(packages)],
                "last_scan_day": last_day}

    def get_advisory(self, _caller, ids, _query):
        return {"advisory": self.advisory_view(self.advisories[ids["advisory_id"]])}

    def get_deployment(self, _caller, ids, query):
        as_of = self.parse_as_of(query.get("as_of"))
        if as_of is None:
            return {"deployment": self.deployment_view(self.deployments[ids["deployment_id"]])}
        return {"deployment": self.deployment_view_at(ids["deployment_id"], as_of)}

    def parse_as_of(self, text):
        """The day of an `as_of` parameter, or None when there is none (stage 3, "Reading the
        past")."""
        if text is None:
            return None
        if not re.fullmatch(r"0|[1-9][0-9]{0,17}", text) or not self.floor <= int(text) <= self.day:
            raise Refusal(422, "validation_failed", "as_of must be a day up to the latest one")
        return int(text)

    def parse_known(self, text, as_of):
        """The cut of a `known` parameter (stage 4, "Reading what was known"): EVERYTHING when
        there is none or nothing was accepted after that day."""
        if text is None:
            return EVERYTHING
        if as_of is None or not re.fullmatch(r"0|[1-9][0-9]{0,17}", text) \
                or not max(as_of, self.frontier) <= int(text) <= self.day:
            raise Refusal(422, "validation_failed", "known must be a day from as_of to the latest")
        return self.cut_for(int(text))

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
        as_of = self.parse_as_of(query.get("as_of"))
        cut = self.parse_known(query.get("known"), as_of)
        if as_of is None:
            keys, record_of = self.keys(), lambda d, a: self.exposures[d][a]
        else:
            keys, found = self.visible_at(as_of, cut)
            record_of = lambda d, a: found[(d, a)]
        rows, more = [], False
        for deployment_id, advisory_id in keys[bisect.bisect_right(keys, after) if after else 0:]:
            record = record_of(deployment_id, advisory_id)
            if (only is not None and deployment_id != only) \
                    or (wanted is not None and record["package"][0] != wanted) \
                    or (caller[0] == "team"
                        and self.deployments[deployment_id]["team_id"] != caller[1]):
                continue
            if len(rows) == limit:
                more = True
                break
            rows.append(self.exposure_view(record, as_of, cut))
        return {"exposures": rows, "has_more": more}

    def get_summary(self, _caller, _ids, query):
        as_of = self.parse_as_of(query.get("as_of"))
        cut = self.parse_known(query.get("known"), as_of)
        day = self.day if as_of is None else as_of
        if as_of is None:
            records = [r for held in self.exposures.values() for r in held.values()]
        else:
            records = self.visible_at(as_of, cut)[1].values()
        count = overdue = exploited_open = risk = 0
        for record in records:
            view = self.exposure_view(record, as_of, cut)
            advisory = self.advisories[record["advisory_id"]]
            count += 1
            overdue += view["overdue"]
            exploited_open += view["exploited"]
            if view["accepted_until"] is None:
                risk += rules.weight(self.setting_at(record["deployment_id"], day, cut)[0],
                                     self.severity_at(advisory, day, cut),
                                     view["exploited"], view["overdue"])
        return {"day": day, "open_exposures": count, "overdue": overdue,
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


def as_exported(value, level):
    """`value` as an earlier stage wrote it: level 3 (stage 3) has none of stage 4's fields,
    level 1 (stage 2) no `requires` either, and level 2 (stage 1) names no ecosystem."""
    gone = STAGE_4_FIELDS + (() if level == 3 else ("requires",) if level == 1
                             else ("requires", "ecosystem"))
    if isinstance(value, dict):
        return {k: as_exported(v, level) for k, v in value.items() if k not in gone}
    if isinstance(value, list):
        return [as_exported(v, level) for v in value]
    return value
