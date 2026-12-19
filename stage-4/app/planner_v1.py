"""The stage-1 planner, kept verbatim in behaviour: it re-creates the plans a stage-1 export
answered when such an export is imported (a plan a service has answered is never recomputed
to something else).

The patch planner: pick the upgrades that remove the most loss per slot (spec §10, rules 3-4).

Every candidate is one (deployment, package) pair moved to the released version that closes
the most weight; candidates are ranked by the loss avoided by acting today instead of waiting
for the deployment's next window, and the best `slots` are taken. Rule 4 holds because every
pair with a closable exposure is a candidate, so slots stay empty only when none is left.
"""
import bisect

EXPECTED_EXPLOIT_SHARE = 0.5     # how much of an advisory's likelihood we count as exploit risk


def next_gap(windows, day):
    """Days from `day` to the deployment's next window after it (1 to 7)."""
    return min((w - day) % 7 or 7 for w in windows)


def exploit_factor(advisory, day):
    """10 once exploited, else the expected factor given the advisory's likelihood."""
    exploited = advisory["exploited_day"]
    if exploited is not None and exploited <= day:
        return 10.0
    return 1.0 + 9.0 * EXPECTED_EXPLOIT_SHARE * advisory["likelihood"] / 1000


def waiting_loss(criticality, advisory, fix_by, day, days):
    """Weight an exposure adds over `days` days starting on `day` if it stays open."""
    base = criticality * advisory["severity"] * exploit_factor(advisory, day)
    late = sum(1 for t in range(day, day + days) if t > fix_by)
    return base * (days + 4 * late)


def build_plan(core, day, slots):
    """The plan's upgrades for `day`, best first."""
    candidates = []
    for deployment_id, deployment in core.deployments.items():
        if day % 7 not in deployment["windows"] or not core.exposures.get(deployment_id):
            continue
        gap = next_gap(deployment["windows"], day)
        by_package = {}
        for advisory_id, exposure in core.exposures[deployment_id].items():
            by_package.setdefault(exposure["package"], []).append(advisory_id)
        for package, advisory_ids in by_package.items():
            best = best_upgrade(core, deployment, package, advisory_ids, day, gap)
            if best:
                candidates.append((-best[0], deployment_id, package, best[1]))
    candidates.sort(key=lambda c: (c[0], c[1], c[2]))
    return [{"deployment_id": d, "package": p[1], "version": core.version_text(p, vt)}
            for _, d, p, vt in candidates[:slots]]


def best_upgrade(core, deployment, package, advisory_ids, day, gap):
    """(score, version tuple) of the best released upgrade of `package` that closes at least
    one of its exposures, or None."""
    running = deployment["packages"][package][1]
    open_ids = frozenset(advisory_ids)
    exposures = core.exposures[deployment["deployment_id"]]
    criticality = deployment["criticality"]
    versions = core.versions[package]
    best = None
    for vt in versions[bisect.bisect_right(versions, running):]:
        covering = core.covering(package, vt)
        closed = open_ids - covering
        if not closed:
            continue
        score = sum(waiting_loss(criticality, core.advisories[a], core.fix_by_now(exposures[a]), day, gap)
                    for a in closed)
        score -= sum(waiting_loss(criticality, core.advisories[a], day + 10 ** 6, day, max(gap, 3))
                     for a in covering - open_ids)
        if best is None or (score, vt) > best:
            best = (score, vt)
    return best
