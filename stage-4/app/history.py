"""Exposures over time (stage 4, "Exposures over time").

Everything the service knows about the past is a list of *moments*: a scan of a deployment, or
a publication, amendment or withdrawal of an advisory. A moment is ordered by its `day`, and
moments of one day by the order the service accepted them (`seq`), so the pair (day, seq)
orders them all. An exposure of a deployment to an advisory holds from the moment its rule 2
starts to hold to the moment it stops; `walk` finds those intervals from the two lists of
moments that matter to the pair, so a scan that arrives late is only a moment inserted into
the list.

Two lists are kept per deployment and per advisory:

- a *timeline*: for every package the deployment ever ran, the moments at which what it runs of
  that package changed, as (day, seq, state) with state = (version text, version key, via) or
  None once the package is gone;
- *coverage*: for every advisory, the moments at which what it covers changed, as
  (day, seq, parsed ranges) with ranges None once it is withdrawn.
"""
from rules import in_range


def apply_scan(timeline, running, day, seq, packages, tops):
    """Add the moments a scan at (day, seq) makes to `timeline`, given what was `running`
    (package -> state) before it, and update `running`. Returns the packages that changed."""
    changed = []
    for package, (text, vk) in packages.items():
        state = (text, vk, tops[package])
        if running.get(package) != state:
            timeline.setdefault(package, []).append((day, seq, state))
            running[package] = state
            changed.append(package)
    for package in [p for p in running if p not in packages]:
        timeline[package].append((day, seq, None))
        del running[package]
        changed.append(package)
    return changed


def build_timeline(scans):
    """(timeline, running after the last scan) of `scans`, sorted [(day, seq, packages, tops)]."""
    timeline, running = {}, {}
    for day, seq, packages, tops in scans:
        apply_scan(timeline, running, day, seq, packages, tops)
    return timeline, running


def truncated(timeline, last):
    """`timeline` as it stood after the moment `last` = (day, seq)."""
    return {package: [m for m in moments if m[:2] <= last] for package, moments in timeline.items()}


def walk(deployment_id, advisory_id, package, changes, coverage):
    """The exposure records of one pair, oldest first, from the moments of what the deployment
    ran of `package` (`changes`) and of what the advisory covers (`coverage`)."""
    records, opened = [], None
    state = ranges = None
    i = j = 0
    while i < len(changes) or j < len(coverage):
        if j == len(coverage) or (i < len(changes) and changes[i][:2] < coverage[j][:2]):
            day, seq, state = changes[i]
            i += 1
        else:
            day, seq, ranges = coverage[j]
            j += 1
        if state is not None and ranges is not None \
                and any(in_range(state[1], r) for r in ranges):
            if opened is None:
                opened = {"deployment_id": deployment_id, "advisory_id": advisory_id,
                          "package": package, "opened_day": day, "closed_day": None,
                          "opened": (day, seq), "closed": None, "updates": []}
                records.append(opened)
            shown = (state[0], state[2])
            if not opened["updates"] or opened["updates"][-1][1:3] != shown:
                opened["updates"].append((day, *shown, (day, seq)))
        elif opened is not None:
            opened["closed_day"], opened["closed"] = day, (day, seq)
            opened = None
    return records


def cut_records(records, last):
    """The records of a pair as they stood after the moment `last` = (day, seq), when every
    moment of the pair that is left out comes after it. Records that did not change are shared."""
    kept = []
    for record in records:
        if record["opened"] > last:
            break
        closed = record["closed"]
        if (closed is None or closed <= last) and record["updates"][-1][3] <= last:
            kept.append(record)
            continue
        still_open = closed is not None and closed > last
        kept.append({**record, "closed": None if still_open else closed,
                     "closed_day": None if still_open else record["closed_day"],
                     "updates": [u for u in record["updates"] if u[3] <= last]})
    return kept
