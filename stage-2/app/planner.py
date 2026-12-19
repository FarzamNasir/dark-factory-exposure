"""The patch planner: pick the upgrades that remove the most loss per slot (spec §10, rules 3-4,
and stage 2 "Plans": the upgrades of one non-plain package to one version share a slot).

Every (deployment, package) pair with a closable exposure is a candidate. A candidate's
options are the released, un-yanked, newer versions that close at least one of its
exposures; an option is worth the loss it avoids by acting today rather than at the
deployment's next free window, less the exposure it opens. The planner repeatedly buys the
slot (one plain upgrade, or one package version shared by many deployments) with the most
worth until the slots are gone, then adds, for free, every remaining pair that can join a
bought package version. Slots stay unspent only when no candidate is left (rule 4).
"""
from planner_v1 import exploit_factor, waiting_loss

LOOKAHEAD = 21        # days searched for a deployment's next free window


def next_gap(core, deployment, day):
    """Days from `day` to the deployment's next window after it that is not frozen."""
    for gap in range(1, LOOKAHEAD + 1):
        later = day + gap
        if later % 7 in deployment["windows"] and not core.frozen(deployment["deployment_id"],
                                                                  later):
            return gap
    return LOOKAHEAD


def build_plan(core, day, slots):
    """The plan's upgrades for `day`: dicts naming deployment, ecosystem, package, version."""
    pairs = candidates(core, day)
    chosen = {}                    # pair index -> version key
    bought = set()                 # (package, version key) of the shared slots bought
    left = slots
    while left > 0:
        best = best_purchase(pairs, chosen)
        if best is None:
            break
        _, package, vk, members = best
        for index in members:
            chosen[index] = vk
        if package[0] != "plain":
            bought.add((package, vk))
        left -= 1
    for index, pair in enumerate(pairs):                 # shared slots cost nothing more
        if index in chosen or pair["package"][0] == "plain":
            continue
        joining = [(score, vk) for vk, score in pair["options"].items()
                   if (pair["package"], vk) in bought and score > 0]
        if joining:
            chosen[index] = max(joining)[1]
    upgrades = [(pair["deployment_id"], pair["package"], chosen[index])
                for index, pair in enumerate(pairs) if index in chosen]
    upgrades.sort(key=lambda u: (u[1], u[2], u[0]))
    return [{"deployment_id": d, "ecosystem": p[0], "package": p[1],
             "version": core.version_text(p, vk)} for d, p, vk in upgrades]


def candidates(core, day):
    """One entry per (deployment, package) that can be upgraded today and closes something."""
    pairs = []
    for deployment_id in sorted(core.deployments):
        deployment = core.deployments[deployment_id]
        if day % 7 not in deployment["windows"] or core.frozen(deployment_id, day) \
                or not core.exposures[deployment_id]:
            continue
        gap = next_gap(core, deployment, day)
        by_package = {}
        for advisory_id, exposure in core.exposures[deployment_id].items():
            by_package.setdefault(exposure["package"], []).append(advisory_id)
        for package in sorted(by_package):
            options = score_options(core, deployment, package, by_package[package], day, gap)
            if options:
                pairs.append({"deployment_id": deployment_id, "package": package,
                              "options": options})
    return pairs


def score_options(core, deployment, package, advisory_ids, day, gap):
    """{version key: score} for every upgrade of `package` that closes one of its exposures."""
    running = deployment["packages"][package][1]
    open_ids = frozenset(advisory_ids)
    exposures = core.exposures[deployment["deployment_id"]]
    criticality = deployment["criticality"]
    gone = core.yanked.get(package, ())
    options = {}
    for vk in core.versions[package]:
        if vk <= running or vk in gone:
            continue
        covering = core.covering(package, vk)
        closed = open_ids - covering
        if not closed:
            continue
        options[vk] = (
            sum(waiting_loss(criticality, core.advisories[a], exposures[a]["fix_by"], day, gap)
                for a in sorted(closed))
            - sum(waiting_loss(criticality, core.advisories[a], day + 10 ** 6, day, max(gap, 3))
                  for a in sorted(covering - open_ids)))
    return options


def best_purchase(pairs, chosen):
    """(worth, package, version key, member pair indexes) of the best next slot, or None."""
    shared, best = {}, None
    for index, pair in enumerate(pairs):
        if index in chosen:
            continue
        package = pair["package"]
        if package[0] == "plain":
            vk, score = max((score, vk) for vk, score in pair["options"].items())[::-1]
            offer = (score, (package, vk, pair["deployment_id"]), package, vk, [index])
            best = max(best, offer, key=lambda o: o[:2]) if best else offer
            continue
        for vk, score in pair["options"].items():
            group = shared.setdefault((package, vk), [0, []])
            group[0] += score
            group[1].append(index)
    for (package, vk), (score, members) in shared.items():
        offer = (score, (package, vk, ""), package, vk, members)
        best = max(best, offer, key=lambda o: o[:2]) if best else offer
    return None if best is None else (best[0], best[2], best[3], best[4])
