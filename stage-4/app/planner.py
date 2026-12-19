"""The patch planner (spec §10 and the stage-2/3 plan rules): spend the slots on the upgrades
that remove the most loss per slot.

The unit of choice is a *bundle* (see bundles.py): the upgrades of one deployment that have
to move together. Bundles of different deployments that move the same non-plain package
versions share their slots, so bundles are grouped by those shared moves and bought
group by group, best loss avoided per slot first. Slots stay unspent only when no bundle
that fits is left (rule 4); a bundle that costs nothing extra is always added.
"""
import time

from bundles import Site
from planner_v1 import exploit_factor, waiting_loss  # noqa: F401  (re-exported for callers)

TIME_BUDGET = 0.45     # seconds of searching after which no further bundles are looked for
LOOKAHEAD = 21        # days searched for a deployment's next free window
RECENT = 3            # days back in which a plan that was not carried out marks its team
STALLED_WORTH = 0.2   # share of its worth an upgrade keeps when its team seems to be stalled
MIN_EVIDENCE = 2      # planned upgrades of a team, none carried out, that mark it as stalled


def next_gap(core, deployment, day):
    """Days from `day` to the deployment's next window after it that is not frozen."""
    for gap in range(1, LOOKAHEAD + 1):
        later = day + gap
        if later % 7 in deployment["windows"] and not core.frozen(deployment["deployment_id"],
                                                                  later):
            return gap
    return LOOKAHEAD


def stalled_teams(core, day):
    """Teams that carried out none of at least MIN_EVIDENCE upgrades of their latest plan of
    the last RECENT days. A team may fail to carry out upgrades for some days at a time (stage
    4, "Upgrades that fail"), so its slots are better spent on other teams for now. The
    deployment shows no change when an upgrade fails, so an upgrade is carried out when the
    deployment runs the version, or a newer one."""
    recent = [d for d in core.plans if day - RECENT <= d < day]
    if not recent:
        return set()
    done, planned = {}, {}
    for deployment_id, package, version in core.plans[max(recent)]:
        team = core.deployments[deployment_id]["team_id"]
        running = core.deployments[deployment_id]["packages"].get(package)
        planned[team] = planned.get(team, 0) + 1
        done[team] = done.get(team, 0) + (running is not None and running[1] >= version)
    return {team for team, count in planned.items() if count >= MIN_EVIDENCE and not done[team]}


def worth(core, site, bundle, deployment, day, gap, losses):
    """Loss avoided by carrying out `bundle` today rather than at the next free window, less
    the exposure it opens. `losses` memoises the loss of each advisory for this deployment."""
    exposures = core.exposures[site.deployment_id]
    criticality = deployment["criticality"]
    total = 0.0
    for move in bundle:
        if move not in losses:
            package, version = move
            now = core.covering(package, site.running[package])
            later = core.covering(package, version)
            losses[move] = sum(
                waiting_loss(criticality, core.advisories[a], core.fix_by_now(exposures[a]),
                             day, gap)
                for a in sorted(now - later - site.accepted)) - sum(
                waiting_loss(criticality, core.advisories[a], day + 10 ** 6, day, max(gap, 3))
                for a in sorted(later - now))
        total += losses[move]
    return total


class Offer:
    """Bundles that share their non-plain moves: bought together at one price."""

    def __init__(self, shared):
        self.shared = shared                  # frozenset of (package, version): one slot each
        self.members = []                     # (-worth, deployment id, bundle key, bundle, plain)
        self.ordered = True

    def add(self, entry):
        self.members.append(entry)
        self.ordered = False

    def drop(self, deployment_id):
        self.members = [m for m in self.members if m[1] != deployment_id]

    def pick(self, bought, left):
        """(taken members, slots spent, total worth), or None when nothing fits."""
        spent = len(self.shared - bought)
        if spent > left:
            return None
        if not self.ordered:
            self.members.sort(key=lambda m: m[:3])
            self.ordered = True
        taken, total, used = [], 0.0, set()
        for negative, deployment_id, _, bundle, plain in self.members:
            if deployment_id not in used and spent + plain <= left:
                used.add(deployment_id)
                spent += plain
                taken.append((deployment_id, bundle))
                total -= negative
        return (taken, spent, total) if taken else None


class Market:
    """Every bundle on offer today, grouped into offers by the slots they share."""

    def __init__(self, core, day):
        self.core, self.day = core, day
        self.sites, self.context, self.offers, self.listed = {}, {}, {}, {}
        self.losses = {}
        self.stalled = stalled_teams(core, day)
        self.deadline = time.monotonic() + TIME_BUDGET     # a plan must answer within a second

    def add_site(self, site, deployment, gap):
        deployment_id = site.deployment_id
        self.sites[deployment_id] = site
        self.context[deployment_id] = (deployment, gap)
        self.losses[deployment_id] = {}
        self.list_bundles(deployment_id)

    def list_bundles(self, deployment_id, every=False):
        """(Re)list the bundles still possible for a deployment. The time budget only limits
        the search for good bundles; the exhaustive search that rule 4 needs (`every`) is never
        cut short."""
        for shared in self.listed.pop(deployment_id, ()):
            self.offers[shared].drop(deployment_id)
        site = self.sites[deployment_id]
        deployment, gap = self.context[deployment_id]
        keys = set()
        for bundle in (site.bundles(every) if every or time.monotonic() < self.deadline
                       else ()):
            shared = frozenset(m for m in bundle if m[0][0] != "plain")
            value = worth(self.core, site, bundle, deployment, self.day, gap,
                          self.losses[deployment_id])
            if value > 0 and deployment["team_id"] in self.stalled:
                value *= STALLED_WORTH
            offer = self.offers.setdefault(shared, Offer(shared))
            offer.add((-value, deployment_id, tuple(sorted(bundle)), bundle,
                       len(bundle) - len(shared)))
            keys.add(shared)
        self.listed[deployment_id] = keys

    def best(self, bought, left):
        """(rank, shared, picked) of the offer with the most worth per slot, or None."""
        best = None
        for shared, offer in self.offers.items():
            picked = offer.pick(bought, left) if offer.members else None
            if picked is None:
                continue
            _, spent, total = picked
            rank = (spent == 0, total / spent if spent else total, total, sorted(shared))
            if best is None or rank > best[0]:
                best = (rank, shared, picked)
        return best


def build_plan(core, day, slots):
    """The plan's upgrades for `day`: dicts naming deployment, ecosystem, package, version."""
    market = Market(core, day)
    for deployment_id in sorted(core.deployments):
        deployment = core.deployments[deployment_id]
        if day % 7 in deployment["windows"] and not core.frozen(deployment_id, day) \
                and core.exposures[deployment_id]:
            market.add_site(Site(core, deployment_id, day), deployment,
                            next_gap(core, deployment, day))
    plan, bought, left = [], set(), slots
    exhaustive = False
    while True:
        best = market.best(bought, left)
        if best is None and left > 0 and not exhaustive:
            exhaustive = True                      # rule 4: look at every bundle there is
            for deployment_id in market.sites:
                market.list_bundles(deployment_id, True)
            continue
        if best is None:
            break
        _, shared, (taken, spent, total) = best
        if total <= 0 and left == 0:
            break                                  # nothing is forced and nothing is gained
        bought |= shared
        left -= spent
        for deployment_id, bundle in taken:
            plan.append((deployment_id, bundle))
            market.sites[deployment_id].choose(bundle)
        for deployment_id in {d for d, _ in taken}:
            market.list_bundles(deployment_id, exhaustive)
    return [{"deployment_id": d, "ecosystem": p[0], "package": p[1],
             "version": core.version_text(p, vk)}
            for d, bundle in sorted(plan, key=lambda e: e[0])
            for p, vk in sorted(bundle)]
