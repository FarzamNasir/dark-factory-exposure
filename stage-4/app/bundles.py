"""What one deployment can be upgraded to on one day, requirements included (stage 3, rule 3).

A *bundle* is a set of upgrades of one deployment, at most one per package, that leaves every
requirement of an upgraded package and every requirement on an upgraded package holding once
all of them are carried out together, and that closes at least one open exposure.
"""
from rules import in_range

NODE_LIMIT = 4000        # search steps allowed for one deployment on one day (not exhaustive)
FANOUT = 3               # versions tried per repair when the search is not exhaustive
SAME_EFFECT = 3          # versions with the same effect on advisories tried as a start


def holds(version, wanted):
    """Whether a requirement's range `wanted` holds for the version running (None: nothing)."""
    return version is not None and in_range(version, wanted)


class Site:
    """One deployment on the plan's day: what it runs, what it may move to, and its bundles."""

    def __init__(self, core, deployment_id, day):
        self.core = core
        self.deployment_id = deployment_id
        deployment = core.deployments[deployment_id]
        self.running = {p: vk for p, (_, vk) in deployment["packages"].items()}
        self.exposed = {}                  # package -> open advisory ids not accepted on `day`
        self.accepted = set()              # open advisory ids accepted on `day`
        for advisory_id, record in core.exposures[deployment_id].items():
            if core.accepted_until(deployment_id, advisory_id, day) is None:
                self.exposed.setdefault(record["package"], set()).add(advisory_id)
            else:
                self.accepted.add(advisory_id)
        self.done = {}                                     # package -> version already planned
        self._newer = {}
        self.needers = {}              # package -> [(running package needing it, range)]
        for holder, version in self.running.items():
            for _, needed, wanted in self.requirements(holder, version):
                self.needers.setdefault(needed, []).append((holder, wanted))

    def newer(self, package):
        """Released, un-yanked versions newer than the running one, newest first."""
        if package not in self._newer:
            running, gone = self.running[package], self.core.yanked.get(package, ())
            self._newer[package] = [vk for vk in reversed(self.core.versions[package])
                                    if vk > running and vk not in gone]
        return self._newer[package]

    def closers(self, package, every=True):
        """The versions `package` may move to that close at least one of its exposures,
        newest first. Unless `every`, only the newest few of those that make the same difference
        to the advisories it is exposed to."""
        open_ids = self.exposed[package]
        found, kept = [], {}
        for vk in self.newer(package):
            covering = self.core.covering(package, vk)
            if not open_ids - covering:
                continue
            same = kept.setdefault(covering, [])
            if every or len(same) < SAME_EFFECT:
                same.append(vk)
                found.append(vk)
        return found

    def requirements(self, package, version):
        return self.core.requires.get((package, version), ())

    def violation(self, chosen):
        """The first requirement left broken by `chosen` (package -> version, on top of what
        is planned already), as (holder, required package, range), or None. Only requirements
        of or on a chosen package can break: the others are as they were."""
        final = {**self.running, **chosen}
        for package, version in chosen.items():
            for _, needed, wanted in self.requirements(package, version):
                if not holds(final.get(needed), wanted):
                    return package, needed, wanted
            for holder, wanted in self.needers.get(package, ()):
                if holder not in chosen and not holds(version, wanted):
                    return holder, package, wanted
        return None

    def bundles(self, every=False):
        """The bundles that can be added to what is planned already, as frozensets of
        (package, version). With `every` the search is exhaustive;
        otherwise it starts from the few best versions of each exposed package."""
        found, seen, budget = set(), set(), [float("inf") if every else NODE_LIMIT]

        def search(extra):
            state = frozenset(extra.items())
            if state in seen or budget[0] <= 0:
                return
            seen.add(state)
            budget[0] -= 1
            chosen = {**self.done, **extra}
            problem = self.violation(chosen)
            if problem is None:
                found.add(state)
                return
            holder, needed, wanted = problem
            tried = 0
            if needed in self.running and needed not in chosen:
                for vk in self.newer(needed):
                    if in_range(vk, wanted) and (every or tried < FANOUT):
                        tried += 1
                        search({**extra, needed: vk})
            tried = 0
            if holder not in chosen:
                for vk in self.newer(holder):
                    if self.accepts(holder, vk, needed, chosen) and (every or tried < FANOUT):
                        tried += 1
                        search({**extra, holder: vk})

        for package in sorted(self.exposed):
            if package not in self.done:
                for vk in self.closers(package, every):
                    search({package: vk})
        return found

    def accepts(self, holder, version, needed, chosen):
        """Whether `holder` at `version` is content with `needed` as `chosen` leaves it."""
        final = {**self.running, **chosen}
        return all(holds(final.get(needed), wanted)
                   for _, name, wanted in self.requirements(holder, version) if name == needed)

    def choose(self, bundle):
        self.done.update(dict(bundle))
        for package in bundle_packages(bundle):
            self._newer.pop(package, None)


def bundle_packages(bundle):
    return [package for package, _ in bundle]
