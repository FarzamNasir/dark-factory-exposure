"""Version text and order of each ecosystem (stage-2 spec, "Versions").

`parse(ecosystem, text)` returns a sort key: two texts are the same version exactly when their
keys are equal, and one is older when its key is smaller. It returns None for text that is
not a version of the ecosystem.
"""
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64
_N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_RUN_END = ((0,), 0)


def _plain(text):
    found = _PLAIN.fullmatch(text)
    return tuple(int(part) for part in found.groups()) if found else None


def _wren(text):
    found = _WREN.fullmatch(text)
    if not found:
        return None
    core = tuple(int(part) for part in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    identifiers = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if not re.fullmatch(_N, identifier):
                return None
            identifiers.append((1, int(identifier)))     # numeric: newer than alphanumeric
        else:
            identifiers.append((0, identifier))
    return core, 0, tuple(identifiers)


def _heron(text):
    found = _HERON.fullmatch(text)
    if not found:
        return None
    epoch, release, pre, pre_number, other, other_number = found.groups()
    numbers = [int(part) for part in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()                                    # the shorter release is padded by zeros
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return int(epoch or 0), tuple(numbers), _SUFFIX_RANK[kind], int(number or 0)


def _char_weight(char):
    """crane: `~` < end of a run < letters < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _crane_part(text):
    runs = [((*map(_char_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text) if letters or digits]
    return (*runs, _RUN_END)


def _crane(text):
    found = _CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        return None
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse(ecosystem, text):
    """The sort key of `text` in `ecosystem`, or None when it is not one of its versions."""
    if not isinstance(text, str) or len(text) > LONGEST or not text.isascii():
        return None
    return _PARSERS[ecosystem](text)
