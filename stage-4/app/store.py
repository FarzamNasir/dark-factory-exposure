"""The service: one Core behind one lock, a write-ahead log, export and import.

Every loggable request is appended to the log and fsynced before its response is sent, so
a response that left the process is true after any restart. The log is the whole state:
replaying it on a fresh Core rebuilds it, and the export document is the same log.
"""
import hashlib
import json
import os
import threading

import validate
from core import FLOOR_PATH, FRONTIER_PATH, STRICT_PATH, Core

FORMAT = "exposure-stage-4/log-1"
# What earlier stages export, and which answer shape each gave (see Core.legacy).
EARLIER_FORMATS = {"exposure-stage-3/log-1": 3, "exposure-stage-2/log-1": 1,
                   "exposure-stage-1/log-1": 2}
FLOORED = (1, 2)       # documents of stages that kept no past to read: see Core.floor


class ImportRefused(Exception):
    """The document is not one this service produced."""


def digest(entries):
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":"))
                          .encode()).hexdigest()


def replay(entries, legacy=0):
    """(a fresh Core after `entries`, the entries with the answer each gave). Each entry is
    checked to answer as it did when logged; an entry that kept its answer repeats it. With
    `legacy` the entries are an earlier stage's: their answers are re-made as that stage gave
    them, scans and `known` before the export's last day are refused (`Core.frontier`), and
    when that stage kept no past the past before it cannot be read either (`Core.floor`)."""
    core, kept = Core(), []

    def mark(path, body):
        core.handle("POST", path, None, None, body)
        kept.append({"path": path, "token": None, "key": None, "body": body, "status": 204})

    for index, entry in enumerate(entries):
        forced = (entry["status"], entry["answer"]) if "answer" in entry else None
        status, answer, loggable = core.handle("POST", entry["path"], entry.get("token"),
                                               entry.get("key"), entry["body"], forced=forced)
        if status != entry["status"] or not loggable:
            raise ImportRefused("the log does not replay")
        core.legacy = legacy
        kept.append(entry if entry["path"] == "/_test/reset" or "answer" in entry
                    else {**entry, "answer": answer} if legacy else entry)
        if legacy and index == 0:
            mark(STRICT_PATH, None)             # earlier stages took no late scan
    core.legacy = 0
    if legacy:
        mark(FRONTIER_PATH, core.day)
        if legacy in FLOORED:
            mark(FLOOR_PATH, core.day)
    return core, kept


REQUIRED = {"path", "token", "key", "body", "status"}


def check_entries(entries):
    if not isinstance(entries, list) or not entries:
        raise ImportRefused("empty log")
    for entry in entries:
        if not isinstance(entry, dict) or not REQUIRED <= set(entry) <= REQUIRED | {"answer"} \
                or not isinstance(entry["path"], str) or not isinstance(entry["status"], int):
            raise ImportRefused("malformed entry")
    if entries[0]["path"] != "/_test/reset":
        raise ImportRefused("log must start with a reset")


class Service:
    """Thread-safe front of the Core with durability."""

    def __init__(self, folder):
        self.lock = threading.Lock()
        self.folder = folder
        os.makedirs(folder, exist_ok=True)
        self.path = os.path.join(folder, "log.jsonl")
        self.core, self.entries = Core(), []
        self.load()
        self.log = open(self.path, "ab", buffering=0)

    def load(self):
        if not os.path.exists(self.path):
            return
        with open(self.path, "rb") as handle:
            data = handle.read()
        good = 0
        for line in data.split(b"\n")[:-1]:      # a torn last line was never answered
            self.entries.append(json.loads(line))
            good += len(line) + 1
        if good != len(data):
            with open(self.path, "r+b") as handle:
                handle.truncate(good)
        if self.entries:
            self.core, _ = replay(self.entries)

    def append(self, entry):
        self.log.write(json.dumps(entry, separators=(",", ":")).encode() + b"\n")
        os.fsync(self.log.fileno())
        self.entries.append(entry)

    def rewrite(self, entries):
        """Atomically make `entries` the whole log."""
        temp = self.path + ".new"
        with open(temp, "wb") as handle:
            for entry in entries:
                handle.write(json.dumps(entry, separators=(",", ":")).encode() + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        self.log.close()
        os.replace(temp, self.path)
        self.log = open(self.path, "ab", buffering=0)
        self.entries = list(entries)

    def request(self, method, path, token, key, body, query):
        """(status, body) of one request, durable before it returns."""
        with self.lock:
            if path == "/_test/export" and method == "GET":
                return 200, {"format": FORMAT, "log": self.entries,
                             "digest": digest(self.entries)}
            if path == "/_test/import" and method == "POST":
                return self.restore(body)
            status, answer, loggable = self.core.handle(method, path, token, key, body, query)
            if loggable:
                entry = {"path": path, "token": token, "key": key, "body": body, "status": status}
                if path == "/plans":
                    entry["answer"] = answer      # a plan is never recomputed to something else
                if path == "/_test/reset":
                    self.rewrite([entry])
                else:
                    self.append(entry)
            return status, answer

    def restore(self, document):
        try:
            if body_is_bad(document) or document.get("format") not in (FORMAT, *EARLIER_FORMATS) \
                    or set(document) != {"format", "log", "digest"}:
                raise ImportRefused("not an export of this service")
            check_entries(document["log"])
            if document["digest"] != digest(document["log"]):
                raise ImportRefused("digest mismatch")
            core, entries = replay(document["log"], legacy=EARLIER_FORMATS.get(document["format"], 0))
        except (ImportRefused, KeyError, TypeError, ValueError, AttributeError):
            return 422, {"error": {"code": "validation_failed",
                                   "message": "not a document this service exported"}}
        self.rewrite(entries)
        self.core = core
        return 204, None


def body_is_bad(document):
    return document is validate.Invalid or not isinstance(document, dict)
