"""Where the security log ends, as the gateway last saw it.

The log's own chain cannot show that its newest entries were removed: what is left is a
shorter chain that still verifies. So the gateway remembers the last entry it saw, and
that entry must still be somewhere in the log. Later entries are fine, because other
processes append to the log too: the record may lag, and a record that lags is still true.

The gateway process keeps the entry in memory, and on disk for its next start. The file is
under ``crew-log/``, which every agent sandbox hides, and sandboxes that an earlier release
started hide it too. ``trust/`` is not such a place: sandboxes keep it read-write. The log
reaches the disk before the record that names its entry does, so a crash or a power loss
leaves a record that is old, never one that is ahead of the log.

Only the process that holds the gateway lock writes the record (:func:`start`). Any other
process only reads it, and leaves the person's answer beside it (:func:`confirm`).

Nothing here may stop an append or an action: every failure is one line in the gateway log.
What this cannot see: an entry another process wrote that is gone before the gateway looked
(:data:`_EVERY_SECS`), and a change by a process that runs without the sandbox, which can
rewrite the record as well.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from kiro_crew.atomic_write import atomic_write, fsync_dir
from kiro_crew.owner_only_files import mkdirs_owner_only
from kiro_crew.sel_reader import _open_segment_dir, _parse_timestamp
from kiro_crew.sel_rotation import _RETENTION_DAYS, _SEGMENT_KEEP, _segment_seq

if TYPE_CHECKING:
    from kiro_crew.sel import SecurityEventLog

logger = logging.getLogger("kiro_crew.sel")

_FOLDER = ("crew-log", "audit-end")
_RECORD = "end.json"
_ANSWER = "confirmed"
#: How often the gateway looks for what other processes wrote, and writes the record.
_EVERY_SECS = 10.0
#: How far back from the end one look reads for an entry this install signed.
_TAIL_BYTES = 1024 * 1024
#: Entries waiting to be looked for. One that is gone is enough to tell the person.
_MAX_DOUBTS = 32


@dataclass(frozen=True)
class Entry:
    """One log entry. ``start``, ``length`` and ``digest`` are its bytes in the live log;
    ``segment`` is the newest closed segment there was when it was the last entry."""

    hash: str
    time: str
    segment: int = 0
    start: int = 0
    length: int = 0
    digest: str = ""
    from_disk: bool = False

    def in_place(self, fd: int) -> bool:
        return hashlib.sha256(_read_at(fd, self.start, self.length)).hexdigest() == self.digest


@dataclass(frozen=True)
class _Record:
    entry: Entry | None = None
    missing: Entry | None = None


def _read_at(fd: int, start: int, length: int) -> bytes:
    os.lseek(fd, start, os.SEEK_SET)
    data = b""
    while len(data) < length and (part := os.read(fd, length - len(data))):
        data += part
    return data


def _folder(log: SecurityEventLog) -> Path:
    return log._dir.joinpath(*_FOLDER)


def _entry_from(raw: Any) -> Entry | None:
    if not isinstance(raw, dict):
        return None
    hash_, when, segment = raw.get("hash"), raw.get("time"), raw.get("segment")
    if not (isinstance(hash_, str) and hash_ and isinstance(when, str)):
        return None
    return Entry(hash_, when, segment if isinstance(segment, int) else 0, from_disk=True)


def _load(log: SecurityEventLog) -> _Record:
    """The record on disk; empty when there is none yet or it cannot be read."""
    try:
        raw = json.loads((_folder(log) / _RECORD).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return _Record()
    except (OSError, ValueError):
        logger.warning("SEL: the record of the log's end cannot be read", exc_info=True)
        return _Record()
    if not isinstance(raw, dict):
        return _Record()
    return _Record(_entry_from(raw.get("entry")), _entry_from(raw.get("missing")))


def _answer(log: SecurityEventLog) -> str:
    try:
        return (_folder(log) / _ANSWER).read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return ""


def _signed(log: SecurityEventLog, line: bytes) -> dict | None:
    try:
        data = json.loads(line)
        return data if isinstance(data, dict) and log._record_signature_matches(data) else None
    except Exception:  # whatever a line holds, it must not end the search for the others
        return None


def _last_entry(log: SecurityEventLog, fd: int, size: int) -> Entry | None:
    """The last entry this install signed, from the last :data:`_TAIL_BYTES` of the log."""
    reach = 16 * 1024
    while True:
        start = max(size - reach, 0)
        lines = _read_at(fd, start, size - start).splitlines(keepends=True)
        end = size
        for line in reversed(lines[1:] if start else lines):
            data = _signed(log, line)
            if data is not None:
                digest = hashlib.sha256(line).hexdigest()
                when = str(data.get("timestamp", ""))
                return Entry(data["entry_hash"], when, 0, end - len(line), len(line), digest)
            end -= len(line)
        if not start or reach >= _TAIL_BYTES:
            return None
        reach *= 4


def _in_file(log: SecurityEventLog, handle: Any, entry: Entry) -> bool:
    needle = entry.hash.encode()
    for line in handle:
        # The next entry names this hash too, as the one before it.
        if needle in line and (_signed(log, line) or {}).get("entry_hash") == entry.hash:
            return True
    return False


def _in_log(log: SecurityEventLog, entry: Entry) -> bool | None:
    """Whether *entry* is anywhere in the log; ``None`` when part of it cannot be read now.

    The live log first: a rotation during the search moves the entry to a segment, and the
    segments are listed after.
    """
    unread = False
    try:
        handle = log._reader_handle(log._path, binary=True)
        if handle is not None:
            with handle:
                if _in_file(log, handle, entry):
                    return True
        else:
            unread = os.path.lexists(log._path) or not log._dir.is_dir()
        pin, absent = _open_segment_dir(log._segment_dir)
        if pin is None:
            return None if unread or not absent else False
        try:
            os.listdir(log._segment_dir)  # raises where the listing below reads as empty
            for path in reversed(log._segments_oldest_first(pin=pin)):
                handle = log._reader_handle(path, binary=True, pin=pin)
                if handle is None:
                    unread = unread or os.path.lexists(path)
                    continue
                with handle:
                    if _in_file(log, handle, entry):
                        return True
        finally:
            pin.close()
    except OSError:
        return None
    return None if unread else False


def _retention_took(log: SecurityEventLog, entry: Entry) -> bool:
    """Whether the log's own clean-up accounts for *entry* being gone.

    By age, always. By count only for an entry from disk: while the gateway runs, it looks
    far more often than the log can fill every segment it keeps.
    """
    written = _parse_timestamp(entry.time)
    if written and written < datetime.now(tz=timezone.utc) - timedelta(days=_RETENTION_DAYS):
        return True
    if not entry.from_disk:
        return False
    kept = [_segment_seq(path) for path in log._segments_oldest_first()]
    return len(kept) >= _SEGMENT_KEEP and kept[0] > entry.segment + 1


def _is_gone(log: SecurityEventLog, entry: Entry) -> bool | None:
    found = _in_log(log, entry)
    return found if found is None else not found and not _retention_took(log, entry)


class EndWatch:
    """The gateway's memory of where its log ends. :meth:`look` runs on one thread."""

    def __init__(self, log: SecurityEventLog) -> None:
        self._log = log
        self._saved = _load(log)
        self.missing = self._saved.missing
        # Guarded by the log's own ``_lock``, as the append path uses them.
        self._last: Entry | None = None
        self._doubts = [self._saved.entry] if self._saved.entry else []
        self._seen: tuple[int, ...] = ()
        self._look_lock = threading.Lock()
        self._warned = False

    def _warn(self) -> None:
        if not self._warned:
            self._warned = True
            logger.warning("SEL: the end of the log could not be recorded", exc_info=True)

    def before_append(self, fd: int) -> None:
        """The log is about to grow: is the last entry we know where it was?"""
        try:
            self._check(fd)
        except Exception:
            self._warn()

    def after_append(self, line: bytes, end: int) -> None:
        """*line* was just written and ends at byte *end*."""
        try:
            data = json.loads(line)
            digest = hashlib.sha256(line).hexdigest()
            start = end - len(line)
            self._last = Entry(data["entry_hash"], data["timestamp"], 0, start, len(line), digest)
        except Exception:
            self._warn()

    def _check(self, fd: int | None) -> None:
        last = self._last
        if last is not None and (fd is None or not last.in_place(fd)):
            self._last = None
            if len(self._doubts) < _MAX_DOUBTS:
                self._doubts.append(last)

    def look(self) -> None:
        """Take in what other processes wrote, look for what moved, and save the record."""
        with self._look_lock:
            try:
                self._look()
                self._warned = False
            except Exception:
                self._warn()

    def _look(self) -> None:
        log = self._log
        answer = _answer(log)
        if not answer and not self._doubts and self._seen == self._identity():
            return
        fd: int | None = None
        try:
            with log._chain_lock(), log._lock:
                seen = self._identity()
                try:
                    flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_BINARY", 0)
                    fd = os.open(log._path, flags)
                except FileNotFoundError:
                    pass
                self._check(fd)
                if fd is not None:
                    size = os.fstat(fd).st_size
                    last = self._last
                    if last is None or last.start + last.length != size:
                        self._last = _last_entry(log, fd, size) or last
                segments = log._segments_oldest_first()
                newest = _segment_seq(segments[-1]) if segments else 0
                entry = self._last and replace(self._last, segment=newest)
                doubts, self._doubts = self._doubts, []
            unsure = []
            confirmed = False
            for doubt in doubts:
                gone = _is_gone(log, doubt)
                if gone is None:  # by the next look, retention may have taken it
                    unsure.append(replace(doubt, from_disk=True, segment=newest))
                elif gone:
                    self.missing = doubt
                    logger.warning("SEL: the entry written at %s is gone", doubt.time)
            if unsure:
                entry = self._saved.entry  # the record keeps naming what is still looked for
                with log._lock:
                    self._doubts = (unsure + self._doubts)[:_MAX_DOUBTS]
            if self.missing is not None and self.missing.hash == answer:
                confirmed, self.missing = True, None
            self._save(_Record(entry, self.missing), fd)
        finally:
            if fd is not None:
                os.close(fd)
        if answer and not unsure:
            (_folder(log) / _ANSWER).unlink(missing_ok=True)
        if confirmed:
            log.log_api_access(
                caller="cli", operation="sel.end.confirm", outcome="confirmed", source="cli"
            )
        self._seen = seen

    def _identity(self) -> tuple[int, ...]:
        try:
            st = os.stat(self._log._path)
        except FileNotFoundError:
            return ()
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    def _save(self, record: _Record, fd: int | None) -> None:
        if record == self._saved:
            return
        if fd is not None:  # the log first, outside its locks: a slow disk holds no writer
            os.fsync(fd)
            fsync_dir(self._log._dir, best_effort=True)
        keep = ("hash", "time", "segment")
        body = {
            name: entry and {k: v for k, v in asdict(entry).items() if k in keep}
            for name, entry in (("entry", record.entry), ("missing", record.missing))
        }
        folder = _folder(self._log)
        mkdirs_owner_only(folder)
        atomic_write(folder / _RECORD, json.dumps(body) + "\n", fsync=True, mode=0o600)
        self._saved = record


_wake = threading.Event()
_stop = threading.Event()
_looked = threading.Condition()
_looks = 0


def start() -> threading.Thread:
    """Keep the record until :func:`stop`, for the process that holds the gateway lock."""
    _stop.clear()
    thread = threading.Thread(target=_run, name="sel-end", daemon=True)
    thread.start()
    return thread


def stop(thread: threading.Thread) -> None:
    """End what :func:`start` began: once the lock is let go, another gateway may write."""
    _stop.set()
    _wake.set()
    thread.join(_EVERY_SECS)


def _run() -> None:
    from kiro_crew.sel import sel

    global _looks
    log: SecurityEventLog | None = None
    while not _stop.is_set():
        try:
            log = sel()
            if getattr(log, "_initialized", False):  # not a stand-in for a log that cannot open
                if log._end is None:
                    log._end = EndWatch(log)
                log._end.look()
        except Exception:
            logger.warning("SEL: the end of the log could not be recorded", exc_info=True)
        with _looked:
            _looks += 1
            _looked.notify_all()
        _wake.wait(_EVERY_SECS)
        _wake.clear()
    if log is not None:
        log._end = None


def flush_and_record(log: SecurityEventLog, timeout: float) -> None:
    """Write what is queued, then record the end, before the gateway goes: *timeout* in all."""
    deadline = time.monotonic() + timeout
    log.flush(timeout=timeout)
    with _looked:
        # A look under way may have begun before the last entry, so wait for the one after.
        for target in (_looks + 1, _looks + 2):
            _wake.set()
            if not _looked.wait_for(lambda: _looks >= target, deadline - time.monotonic()):
                return


def missing_entry(log: SecurityEventLog) -> Entry | None:
    """The entry the gateway saw last that is gone from the log, unless a person confirmed it.

    ``None`` too where the record cannot be seen, as inside an agent's sandbox. BLOCKING.
    """
    if log._end is not None:
        log._end.look()
        return log._end.missing
    record = _load(log)
    missing = record.missing
    if record.entry is not None and _is_gone(log, record.entry):
        missing = record.entry
    return missing if missing is not None and missing.hash != _answer(log) else None


def open_missing() -> Entry | None:
    """What the gateway's own last look found missing. Reads memory only."""
    from kiro_crew.sel import SecurityEventLog

    end = getattr(SecurityEventLog._instance, "_end", None)
    return end.missing if end is not None else None


def confirm(log: SecurityEventLog) -> bool:
    """Leave the person's answer for the gateway. False when there is nothing to confirm."""
    missing = missing_entry(log)
    if missing is None:
        return False
    atomic_write(_folder(log) / _ANSWER, missing.hash + "\n", fsync=True, mode=0o600)
    return True


def describe(entry: Entry) -> str:
    """What was seen, in words that claim no cause."""
    written = _parse_timestamp(entry.time)
    when = f" at {written.astimezone():%Y-%m-%d %H:%M}" if written else ""
    return (
        f"The end of the security log is missing. An entry written{when} was there before "
        "and is not there now. It may have been removed, or an older copy of the log may "
        "have been put back. Kiro Crew keeps working and keeps recording. If you know why, "
        "confirm it in a terminal: kirocrew security verify --accept-end"
    )
