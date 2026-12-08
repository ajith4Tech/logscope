from __future__ import annotations

import functools
import json
import logging
import math
import re
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .actions import step_execution_fields
from .config import AppConfig, InsightsConfig
from .parser import message_template  # also re-exported: insights.message_template
from .storage import SQLITE_BUSY_TIMEOUT_SECS

logger = logging.getLogger(__name__)

# Consecutive summarization failures before an anomaly is marked failed
# (shown as "AI error" in the UI) instead of being retried every tick, so a
# persistently failing anomaly cannot block newer ones from the per-tick quota.
_MAX_AI_ATTEMPTS_PER_ANOMALY = 3

# Rows read to build one anomaly's evidence (sample timestamps and up to five
# distinct messages). Counts always come from SQL aggregates, not from these.
_SAMPLE_SCAN_ROWS = 500
# Baseline windows are aggregated in slices of this many hours so no single
# query holds the database for the whole multi-day window.
_BASELINE_SLICE_HOURS = 24
_RULE_KEY_SQL_FUNCTION = "logscope_rule_key"
# Template grouping for message_frequency: parser.message_template (the full
# pattern normalizer), so lines that differ only in variable parts (IPs,
# timestamps, numbers) collapse into one key. It is stored per record at
# ingest (records.template) and counted per hour (template_counts_hourly), so
# detection never calls it per row; the SQL function only fills in rows an
# older version wrote, until the background backfill has reached them.
# rule_key_of (raw text, intentionally) stays for Falco rule-name grouping only.
_TEMPLATE_SQL_FUNCTION = "logscope_message_template"
_TEMPLATE_SQL = f"COALESCE(template, {_TEMPLATE_SQL_FUNCTION}(message))"

# Ports of the UI's message-normalization (webapp/ui/app.js ruleKeyOf) so the
# grouping keys used for anomaly detection are identical to the ones used for
# the viewer's dedupe feature. Parity is pinned by test_insights.py.
_FALCO_EVENT_TIME_RE = re.compile(r"\b\d{2}:\d{2}:\d{2}\.\d+:\s*")
# Target workload of a Falco event, read from its output fields when present
# (k8s.ns=/k8s.pod= or the .name variants), so new_falco_rule can honour the
# per-namespace cold-start grace. Absent fields -> no suppression.
_FALCO_NS_RE = re.compile(r"\bk8s\.ns(?:\.name)?=([a-z0-9][a-z0-9-]*)")
_FALCO_POD_RE = re.compile(r"\bk8s\.pod(?:\.name)?=([a-z0-9][a-z0-9.-]*)")

# Falco's own start-up/lifecycle output, which is never a rule event and so is
# not a "new Falco rule": the Falco pod's init/sidecar containers (kernel
# driver install, rules-artifact install and follow; Falco rule alerts come
# only from the engine container) and the engine's start-up banner
# ("Mon Nov 23 06:26:27 2026: Falco version: ..."). Engine health lines
# (syscall event drops, blocked outputs) are kept: they mean Falco went blind.
_FALCO_LIFECYCLE_CONTAINERS = ("falco-driver-loader", "falcoctl-artifact-install", "falcoctl-artifact-follow")
_FALCO_STARTUP_BANNER_GLOB = (
    "[A-Z][a-z][a-z] [A-Z][a-z][a-z] [0-9 ][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9] [0-9][0-9][0-9][0-9]: Falco version: *"
)
_FALCO_RULE_EVENTS_SQL = (
    " AND scope='security'"
    f" AND container NOT IN ({', '.join(repr(c) for c in _FALCO_LIFECYCLE_CONTAINERS)})"
    f" AND message NOT GLOB '{_FALCO_STARTUP_BANNER_GLOB}'"
)


def rule_key_of(message: str) -> str:
    text = str(message or "")
    text = _FALCO_EVENT_TIME_RE.sub("", text)
    detail_index = text.find(" | ")
    if detail_index > 0 and "=" in text[detail_index:]:
        text = text[:detail_index]
    return text


def falco_target(message: str) -> tuple[str | None, str | None]:
    """(namespace, pod) a Falco event concerns, from its k8s output fields."""
    text = str(message or "")
    ns = _FALCO_NS_RE.search(text)
    pod = _FALCO_POD_RE.search(text)
    return (ns.group(1) if ns else None, pod.group(1) if pod else None)


def is_spike(current: int, baseline: float, multiplier: float, min_count: int) -> bool:
    """Spike when current >= multiplier*baseline AND current >= min_count.

    The min_count floor prevents alerting on tiny namespaces; when the
    baseline is 0 the floor alone decides, so brand-new activity must still
    cross min_count before it is called a spike.
    """
    if current < min_count:
        return False
    return baseline <= 0 or current >= multiplier * baseline


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _write(method):
    """Hold the store's lock and roll back a write that fails part-way, so a
    later commit cannot persist half of it."""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            try:
                return method(self, *args, **kwargs)
            except BaseException:
                if self._conn.in_transaction:
                    try:
                        self._conn.rollback()
                    except sqlite3.Error:
                        logger.exception("Rolling back a failed anomaly write also failed")
                raise

    return wrapper


class AnomalyStore:
    """Owns the anomalies table and detection indexes. The records table stays
    untouched except for one additive index used by the windowed queries."""

    def __init__(self, db_path: Path):
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=SQLITE_BUSY_TIMEOUT_SECS)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS anomalies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    type TEXT NOT NULL,
                    namespace TEXT NOT NULL DEFAULT '',
                    pod TEXT NOT NULL DEFAULT '',
                    rule_key TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL DEFAULT '',
                    evidence TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    detected_day TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'new',
                    ai_summary TEXT,
                    ai_suggested_action TEXT,
                    ai_steps TEXT,
                    ai_summarized_at TEXT,
                    UNIQUE(type, namespace, pod, rule_key, detected_day)
                )
                """
            )
            cols = [info[1] for info in cur.execute("PRAGMA table_info(anomalies)").fetchall()]
            if "ai_steps" not in cols:
                cur.execute("ALTER TABLE anomalies ADD COLUMN ai_steps TEXT")
            if "ai_meta" not in cols:
                # {source: signature|cache|ai, tier, generated_at, cache_key}
                cur.execute("ALTER TABLE anomalies ADD COLUMN ai_meta TEXT")
            if "attack_type" not in cols:
                # The matched web-attack signature's attack_type and confidence
                # (low|medium|high), written by explain.classify_anomaly; NULL
                # when no web signature matched. Older rows are not backfilled.
                cur.execute("ALTER TABLE anomalies ADD COLUMN attack_type TEXT")
            if "attack_confidence" not in cols:
                cur.execute("ALTER TABLE anomalies ADD COLUMN attack_confidence TEXT")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_anomalies_attack ON anomalies(attack_type) "
                        "WHERE attack_type IS NOT NULL")
            # Event-hours (epoch of the hour start) that were evaluated once the
            # ingest watermark had passed their end: final, never evaluated again.
            # Hours missing here that hold records are caught up (InsightsJob).
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS insights_evaluated_hours (
                    hour_epoch INTEGER PRIMARY KEY,
                    evaluated_at TEXT NOT NULL,
                    via TEXT NOT NULL
                )
                """
            )
            # Regenerate existing cached AI summaries that lack structured steps
            cur.execute(
                "UPDATE anomalies SET ai_summarized_at = NULL "
                "WHERE ai_steps IS NULL AND ai_summary IS NOT NULL AND status = 'new'"
            )
            self._conn.commit()

    @_write
    def record_detection(
        self,
        *,
        type: str,
        namespace: str,
        pod: str,
        rule_key: str,
        severity: str,
        evidence: dict[str, Any],
        detected_day: str,
        status: str = "new",
    ) -> tuple[int, str]:
        """Insert or refresh one anomaly. Returns (id, outcome) where outcome is
        "created", "updated" (same occurrence, newer counts) or "recurred" (the
        same anomaly in a different hourly window of the same day).

        `status` is the status for a new row ("new", or "suppressed_cold_start"
        for a cold-start-suppressed detection). A later non-suppressed detection
        of the same key promotes a suppressed row to "new" (treated as a
        recurrence, so it is summarized then).

        A recurrence replaces the evidence, so any AI summary, steps and AI
        error written for the earlier occurrence are cleared and the anomaly is
        summarized again; otherwise the old text would be shown as describing
        evidence it never saw. Within one occurrence the summary is kept (and a
        recorded AI error is preserved so failures are not retried every tick).
        """
        now = _utc_now_iso()
        evidence_json = json.dumps(evidence, separators=(",", ":"))
        key = (type, namespace, pod, rule_key, detected_day)
        with self._lock:
            row = self._conn.execute(
                "SELECT id, evidence, status FROM anomalies "
                "WHERE type=? AND namespace=? AND pod=? AND rule_key=? AND detected_day=?",
                key,
            ).fetchone()
            if row is None:
                cur = self._conn.execute(
                    """
                    INSERT INTO anomalies (type, namespace, pod, rule_key, severity, evidence,
                                           detected_at, detected_day, updated_at, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (type, namespace, pod, rule_key, severity, evidence_json, now, detected_day, now, status),
                )
                self._conn.commit()
                return int(cur.lastrowid), ("suppressed" if status == "suppressed_cold_start" else "created")
            anomaly_id = int(row["id"])
            try:
                previous = json.loads(row["evidence"])
            except (TypeError, ValueError):
                previous = {}
            old_window = previous.get("window_start") if isinstance(previous, dict) else None
            new_window = evidence.get("window_start")
            if old_window and new_window and new_window < old_window:
                # An older window (e.g. the previous hour, re-evaluated) never
                # replaces evidence for a newer occurrence.
                return anomaly_id, "unchanged"
            if status == "suppressed_cold_start":
                # Still inside the grace: keep whatever is stored. A suppressed
                # row stays suppressed; a row already promoted to 'new' is not
                # demoted by a later, older-window re-evaluation.
                return anomaly_id, "unchanged"
            if row["status"] == "suppressed_cold_start":
                # The grace has elapsed and the group is firing again: promote
                # the suppressed row to a real, summarizable anomaly.
                self._conn.execute(
                    """
                    UPDATE anomalies SET status='new', evidence=?, severity=?, updated_at=?,
                        ai_summary=NULL, ai_suggested_action=NULL, ai_steps=NULL, ai_summarized_at=NULL,
                        ai_meta=NULL, attack_type=NULL, attack_confidence=NULL
                    WHERE id=?
                    """,
                    (evidence_json, severity, now, anomaly_id),
                )
                self._conn.commit()
                return anomaly_id, "recurred"
            if old_window and new_window and old_window != new_window:
                self._conn.execute(
                    """
                    UPDATE anomalies SET evidence=?, severity=?, updated_at=?,
                        ai_summary=NULL, ai_suggested_action=NULL, ai_steps=NULL, ai_summarized_at=NULL,
                        ai_meta=NULL, attack_type=NULL, attack_confidence=NULL
                    WHERE id=?
                    """,
                    (evidence_json, severity, now, anomaly_id),
                )
                outcome = "recurred"
            else:
                self._conn.execute(
                    """
                    UPDATE anomalies SET
                        evidence = CASE
                            WHEN json_extract(evidence, '$.ai_error') IS NULL THEN ?
                            ELSE json_set(?, '$.ai_error', json_extract(evidence, '$.ai_error'))
                        END,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (evidence_json, evidence_json, now, anomaly_id),
                )
                outcome = "updated"
            self._conn.commit()
            return anomaly_id, outcome

    def evaluated_hours(self, hour_epochs: list[int]) -> set[int]:
        """The given hour starts that are already final (see mark_hours_evaluated)."""
        if not hour_epochs:
            return set()
        with self._lock:
            rows = self._conn.execute(
                "SELECT hour_epoch FROM insights_evaluated_hours WHERE hour_epoch IN (SELECT value FROM json_each(?))",
                (json.dumps(sorted({int(h) for h in hour_epochs})),),
            ).fetchall()
        return {int(r[0]) for r in rows}

    @_write
    def mark_hours_evaluated(self, hour_epochs: list[int], via: str) -> None:
        """Record complete event-hours as evaluated ("live" or "catchup").
        INSERT OR IGNORE: a mark is never moved or repeated."""
        if not hour_epochs:
            return
        now = _utc_now_iso()
        self._conn.executemany(
            "INSERT OR IGNORE INTO insights_evaluated_hours (hour_epoch, evaluated_at, via) VALUES (?, ?, ?)",
            [(int(h), now, via) for h in hour_epochs],
        )
        self._conn.commit()

    @_write
    def record_ai_failure(self, anomaly_id: int, error: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE anomalies SET ai_summarized_at=?, evidence=json_set(evidence, '$.ai_error', ?) WHERE id=?",
                (_utc_now_iso(), error, anomaly_id),
            )
            self._conn.commit()

    @_write
    def save_ai_summary(
        self,
        anomaly_id: int,
        summary: str,
        action: str,
        steps: list[dict[str, Any]] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        steps_json = json.dumps(steps, separators=(",", ":")) if steps is not None else None
        meta_json = json.dumps(meta, separators=(",", ":")) if meta else None
        with self._lock:
            self._conn.execute(
                "UPDATE anomalies SET ai_summary=?, ai_suggested_action=?, ai_steps=?, ai_summarized_at=?, ai_meta=? "
                "WHERE id=?",
                (summary, action, steps_json, _utc_now_iso(), meta_json, anomaly_id),
            )
            self._conn.commit()

    # Evidence keys of a web_behavioral occurrence that stay as first recorded
    # while it continues (when it started; the correlator's attack start).
    _OCCURRENCE_KEYS = ("window_start", "first_seen", "sample_timestamps")

    @_write
    def record_behavioral(
        self,
        *,
        namespace: str,
        pod: str,
        rule_key: str,
        severity: str,
        evidence: dict[str, Any],
        attack_type: str,
        attack_confidence: str,
        now: datetime,
        cooldown_s: float,
    ) -> tuple[int, str]:
        """Insert or continue one web_behavioral anomaly (behavioral.py).
        Returns (id, "created" | "updated").

        Check-then-update in one locked transaction, keyed on (type,
        namespace, rule_key) only: the latest row for the key is updated while
        its last_seen is within cooldown_s of `now` (the behavior continues:
        same row, newer counts, its status kept); otherwise a new row opens.
        Neither the pod (the busiest target pod can change) nor the UTC day
        (an attack across midnight) splits an occurrence, and the UNIQUE
        constraint is not relied on: detected_day holds the occurrence's start
        time, so a fresh occurrence later the same day gets its own row.
        attack_type / attack_confidence are set here, so the security-incident
        correlator picks the row up unchanged."""
        stamp = _utc_now_iso()
        with self._lock:
            row = self._conn.execute(
                "SELECT id, evidence FROM anomalies WHERE type = 'web_behavioral' AND namespace = ? AND rule_key = ? "
                "ORDER BY id DESC LIMIT 1", (namespace, rule_key)).fetchone()
            if row is not None:
                try:
                    previous = json.loads(row["evidence"])
                except (TypeError, ValueError):
                    previous = {}
                previous = previous if isinstance(previous, dict) else {}
                last_seen = previous.get("last_seen")
                try:
                    quiet = (now - datetime.fromisoformat(str(last_seen).replace("Z", "+00:00"))).total_seconds()
                except ValueError:
                    quiet = None
                if quiet is not None and quiet <= cooldown_s:
                    merged = {**evidence, **{k: previous[k] for k in self._OCCURRENCE_KEYS if k in previous},
                              "cycles": int(previous.get("cycles") or 1) + 1,
                              "peak_requests": max(int(previous.get("peak_requests") or 0),
                                                   int(evidence.get("total_requests") or 0))}
                    self._conn.execute(
                        "UPDATE anomalies SET evidence = ?, severity = ?, attack_confidence = ?, updated_at = ? "
                        "WHERE id = ?",
                        (json.dumps(merged, separators=(",", ":")), severity, attack_confidence, stamp, row["id"]))
                    self._conn.commit()
                    return int(row["id"]), "updated"
            evidence = {**evidence, "cycles": 1, "peak_requests": int(evidence.get("total_requests") or 0)}
            cur = self._conn.execute(
                """
                INSERT INTO anomalies (type, namespace, pod, rule_key, severity, evidence, detected_at, detected_day,
                                       updated_at, status, attack_type, attack_confidence)
                VALUES ('web_behavioral', ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?)
                """,
                (namespace, pod or "-", rule_key, severity, json.dumps(evidence, separators=(",", ":")), stamp,
                 str(evidence.get("window_start") or stamp), stamp, attack_type, attack_confidence or None))
            self._conn.commit()
            return int(cur.lastrowid), "created"

    @_write
    def set_attack(self, anomaly_id: int, attack_type: str, confidence: str) -> None:
        """The anomaly's web-attack classification (see explain.classify_anomaly)."""
        with self._lock:
            self._conn.execute(
                "UPDATE anomalies SET attack_type=?, attack_confidence=? WHERE id=?",
                (attack_type or None, confidence or None, anomaly_id),
            )
            self._conn.commit()

    def anomalies_by_id(self, ids: list[int]) -> list[dict[str, Any]]:
        """Raw rows (evidence as stored JSON text) for the given ids."""
        if not ids:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM anomalies WHERE id IN (SELECT value FROM json_each(?)) ORDER BY id",
                (json.dumps(sorted(set(ids))),),
            ).fetchall()
        return [dict(row) for row in rows]

    def pending_ai_anomalies(self, limit: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM anomalies WHERE ai_summarized_at IS NULL AND status='new' ORDER BY id LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def query_anomalies(self, params: dict[str, Any], *, limit: int) -> dict[str, Any]:
        clauses: list[str] = []
        args: list[Any] = []
        for field in ("id", "status", "type", "namespace"):
            value = params.get(field)
            if value:
                clauses.append(f"{field} = ?")
                args.append(value)
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM anomalies{where_sql} ORDER BY detected_at DESC, id DESC LIMIT ?",
                (*args, limit + 1),
            ).fetchall()
        has_more = len(rows) > limit
        items = [dict(row) for row in rows[:limit]]
        for item in items:
            # One unreadable row (e.g. hand-edited or cut short by a full
            # disk) is shown with the problem instead of failing the list.
            try:
                evidence = json.loads(item["evidence"])
            except (TypeError, ValueError) as exc:
                evidence = None
                item["evidence_error"] = f"Stored evidence is not valid JSON ({type(exc).__name__})"
            if evidence is not None and not isinstance(evidence, dict):
                item["evidence_error"] = "Stored evidence is not a JSON object"
                evidence = None
            item["evidence"] = evidence if evidence is not None else {}
            try:
                item["ai_meta"] = json.loads(item["ai_meta"]) if item.get("ai_meta") else None
            except ValueError:
                item["ai_meta"] = None
            raw_steps = item.get("ai_steps")
            if raw_steps:
                try:
                    item["ai_steps"] = json.loads(raw_steps)
                except Exception:
                    item["ai_steps"] = []
            else:
                item["ai_steps"] = []
            if not isinstance(item["ai_steps"], list):
                item["ai_steps"] = []
            for step in item["ai_steps"]:
                # Stored plans may predate the current parser or server-side
                # risk derivation (or carry a model-chosen label); re-derive
                # everything execution-related from the command text, so a
                # stale structured action is never offered to run.
                if isinstance(step, dict):
                    for stale in ("action", "is_supported", "exec_command", "ignored_args", "unsupported_reason"):
                        step.pop(stale, None)
                    step.update(step_execution_fields(step.get("command") or "", step.get("risk")))
        return {"items": items, "has_more": has_more}

    def get_anomaly(self, anomaly_id: int) -> dict[str, Any] | None:
        items = self.query_anomalies({"id": anomaly_id}, limit=1)["items"]
        return items[0] if items else None

    _VALID_STATUSES = frozenset({"new", "reviewed", "dismissed"})

    @_write
    def set_status(self, anomaly_id: int, status: str) -> bool:
        """Update the status of a single anomaly. Returns True if a row was updated."""
        if status not in self._VALID_STATUSES:
            raise ValueError(f"Invalid status {status!r}; must be one of {sorted(self._VALID_STATUSES)}")
        with self._lock:
            cur = self._conn.execute(
                "UPDATE anomalies SET status=?, updated_at=? WHERE id=?",
                (status, _utc_now_iso(), anomaly_id),
            )
            self._conn.commit()
            return cur.rowcount > 0


@dataclass(frozen=True)
class _Window:
    """One observation window and the baseline that precedes it."""

    start: datetime
    end: datetime            # end of observed data: hour end, or `now` for the open hour
    hour_end: datetime       # the hour's nominal end (reported as window_end)
    partial: bool
    baseline_start: datetime  # max(start - baseline window, first stored record)
    catchup: bool = False     # a complete past hour evaluated late (catch-up pass)

    @property
    def hours(self) -> float:
        return (self.end - self.start).total_seconds() / 3600

    @property
    def baseline_hours(self) -> float:
        return (self.start - self.baseline_start).total_seconds() / 3600


class InsightsDetector:
    """Deterministic detection over the records table. All windows derive from
    a single `now` so the math is testable without sleeps or mocks.

    Each run looks at two hourly windows:
      * the previous, complete hour — evaluated on every run of the following
        hour, so its last minutes and late-arriving (late-ingested) records
        are counted;
      * the current hour, once `min_partial_window_minutes` of it have passed.
    Both use one rule: the expected count is the baseline's per-hour average
    times the hours actually observed, so a 20-minute window is compared with
    20 minutes' worth of baseline, not with a full hour. Complete hours whose
    records arrived after these windows moved on (backfill, a suspended host,
    ingest lag) are evaluated by InsightsJob's catch-up pass
    (catchup_windows), with the same rules.

    The baseline starts no earlier than the first stored record, and its
    per-hour average divides by the baseline hours that hold data, not by the
    configured window, so neither a young install nor a collection gap
    dilutes the baseline with hours that were never collected.
    With less than `min_baseline_hours` of history no anomaly is raised
    ("learning"); `history_hours` and `learning` report this.

    Counting happens in SQL (GROUP BY), so memory does not grow with log
    volume, and multi-day baselines are read in day-sized slices. In the web
    app the detector owns a separate read connection; with WAL it then never
    waits on, or blocks, the ingest writer and HTTP queries."""

    def __init__(self, conn: sqlite3.Connection, cfg: InsightsConfig):
        self._conn = conn
        self.cfg = cfg
        self._lock = threading.RLock()
        self.history_hours: float | None = None
        self.learning = False
        # Whole hours of counts come from the hourly rollup when it is
        # complete (checked once per run in _windows); False forces raw rows.
        self.use_rollup = True
        self._rollup = False
        self._template_rollup = False
        with self._lock:
            self._conn.create_function(_RULE_KEY_SQL_FUNCTION, 1, rule_key_of, deterministic=True)
            self._conn.create_function(_TEMPLATE_SQL_FUNCTION, 1, message_template, deterministic=True)

    @staticmethod
    def _iso(value: datetime) -> str:
        return value.isoformat().replace("+00:00", "Z")

    def _first_record_time(self) -> datetime | None:
        """Earliest stored event time, or None when there are no records."""
        row = self._query("SELECT MIN(ts_epoch) FROM records", ())
        if not row or row[0][0] is None:
            return None
        return datetime.fromtimestamp(float(row[0][0]), timezone.utc)

    def _first_seen(self, namespace: str, pod: str | None) -> float | None:
        """Earliest stored event time for one namespace (and pod, when given),
        in epoch seconds; None when that namespace/pod has no records. Used by
        the cold-start grace, so a container's own start-up noise is not an
        anomaly until the namespace/pod has existed for cold_start_grace_s."""
        where = " WHERE namespace = ?"
        args: list[Any] = [namespace]
        if pod:
            where += " AND pod = ?"
            args.append(pod)
        row = self._query(f"SELECT MIN(ts_epoch) FROM records{where}", tuple(args))
        if not row or row[0][0] is None:
            return None
        return float(row[0][0])

    def _in_cold_start(self, window: _Window, namespace: str, pod: str | None) -> bool:
        """True when `window` overlaps the namespace/pod's cold-start grace, so
        the events it counts include start-up-era records. Measured against the
        events' own time (window.start), not `now`, so ingest lag cannot let a
        start-up burst through once the detector finally sees it."""
        grace = float(self.cfg.cold_start_grace_s)
        if grace <= 0:
            return False
        first = self._first_seen(namespace, pod or None)
        return first is not None and window.start.timestamp() < first + grace

    def _windows(self, now: datetime) -> list[_Window]:
        """The windows to evaluate at `now`, oldest first. Updates
        history_hours / learning."""
        now = now.astimezone(timezone.utc).replace(microsecond=0)
        hour_start = now.replace(minute=0, second=0)
        span, min_history = self._spans()
        first = self._first_record_time()
        self._rollup = self.use_rollup and self._rollup_complete()
        self._template_rollup = self._rollup and self._template_rollup_complete()
        self.history_hours = (
            None if first is None else round(max(0.0, (hour_start - first).total_seconds() / 3600), 1)
        )
        candidates = [(hour_start - timedelta(hours=1), hour_start, hour_start, False)]
        if now - hour_start >= timedelta(minutes=float(self.cfg.min_partial_window_minutes)):
            candidates.append((hour_start, now, hour_start + timedelta(hours=1), True))
        windows = []
        for start, end, hour_end, partial in candidates:
            if first is None or start - first < min_history:
                continue  # not enough history before this window
            windows.append(_Window(start, end, hour_end, partial, max(start - span, first)))
        self.learning = not windows
        return windows

    def _spans(self) -> tuple[timedelta, timedelta]:
        """(baseline window, history needed before a window is evaluated)."""
        span = timedelta(days=self.cfg.baseline_window_days)
        return span, min(timedelta(hours=max(1.0, float(self.cfg.min_baseline_hours))), span)

    def catchup_windows(self, complete_until: datetime, *, exclude: set[int], limit: int) -> tuple[list[_Window], int]:
        """Complete event-hours that hold records but were never evaluated
        (no insights_evaluated_hours mark), oldest first: at most `limit`
        windows, plus how many such hours are pending in total. An hour is
        complete when it ends at or before `complete_until` (the ingest
        watermark); hours with too little history before them (as in
        _windows) and the hour starts in `exclude` are left out."""
        first = self._first_record_time()
        if first is None or limit <= 0:
            return [], 0
        span, min_history = self._spans()
        # Eligible hour starts H: H - first >= min_history and H + 1h <= complete_until.
        lo = math.ceil((first + min_history).timestamp() / 3600) * 3600
        hi = math.floor(complete_until.timestamp() / 3600) * 3600
        if lo >= hi:
            return [], 0
        if self._rollup_complete():
            hours_sql = "SELECT DISTINCT hour_epoch AS h FROM counts_hourly WHERE hour_epoch >= ? AND hour_epoch < ?"
        else:
            hours_sql = ("SELECT DISTINCT CAST(ts_epoch / 3600 AS INTEGER) * 3600 AS h FROM records "
                         "WHERE ts_epoch >= ? AND ts_epoch < ?")
        rows = self._query(
            f"SELECT h FROM ({hours_sql}) WHERE h NOT IN (SELECT hour_epoch FROM insights_evaluated_hours) ORDER BY h",
            (lo, hi),
        )
        pending = [int(r[0]) for r in rows if int(r[0]) not in exclude]
        windows = []
        for h in pending[:limit]:
            start = datetime.fromtimestamp(h, timezone.utc)
            end = start + timedelta(hours=1)
            windows.append(_Window(start, end, end, False, max(start - span, first), catchup=True))
        return windows, len(pending)

    @staticmethod
    def _slices(lo: datetime, hi: datetime) -> list[tuple[float, float]]:
        """[lo, hi) as epoch-second slices of at most _BASELINE_SLICE_HOURS."""
        out: list[tuple[float, float]] = []
        while lo < hi:
            nxt = min(lo + timedelta(hours=_BASELINE_SLICE_HOURS), hi)
            out.append((lo.timestamp(), nxt.timestamp()))
            lo = nxt
        return out

    def _rollup_complete(self) -> bool:
        """counts_hourly holds every row: no rebuild and no ts_epoch backfill
        pending, and no row newer than the last one it counted (a writer
        that went around LogStorage, e.g. an older version)."""
        try:
            if not self._query("SELECT 1 FROM sqlite_master WHERE name = 'counts_hourly'", ()):
                return False
            if self._query("SELECT 1 FROM app_state WHERE name = 'rollup_upper'", ()) \
                    or self._query("SELECT 1 FROM records WHERE ts_epoch IS NULL LIMIT 1", ()):
                return False
            counted = self._query("SELECT value FROM app_state WHERE name = 'rollup_max_id'", ())
            newest = self._query("SELECT COALESCE(MAX(id), 0) FROM records", ())[0][0]
            return int(newest) <= int(counted[0][0] if counted else 0)
        except (sqlite3.OperationalError, ValueError):
            return False

    def _template_rollup_complete(self) -> bool:
        """template_counts_hourly holds every row with its current template:
        no template backfill pending. The rest (ts_epoch backfill, writers
        around LogStorage) is _rollup_complete's check: both rollups are
        written in the same transaction, under the same rollup_max_id."""
        try:
            if not self._query("SELECT 1 FROM sqlite_master WHERE name = 'template_counts_hourly'", ()):
                return False
            return not self._query("SELECT 1 FROM app_state WHERE name = 'template_upper'", ())
        except sqlite3.OperationalError:
            return False

    def _rollup_target(self, keys: tuple[str, ...], where: str) -> tuple[str, list[str], str] | None:
        """(table, key expressions, filter) on the hourly rollup that can count
        these keys and filter, or None when only records can (rule keys need
        the message). Template keys and filters go to template_counts_hourly,
        the rest to counts_hourly. The expressions are fixed by the detectors."""
        exprs = [*keys, where]
        if any(_TEMPLATE_SQL in e for e in exprs):
            if not self._template_rollup:
                return None
            table, exprs = "template_counts_hourly", [e.replace(_TEMPLATE_SQL, "template") for e in exprs]
            if any("scope" in e for e in exprs):
                return None  # not a column of the template rollup
        elif self._rollup:
            table = "counts_hourly"
        else:
            return None
        if any(_RULE_KEY_SQL_FUNCTION in e or _TEMPLATE_SQL_FUNCTION in e or "message" in e for e in exprs):
            return None
        exprs = [e.replace("severity_bucket", "severity") for e in exprs]
        return table, exprs[:-1], exprs[-1]

    def _query(self, sql: str, args: tuple) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def _counts(
        self, start: datetime, end: datetime, keys: tuple[str, ...], where: str = "", args: tuple = ()
    ) -> dict[tuple, int]:
        """{key tuple: row count} for start <= event time < end, aggregated in SQL
        one slice at a time. `keys` are SQL expressions (fixed by the callers).
        Whole hours come from the hourly rollup when it can express the keys
        and filter; the partial hours at the edges always from records."""
        select = ", ".join(f"{expr} AS k{i}" for i, expr in enumerate(keys))
        group = ", ".join(f"k{i}" for i in range(len(keys)))
        out: dict[tuple, int] = {}
        target = self._rollup_target(keys, where)
        h1 = math.ceil(start.timestamp() / 3600) * 3600
        h2 = math.floor(end.timestamp() / 3600) * 3600
        if target is not None and h1 < h2:
            table, rollup_keys, rollup_where = target
            rows = self._query(
                f"SELECT {', '.join(f'{k} AS k{i}' for i, k in enumerate(rollup_keys))}, SUM(n) FROM {table} "
                f"WHERE hour_epoch >= ? AND hour_epoch < ?{rollup_where} GROUP BY {group}", (h1, h2, *args))
            for row in rows:
                out[tuple(row[i] for i in range(len(keys)))] = int(row[len(keys)])
            edges = [(start, datetime.fromtimestamp(h1, timezone.utc)), (datetime.fromtimestamp(h2, timezone.utc), end)]
            return self._add(out, *(self._counts_raw(lo, hi, select, group, len(keys), where, args)
                                    for lo, hi in edges if lo < hi))
        return self._counts_raw(start, end, select, group, len(keys), where, args)

    def _counts_raw(self, start: datetime, end: datetime, select: str, group: str, nkeys: int, where: str,
                    args: tuple) -> dict[tuple, int]:
        out: dict[tuple, int] = {}
        for lo, hi in self._slices(start, end):
            rows = self._query(
                f"SELECT {select}, COUNT(*) FROM records "
                f"WHERE ts_epoch >= ? AND ts_epoch < ?{where} GROUP BY {group}",
                (lo, hi, *args),
            )
            for row in rows:
                key = tuple(row[i] for i in range(nkeys))
                out[key] = out.get(key, 0) + int(row[nkeys])
        return out

    @staticmethod
    def _add(*parts: dict[tuple, int]) -> dict[tuple, int]:
        out: dict[tuple, int] = {}
        for part in parts:
            for key, count in part.items():
                out[key] = out.get(key, 0) + count
        return out

    def _observed(self, windows: list[_Window], keys: tuple[str, ...], where: str = "", args: tuple = ()) -> list[dict]:
        return [self._counts(w.start, w.end, keys, where, args) for w in windows]

    def _baselines(
        self, windows: list[_Window], observed: list[dict], keys: tuple[str, ...], where: str, args: tuple
    ) -> list[dict[tuple, int]]:
        """Baseline counts for each window, sharing the long scan between the
        previous-hour and current-hour windows: their baselines differ only by
        one hour at each end, and the newer one's extra hour is exactly the
        previous window's observation."""
        if len(windows) == 2 and windows[0].hour_end == windows[1].start:
            prev, cur = windows
            core = self._counts(cur.baseline_start, prev.start, keys, where, args)
            head = self._counts(prev.baseline_start, cur.baseline_start, keys, where, args)
            return [self._add(head, core), self._add(core, observed[0])]
        return [
            self._counts(w.baseline_start, w.start, keys, where, args) for w in windows
        ]

    def _samples(self, window: _Window, where: str, args: tuple) -> list[sqlite3.Row]:
        """The first rows (by time) of one group, enough for its evidence."""
        limit = max(self.cfg.sample_timestamps_max, _SAMPLE_SCAN_ROWS)
        return self._query(
            "SELECT timestamp, severity_bucket, message FROM records "
            f"WHERE ts_epoch >= ? AND ts_epoch < ?{where} ORDER BY ts_epoch, id LIMIT ?",
            (window.start.timestamp(), window.end.timestamp(), *args, limit),
        )

    def _hours_with_data(self, start: datetime, end: datetime) -> int:
        """Clock hours in [start, end) holding at least one record of any
        namespace. Far below the baseline's length usually means an ingestion
        gap (an outage, not a quiet cluster), which dilutes the baseline."""
        hour = start.replace(minute=0, second=0, microsecond=0)
        found = 0
        h1 = math.ceil(start.timestamp() / 3600) * 3600
        h2 = math.floor(end.timestamp() / 3600) * 3600
        if self._rollup and h1 < h2:  # whole hours: one query on the rollup instead of one per hour
            found = int(self._query("SELECT COUNT(DISTINCT hour_epoch) FROM counts_hourly "
                                    "WHERE hour_epoch >= ? AND hour_epoch < ?", (h1, h2))[0][0])
            edges = [(start, datetime.fromtimestamp(h1, timezone.utc)), (datetime.fromtimestamp(h2, timezone.utc), end)]
            return found + sum(1 for lo, hi in edges if lo < hi and self._query(
                "SELECT 1 FROM records WHERE ts_epoch >= ? AND ts_epoch < ? LIMIT 1", (lo.timestamp(), hi.timestamp())))
        while hour < end:
            lo, hi = max(hour, start), min(hour + timedelta(hours=1), end)
            if self._query("SELECT 1 FROM records WHERE ts_epoch >= ? AND ts_epoch < ? LIMIT 1",
                           (lo.timestamp(), hi.timestamp())):
                found += 1
            hour += timedelta(hours=1)
        return found

    def _evidence(self, window: _Window, count: int, samples: list, *, hours_with_data: int | None = None,
                  **extra: Any) -> dict[str, Any]:
        sample_messages: list[str] = []
        for r in samples:
            try:
                msg = str(r["message"]).strip()
            except (KeyError, TypeError, IndexError):
                msg = ""
            if msg and msg not in sample_messages:
                sample_messages.append(msg)
            if len(sample_messages) >= 5:
                break

        evidence = {
            "window_start": self._iso(window.start),
            "window_end": self._iso(window.hour_end),
            "window_complete": not window.partial,
            "observed_minutes": round(window.hours * 60, 1),
            "current_count": count,
            "baseline_window_days": self.cfg.baseline_window_days,
            "baseline_hours": round(window.baseline_hours, 1),
            # Hours of the baseline that hold any data at all (of any
            # namespace). Rate detectors average over these hours only, so an
            # ingestion gap (host off, outage) does not dilute the baseline.
            "baseline_hours_with_data": (
                hours_with_data if hours_with_data is not None
                else self._hours_with_data(window.baseline_start, window.start)
            ),
            "sample_timestamps": [r["timestamp"] for r in samples[: self.cfg.sample_timestamps_max]],
            "sample_messages": sample_messages,
        }
        if window.catchup:
            evidence["evaluated_late"] = True  # found by the catch-up pass, not live
        evidence.update(extra)
        return evidence

    @staticmethod
    def _in_list(column: str) -> str:
        # One bound JSON array instead of one parameter per value.
        return f" AND {column} IN (SELECT value FROM json_each(?))"

    def _rate_anomalies(
        self,
        now: datetime,
        *,
        type_: str,
        keys: tuple[str, ...],
        where: str,
        multiplier: float,
        min_count: int,
        describe: Callable[[tuple], tuple[str, str, str, str]],
        sample_filter: Callable[[tuple], tuple[str, tuple]],
        baseline_filter: Callable[[set[tuple]], tuple[str, tuple]],
        cold_start: bool = False,
        require_baseline: bool = False,
        windows: list[_Window] | None = None,
    ) -> list[dict[str, Any]]:
        """Shared rule for error spikes and message frequency: a group is
        anomalous when its count in the window reaches `min_count` and is at
        least `multiplier` times the baseline's expected count for the same
        observed duration. The newest flagged window wins per group.

        With `require_baseline`, a group whose baseline holds fewer than
        `min_baseline_samples` occurrences is skipped as insufficient data (its
        ratio would be "infinite"); this guards the rare-event detectors (error
        spikes) from a brand-new namespace's start-up burst. message_frequency
        leaves it off: a new high-volume template clearing the (much higher)
        frequency floor is exactly what it must catch. With `cold_start`, a flag
        raised while the namespace/pod is still inside its cold-start grace is
        kept but marked suppressed, so a container's own start-up is recorded,
        not alerted.

        The baseline's per-hour average divides by the baseline hours that hold
        data (of any namespace), not by its full length: hours when nothing was
        collected (host suspended, ingest down) are absent, not quiet, and
        averaging them in as zero would make normal volume look like a spike."""
        if windows is None:
            windows = self._windows(now)
        if not windows:
            return []
        observed = self._observed(windows, keys, where)
        candidates = {key for counts in observed for key, n in counts.items() if n >= min_count}
        if not candidates:
            return []
        extra_where, extra_args = baseline_filter(candidates)
        baselines = self._baselines(windows, observed, keys, where + extra_where, extra_args)

        found: dict[tuple, dict[str, Any]] = {}
        for window, counts, baseline in zip(windows, observed, baselines, strict=True):
            hours_with_data: int | None = None
            for key, count in counts.items():
                if key not in candidates:
                    continue
                baseline_count = baseline.get(key, 0)
                if require_baseline and baseline_count < self.cfg.min_baseline_samples:
                    continue  # insufficient baseline: not an "infinite" spike
                if hours_with_data is None:
                    hours_with_data = self._hours_with_data(window.baseline_start, window.start)
                # Never above the baseline's length (a partial first hour counts
                # as an hour with data) and at least one hour.
                divisor = min(max(hours_with_data, 1), max(window.baseline_hours, 1e-9))
                avg = baseline_count / divisor
                expected = avg * window.hours
                if not is_spike(count, expected, multiplier, min_count):
                    continue
                namespace, pod, rule_key, severity = describe(key)
                sample_where, sample_args = sample_filter(key)
                anomaly = {
                    "type": type_,
                    "namespace": namespace,
                    "pod": pod,
                    "rule_key": rule_key,
                    "severity": severity,
                    "evidence": self._evidence(
                        window, count, self._samples(window, sample_where, sample_args),
                        hours_with_data=hours_with_data,
                        baseline_divisor_hours=round(divisor, 1),
                        baseline_avg_per_hour=round(avg, 3),
                        expected_count=round(expected, 3),
                        multiplier=multiplier,
                    ),
                }
                if cold_start and self._in_cold_start(window, namespace, pod or None):
                    anomaly["suppressed"] = "cold_start"
                found[key] = anomaly
        return list(found.values())

    def detect_error_spikes(self, now: datetime, *, per_pod: bool = False,
                            windows: list[_Window] | None = None) -> list[dict[str, Any]]:
        error_only = " AND severity_bucket='error'"
        return self._rate_anomalies(
            now,
            type_="error_rate_spike",
            keys=("namespace", "pod") if per_pod else ("namespace", "''"),
            where=error_only,
            multiplier=self.cfg.spike_multiplier,
            min_count=self.cfg.spike_min_count,
            describe=lambda key: (key[0], key[1], "", "error"),
            sample_filter=lambda key: (
                (error_only + " AND namespace = ? AND pod = ?", (key[0], key[1]))
                if per_pod else (error_only + " AND namespace = ?", (key[0],))
            ),
            baseline_filter=lambda keys: (
                self._in_list("namespace"), (json.dumps(sorted({k[0] for k in keys})),)
            ),
            cold_start=True,
            require_baseline=True,
            windows=windows,
        )

    def detect_message_frequency(self, now: datetime, *, windows: list[_Window] | None = None) -> list[dict[str, Any]]:
        # Group on the normalized template (not raw text), scoped by
        # namespace/pod/container and severity bucket, so lines that differ
        # only in variable parts (IPs, timestamps, numbers) collapse into one
        # key and a real frequency spike can be seen. The stored rule_key is
        # the readable template; the severity carries into the urgency.
        template = _TEMPLATE_SQL
        return self._rate_anomalies(
            now,
            type_="message_frequency",
            keys=("namespace", "pod", "container", "severity_bucket", template),
            where="",
            multiplier=self.cfg.frequency_multiplier,
            min_count=self.cfg.frequency_min_count,
            describe=lambda key: (key[0], key[1], key[4], key[3]),
            sample_filter=lambda key: (
                f" AND namespace = ? AND pod = ? AND container = ? AND severity_bucket = ? AND {template} = ?",
                key,
            ),
            baseline_filter=lambda keys: (
                self._in_list("namespace") + self._in_list(template),
                (json.dumps(sorted({k[0] for k in keys})), json.dumps(sorted({k[4] for k in keys}))),
            ),
            windows=windows,
        )

    def detect_new_falco_rules(self, now: datetime, *, windows: list[_Window] | None = None) -> list[dict[str, Any]]:
        """Falco rules firing in a window that did not fire in the baseline
        before it (at most baseline_window_days; less on a young install). The
        look-back is bounded so the cost does not grow with the cache's
        retention period. Falco's own start-up/lifecycle output is not a rule
        event and is left out (_FALCO_RULE_EVENTS_SQL)."""
        if windows is None:
            windows = self._windows(now)
        if not windows:
            return []
        rule_key = f"{_RULE_KEY_SQL_FUNCTION}(message)"
        security = _FALCO_RULE_EVENTS_SQL
        observed = self._observed(windows, (rule_key,), security)
        candidates = sorted({key[0] for counts in observed for key in counts})
        if not candidates:
            return []
        in_candidates = (self._in_list(rule_key), (json.dumps(candidates),))
        seen_before = [
            {key[0] for key in baseline}
            for baseline in self._baselines(
                windows, observed, (rule_key,), security + in_candidates[0], in_candidates[1]
            )
        ]

        found: dict[str, dict[str, Any]] = {}
        for window, counts, seen in zip(windows, observed, seen_before, strict=True):
            for (key,), count in counts.items():
                if key in seen or key in found:
                    continue  # known rule, or already reported for the earlier window
                samples = self._samples(window, f"{security} AND {rule_key} = ?", (key,))
                if not samples:
                    continue
                anomaly = {
                    "type": "new_falco_rule",
                    "namespace": "",
                    "pod": "",
                    "rule_key": key,
                    "severity": samples[0]["severity_bucket"],
                    "evidence": self._evidence(
                        window, count, samples, first_seen_timestamp=samples[0]["timestamp"]
                    ),
                }
                # A rule that first fires while the workload it concerns is still
                # in its cold-start grace is the container's own start-up (e.g. an
                # entrypoint shell), not a novel threat: record but do not alert.
                target_ns, target_pod = falco_target(samples[0]["message"])
                if target_ns and self._in_cold_start(window, target_ns, target_pod):
                    anomaly["suppressed"] = "cold_start"
                found[key] = anomaly
        return list(found.values())

    def detect_severity_shift(self, now: datetime, *, windows: list[_Window] | None = None) -> list[dict[str, Any]]:
        """A namespace's share of lines in one severity bucket in the window
        versus that same namespace's share over its baseline. Both shares use
        the namespace's own total, so busy namespaces cannot dilute the
        baseline of quiet ones. A namespace with no baseline lines has nothing
        to shift from and is skipped (new error activity is the error-spike
        detector's job). Shares are ratios, so partial windows need no scaling."""
        if windows is None:
            windows = self._windows(now)
        if not windows:
            return []
        keys = ("namespace", "severity_bucket")
        observed = self._observed(windows, keys)
        namespaces = sorted({key[0] for counts in observed for key in counts})
        if not namespaces:
            return []
        baselines = self._baselines(windows, observed, keys, self._in_list("namespace"), (json.dumps(namespaces),))

        found: dict[tuple, dict[str, Any]] = {}
        for window, current, baseline in zip(windows, observed, baselines, strict=True):
            current_totals: dict[str, int] = {}
            for (namespace, _), count in current.items():
                current_totals[namespace] = current_totals.get(namespace, 0) + count
            baseline_totals: dict[str, int] = {}
            for (namespace, _), count in baseline.items():
                baseline_totals[namespace] = baseline_totals.get(namespace, 0) + count
            for (namespace, bucket), current_count in sorted(current.items()):
                baseline_total = baseline_totals.get(namespace, 0)
                if baseline_total < max(1, self.cfg.min_baseline_samples) or current_count < self.cfg.shift_min_count:
                    continue
                current_share = current_count / current_totals[namespace]
                baseline_share = baseline.get((namespace, bucket), 0) / baseline_total
                if abs(current_share - baseline_share) < self.cfg.shift_share_delta:
                    continue
                samples = self._samples(window, " AND namespace = ? AND severity_bucket = ?", (namespace, bucket))
                found[(namespace, bucket)] = {
                    "type": "severity_shift",
                    "namespace": namespace,
                    "pod": "",
                    "rule_key": "",
                    "severity": bucket,
                    "evidence": self._evidence(
                        window, current_count, samples,
                        current_share=round(current_share, 3),
                        baseline_share=round(baseline_share, 3),
                        baseline_total=baseline_total,
                    ),
                }
        return list(found.values())

    def future_record_count(self, now: datetime, tolerance: timedelta = timedelta(minutes=5)) -> int:
        """Records stamped ahead of `now` (clock skew or a wrong timezone). No
        window ever evaluates them, so they are reported instead."""
        row = self._query("SELECT COUNT(*) FROM records WHERE ts_epoch > ?", ((now + tolerance).timestamp(),))
        return int(row[0][0]) if row else 0

    def detect_all(self, now: datetime, windows: list[_Window] | None = None) -> list[dict[str, Any]]:
        """Every detector over `windows` (default: _windows(now), the live
        previous and current hour)."""
        if windows is None:
            windows = self._windows(now)
        anomalies = list(self.detect_new_falco_rules(now, windows=windows))
        anomalies.extend(self.detect_error_spikes(now, per_pod=self.cfg.detect_per_pod, windows=windows))
        anomalies.extend(self.detect_message_frequency(now, windows=windows))
        anomalies.extend(self.detect_severity_shift(now, windows=windows))
        return anomalies


class InsightsJob:
    """Periodic detection + AI stage, following the ingest-loop pattern."""

    def __init__(
        self,
        cfg: AppConfig,
        records_conn: sqlite3.Connection,
        store: AnomalyStore,
        summarizer: Callable[[dict[str, Any]], dict[str, str] | None] | None = None,
        dispatcher: Callable[[list[dict[str, Any]]], int] | None = None,
        classifier: Callable[[dict[str, Any]], Any] | None = None,
        correlator: Any = None,
    ):
        self.cfg = cfg
        self.store = store
        # Free signature classification of every anomaly this run touched
        # (explain.classify_anomaly: persists attack_type for correlation).
        self.classifier = classifier
        # Per-source-IP behavior (behavioral.BehavioralDetector), run after
        # detection and before correlation, so a new web_behavioral anomaly is
        # correlated in the same run; its failure never fails detection.
        self.behavioral: Any = None
        # Web->runtime correlation (security.Correlator), run after detection on
        # the same cadence; its failure never fails detection.
        self.correlator = correlator
        self.detector = InsightsDetector(records_conn, cfg.insights)
        # Ingest watermark (now -> event time data is complete up to, or None),
        # set by the web app; None here: an hour is final one hour after it ends.
        self.complete_until: Callable[[datetime], datetime | None] | None = None
        # Complete, never-evaluated past hours still waiting for catch-up.
        self.catchup_pending_hours = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self.last_run_at: str | None = None
        self.last_error: str | None = None
        self.last_error_at: str | None = None
        self.last_duration_ms: int | None = None
        self.last_counts: dict[str, int] = {}
        self.consecutive_failures = 0
        self.future_dated_records = 0
        # Last AI provider failure (already key- and content-redacted by
        # ai_summary); detection keeps running while the provider is down.
        self.last_ai_error: str | None = None
        self.last_ai_error_at: str | None = None
        self._summarizer = summarizer
        # When set, pending anomalies are handed to this non-blocking queue
        # (summary_worker.SummaryWorker.enqueue) instead of being summarized
        # inline, so a slow provider never delays detection.
        self._dispatcher = dispatcher
        # anomaly id -> consecutive failures; only ids still pending are kept.
        self._ai_failures: dict[int, int] = {}

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def status(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.cfg.insights.enabled),
            "running": self._thread.is_alive(),
            "detect_interval_secs": self.cfg.insights.detect_interval_secs,
            "last_run_at": self.last_run_at,
            "last_duration_ms": self.last_duration_ms,
            "last_counts": dict(self.last_counts),
            "last_error": self.last_error,
            "last_error_at": self.last_error_at,
            "consecutive_failures": self.consecutive_failures,
            "last_ai_error": self.last_ai_error,
            "last_ai_error_at": self.last_ai_error_at,
            # True while there is less stored history than min_baseline_hours:
            # rate-based detection is waiting for a baseline.
            "learning": self.detector.learning,
            # Records timestamped more than 5 minutes ahead of the clock.
            "future_dated_records": self.future_dated_records,
            # Past event-hours still to be evaluated by the catch-up pass.
            "catchup_pending_hours": self.catchup_pending_hours,
            "history_hours": self.detector.history_hours,
            # Hours of history needed before rate-based detectors fire.
            "min_baseline_hours": min(
                max(1.0, float(self.cfg.insights.min_baseline_hours)), self.cfg.insights.baseline_window_days * 24.0
            ),
        }

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception as exc:  # logged and surfaced in /api/status; never kills the loop
                self.consecutive_failures += 1
                self.last_error = str(exc)[:500]
                self.last_error_at = _utc_now_iso()
                logger.exception("Insights run failed (%d in a row)", self.consecutive_failures)
            self._stop.wait(self.cfg.insights.detect_interval_secs)

    def run_once(self, now: datetime | None = None) -> dict[str, int]:
        started = time.monotonic()
        now = now or datetime.now(timezone.utc)
        counts = self.detect_once(now)
        self.future_dated_records = self.detector.future_record_count(now)
        if self.behavioral is not None:
            try:
                counts.update(self.behavioral.run_once(now))
            except Exception as exc:  # noqa: BLE001 - visible in /api/status (behavioral.last_error)
                logger.warning("Behavioral detection failed (%s)", type(exc).__name__)
        if self.correlator is not None:
            try:
                counts.update(self.correlator.run_once(now))
            except Exception as exc:  # noqa: BLE001 - visible in /api/status (security.last_error)
                logger.warning("Security correlation failed (%s)", type(exc).__name__)
        if self._dispatcher is not None:
            counts["anomalies_queued"] = self.dispatch_pending()
        else:
            counts["anomalies_summarized"] = self.summarize_pending()
        self.last_duration_ms = int((time.monotonic() - started) * 1000)
        self.last_run_at = _utc_now_iso()
        self.last_counts = counts
        self.last_error = None
        self.consecutive_failures = 0
        return counts

    def _complete_at(self, now: datetime) -> datetime | None:
        """Event time up to which data is complete: the ingest watermark when
        wired (web app), else one hour before `now` (an hour is final once
        the following hour, which re-checks it live, has also passed). None
        (watermark unknown, or reading it failed): nothing is final yet."""
        if self.complete_until is None:
            return now - timedelta(hours=1)
        try:
            return self.complete_until(now)
        except Exception as exc:  # noqa: BLE001 - catch-up waits; live detection goes on
            logger.warning("Reading the ingest watermark for catch-up failed (%s)", type(exc).__name__)
            return None

    def detect_once(self, now: datetime) -> dict[str, int]:
        """Live windows (previous + current hour) plus up to
        catchup_hours_per_tick complete, never-evaluated past hours (oldest
        first). A complete hour (it ends at or before the ingest watermark) is
        marked in insights_evaluated_hours once evaluated, and a marked hour is
        never evaluated again, live or by catch-up, across restarts too."""
        counts = {"anomalies_created": 0, "anomalies_updated": 0, "anomalies_recurred": 0,
                  "anomalies_unchanged": 0, "anomalies_suppressed": 0, "catchup_hours": 0}
        touched: list[int] = []
        live = self.detector._windows(now)  # also refreshes learning / history_hours / rollup use
        done = self.store.evaluated_hours([int(w.start.timestamp()) for w in live])
        live = [w for w in live if int(w.start.timestamp()) not in done]
        complete = self._complete_at(now)
        catchup: list[_Window] = []
        pending = 0
        if complete is not None and self.cfg.insights.catchup_hours_per_tick > 0:
            catchup, pending = self.detector.catchup_windows(
                complete, exclude={int(w.start.timestamp()) for w in live},
                limit=self.cfg.insights.catchup_hours_per_tick)
        # Oldest first, so a day's row ends on its newest occurrence. Bounded
        # by count and by time (always at least one hour, so it progresses).
        deadline = time.monotonic() + float(self.cfg.insights.catchup_budget_secs)
        for window in catchup:
            if counts["catchup_hours"] and time.monotonic() >= deadline:
                break
            self._record(self.detector.detect_all(now, windows=[window]), now, counts, touched)
            self.store.mark_hours_evaluated([int(window.start.timestamp())], "catchup")
            counts["catchup_hours"] += 1
        # Called every run, even with no live window left (it then finds
        # nothing): a failing detector surfaces on each run, as before.
        self._record(self.detector.detect_all(now, windows=live), now, counts, touched)
        final = [int(w.start.timestamp()) for w in live
                 if not w.partial and complete is not None and w.hour_end <= complete]
        self.store.mark_hours_evaluated(final, "live")
        self.catchup_pending_hours = max(0, pending - counts["catchup_hours"])
        if self.classifier is not None and touched:
            for row in self.store.anomalies_by_id(touched):
                try:
                    self.classifier(row)
                except Exception as exc:  # noqa: BLE001 - classification never fails detection
                    logger.warning("Classifying anomaly %s failed (%s)", row.get("id"), type(exc).__name__)
        return counts

    def _record(self, anomalies: list[dict[str, Any]], now: datetime, counts: dict[str, int],
                touched: list[int]) -> None:
        for anomaly in anomalies:
            # The day of the window, not of the run: the previous hour checked
            # just after midnight belongs to the day before.
            day = str(anomaly["evidence"].get("window_start") or now.strftime("%Y-%m-%d"))[:10]
            status = "suppressed_cold_start" if anomaly.get("suppressed") else "new"
            anomaly_id, outcome = self.store.record_detection(
                type=anomaly["type"],
                namespace=anomaly["namespace"],
                pod=anomaly["pod"],
                rule_key=anomaly["rule_key"],
                severity=anomaly["severity"],
                evidence=anomaly["evidence"],
                detected_day=day,
                status=status,
            )
            counts[f"anomalies_{outcome}"] += 1
            if outcome != "unchanged":
                touched.append(anomaly_id)

    def dispatch_pending(self) -> int:
        """Hand pending anomalies to the summary queue; returns how many it took."""
        limit = max(50, self.cfg.ai.max_anomalies_per_tick * 10)
        try:
            return int(self._dispatcher(self.store.pending_ai_anomalies(limit)) or 0)  # type: ignore[misc]
        except Exception as exc:  # the queue must never fail detection
            logger.warning("Could not queue anomalies for AI summaries (%s)", type(exc).__name__)
            return 0

    def summarize_pending(self) -> int:
        summarizer = self._summarizer or (lambda anomaly: None)
        count = 0
        pending = self.store.pending_ai_anomalies(self.cfg.ai.max_anomalies_per_tick)
        pending_ids = {int(a["id"]) for a in pending}
        self._ai_failures = {k: v for k, v in self._ai_failures.items() if k in pending_ids}
        for anomaly in pending:
            anomaly_id = int(anomaly["id"])
            try:
                result = summarizer(anomaly)
            except Exception as exc:
                self.last_ai_error = str(exc)[:500]
                self.last_ai_error_at = _utc_now_iso()
                failures = self._ai_failures.get(anomaly_id, 0) + 1
                logger.warning(
                    "AI summarization failed for anomaly %s (attempt %d/%d): %s",
                    anomaly_id, failures, _MAX_AI_ATTEMPTS_PER_ANOMALY, exc,
                )
                if failures >= _MAX_AI_ATTEMPTS_PER_ANOMALY:
                    # Provider error messages are already key-redacted.
                    self.store.record_ai_failure(anomaly_id, str(exc)[:500])
                    self._ai_failures.pop(anomaly_id, None)
                else:
                    self._ai_failures[anomaly_id] = failures
                continue
            self._ai_failures.pop(anomaly_id, None)
            self.last_ai_error = None
            if result:
                self.store.save_ai_summary(
                    int(anomaly["id"]),
                    result["summary"],
                    result.get("suggested_action", ""),
                    result.get("steps"),
                )
                count += 1
        return count
