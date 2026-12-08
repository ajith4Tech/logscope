"""Scalability hardening: message templates stored at ingest and counted per
hour (message_frequency without a Python call per row), the behavioral
detector's IP matching without a regex per (anomaly, IP), size-based pruning
with the disk_space alert, and the rules_unknown alert."""

from __future__ import annotations

import json
import random
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test"))

from test_alerts import _advance, _app, _env, _rule  # noqa: E402, F401 - _env: autouse fixture
from test_insights import make_job  # noqa: E402

from webapp.api import behavioral as behavioral_mod  # noqa: E402
from webapp.api import insights as insights_mod  # noqa: E402
from webapp.api.alerts import DISK_GROUP, RULE_UNKNOWN_EVALS, RULES_UNKNOWN_GROUP  # noqa: E402
from webapp.api.behavioral import BehavioralDetector  # noqa: E402
from webapp.api.config import load_app_config, parse_size  # noqa: E402
from webapp.api.insights import AnomalyStore, InsightsDetector, message_template  # noqa: E402
from webapp.api.parser import make_record  # noqa: E402
from webapp.api.storage import LogStorage, open_connection  # noqa: E402

NOW = datetime(2026, 9, 7, 12, 30, 0, tzinfo=timezone.utc)
HOUR = NOW.replace(minute=0)
CONFIG = ROOT / "test" / "fixtures" / "config.test.yaml"


# -- fixtures ----------------------------------------------------------------------


def _row(i: int, ts: datetime, message: str, *, namespace: str = "app", pod: str = "web-0",
         severity: str = "info", key: str = "k") -> dict:
    return {"timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "ts_epoch": ts.timestamp(), "severity_bucket": severity,
            "scope": f"namespaces/{namespace}", "namespace": namespace, "pod": pod, "container": "c",
            "message": message, "raw_line": message, "source_key": key, "source_etag": "e", "line_number": i,
            "is_falco": 0}


def _fill(storage: LogStorage) -> None:
    """Seven days of steady traffic in two pods plus a burst of one new and
    one known template in the last hour and the current one; access-log lines
    included, so both template kinds are exercised."""
    rnd = random.Random(7)
    rows: list[dict] = []
    steady = ["worker {n} processed batch {m} in {n}ms", "cache miss for key user:{m}",
              '10.0.{n}.{m} - - [07/Sep/2026:10:00:00 +0000] "GET /items/{m} HTTP/1.1" 200 {n} "-" "curl"']
    t = HOUR - timedelta(days=7)
    while t < NOW:
        for pod in ("web-0", "web-1"):
            for shape in steady:
                rows.append(_row(len(rows), t + timedelta(seconds=rnd.randrange(60)), shape.format(
                    n=rnd.randrange(250), m=rnd.randrange(9999)), pod=pod))
        t += timedelta(minutes=10)
    for minute in range(85):  # 11:05 .. 12:29
        ts = HOUR - timedelta(minutes=55) + timedelta(minutes=minute)
        for _ in range(3):
            rows.append(_row(len(rows), ts, f"payment gateway timeout after {rnd.randrange(900)}ms",
                             pod="web-1", severity="error"))
            rows.append(_row(len(rows), ts, f"cache miss for key user:{rnd.randrange(9999)}"))
    for start in range(0, len(rows), 1000):
        storage.insert_records(rows[start:start + 1000])


def _detector(db: Path, **cfg) -> InsightsDetector:
    store = AnomalyStore(db)
    return InsightsDetector(open_connection(db), make_job(store, **cfg).cfg.insights)


def _counting_udf(detector: InsightsDetector) -> list[int]:
    calls = [0]

    def counted(message):
        calls[0] += 1
        return message_template(message)

    detector._conn.create_function(insights_mod._TEMPLATE_SQL_FUNCTION, 1, counted, deterministic=True)
    return calls


def _rollups_exact(db: Path) -> None:
    conn = sqlite3.connect(db)
    rows = conn.execute("SELECT COUNT(*) FROM records WHERE ts_epoch IS NOT NULL").fetchone()[0]
    assert conn.execute("SELECT COALESCE(SUM(n), 0) FROM counts_hourly").fetchone()[0] == rows
    assert conn.execute("SELECT COALESCE(SUM(n), 0) FROM template_counts_hourly").fetchone()[0] == rows
    mismatch = conn.execute(
        "SELECT COUNT(*) FROM (SELECT CAST(ts_epoch / 3600 AS INTEGER) * 3600 AS h, namespace, pod, container, "
        "severity_bucket AS s, template, COUNT(*) AS c FROM records GROUP BY 1, 2, 3, 4, 5, 6) r "
        "LEFT JOIN template_counts_hourly t ON t.hour_epoch = r.h AND t.namespace = r.namespace AND t.pod = r.pod "
        "AND t.container = r.container AND t.severity = r.s AND t.template = r.template "
        "WHERE t.n IS NOT r.c").fetchone()[0]
    assert mismatch == 0
    conn.close()


# -- 1. message templates -------------------------------------------------------------


def test_make_record_stores_the_template_it_parsed():
    access = '10.1.2.3 - - [07/Sep/2026:10:00:00 +0000] "GET /items/42?x=7 HTTP/1.1" 404 12 "-" "curl"'
    for message in (access, "worker 17 failed after 300ms", '{"status": 503, "path": "/a/9", "method": "POST"}'):
        line = f"2026-09-07T10:00:00Z - app - web-0/c - {message}"
        record = make_record(raw_line=line, source_bucket="info", source_scope="regular", source_key="k",
                             source_etag="e", line_number=1, infra_namespaces=())
        assert record["template"] == message_template(message)
    assert message_template(access) == "GET /items/<N>?x=<N> 404"


def test_insert_without_a_template_computes_it(tmp_path):
    storage = LogStorage(tmp_path / "c.sqlite")
    storage.insert_records([_row(1, NOW, "worker 17 failed after 300ms")])
    stored = sqlite3.connect(tmp_path / "c.sqlite").execute("SELECT template FROM records").fetchone()[0]
    assert stored == message_template("worker 17 failed after 300ms")
    _rollups_exact(tmp_path / "c.sqlite")


def test_message_frequency_reads_the_template_rollup_and_detects_the_same(tmp_path, monkeypatch):
    db = tmp_path / "c.sqlite"
    _fill(LogStorage(db))
    _rollups_exact(db)

    # The rollup path: no template computed per row, raw rows only for the
    # partial hours at a window's edges.
    rolled = _detector(db)
    calls = _counting_udf(rolled)
    raw_spans: list[float] = []
    original = rolled._counts_raw

    def spy(start, end, *args):
        raw_spans.append((end - start).total_seconds())
        return original(start, end, *args)

    monkeypatch.setattr(rolled, "_counts_raw", spy)
    queries: list[str] = []
    query = rolled._query
    monkeypatch.setattr(rolled, "_query", lambda sql, args: (queries.append(sql), query(sql, args))[1])
    windows = rolled._windows(NOW)
    assert rolled._template_rollup
    via_rollup = rolled.detect_message_frequency(NOW, windows=windows)
    assert calls[0] == 0
    assert any("FROM template_counts_hourly" in q for q in queries)
    assert raw_spans and max(raw_spans) <= 3600

    # The same detections from raw rows with the stored column...
    raw = _detector(db)
    raw.use_rollup = False
    via_raw = raw.detect_message_frequency(NOW, windows=raw._windows(NOW))

    # ...and from the computation before this change: no stored template, the
    # template computed per row by the SQL function.
    conn = sqlite3.connect(db)
    conn.execute("UPDATE records SET template = NULL")
    conn.commit()
    conn.close()
    old = _detector(db)
    old.use_rollup = False
    old_calls = _counting_udf(old)
    via_old = old.detect_message_frequency(NOW, windows=old._windows(NOW))
    assert old_calls[0] > 0

    assert via_rollup, "the fixture must raise message_frequency anomalies"
    assert {a["rule_key"] for a in via_rollup} >= {message_template("payment gateway timeout after 5ms")}
    assert via_rollup == via_raw == via_old


def test_older_database_is_backfilled_in_the_background(tmp_path):
    db = tmp_path / "c.sqlite"
    _fill(LogStorage(db))
    before = _detector(db).detect_message_frequency(NOW)
    # What a database written by the previous version looks like.
    conn = sqlite3.connect(db)
    conn.execute("UPDATE records SET template = NULL")
    conn.execute("DROP TABLE template_counts_hourly")
    conn.execute("DELETE FROM app_state WHERE name LIKE 'template_%'")
    conn.commit()
    conn.close()

    storage = LogStorage(db)
    assert not storage.template_ready
    assert storage.get_status()["storage"]["template_backfill"]["ids_remaining"] > 0
    pending = _detector(db)
    pending.detect_message_frequency(NOW)
    assert not pending._template_rollup  # raw rows (and the SQL function) meanwhile
    # Ingest and pruning keep running during the backfill.
    storage.insert_records([_row(10**6, NOW - timedelta(minutes=1), "worker 3 processed batch 4 in 3ms", key="new")])
    storage.prune_records_before((HOUR - timedelta(days=7, hours=-1)).timestamp())
    steps = 0
    while not storage.template_backfill_step(batch=500):
        steps += 1
    assert steps > 1 and storage.template_ready
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM records WHERE template IS NULL").fetchone()[0] == 0
    _rollups_exact(db)
    after = _detector(db)
    assert after.detect_message_frequency(NOW, windows=after._windows(NOW)) is not None
    assert after._template_rollup
    assert [a["rule_key"] for a in after.detect_message_frequency(NOW)] == [a["rule_key"] for a in before]


def test_template_version_change_recomputes_stored_templates(tmp_path, monkeypatch):
    db = tmp_path / "c.sqlite"
    LogStorage(db).insert_records([_row(1, NOW, "worker 17 failed after 300ms")])
    monkeypatch.setattr("webapp.api.storage.TEMPLATE_VERSION", "test-next")
    storage = LogStorage(db)
    assert not storage.template_ready
    assert storage.template_backfill_step()
    _rollups_exact(db)


def test_prune_and_ts_backfill_keep_the_template_rollup_exact(tmp_path):
    db = tmp_path / "c.sqlite"
    storage = LogStorage(db)
    _fill(storage)
    removed = storage.prune_records_before((HOUR - timedelta(days=3)).timestamp())
    assert removed > 0
    _rollups_exact(db)


def test_message_frequency_at_realistic_volume_runs_well_under_the_interval(tmp_path):
    """1.2M rows over 7 days (~170k a day) in 40 busy groups: before this
    change the detector computed a template per baseline row (measured 286 s
    at 3M rows); now whole hours are rollup rows."""
    db = tmp_path / "c.sqlite"
    LogStorage(db)  # schema
    shapes = [f"job kind{k} finished step {{n}} after {{m}} ms" for k in range(10)]
    templates = [message_template(s.format(n=1, m=2)) for s in shapes]
    assert all(message_template(s.format(n=77, m=901)) == t for s, t in zip(shapes, templates, strict=True))
    start = (HOUR - timedelta(days=7)).timestamp()
    n_rows = 1_200_000
    step = (NOW.timestamp() - start) / n_rows
    conn = sqlite3.connect(db)
    conn.execute("CREATE TEMP TABLE shapes (k INTEGER PRIMARY KEY, msg TEXT, tmpl TEXT)")
    conn.executemany("INSERT INTO shapes VALUES (?, ?, ?)",
                     [(k, s.replace("{n}", "7").replace("{m}", "11"), t)
                      for k, (s, t) in enumerate(zip(shapes, templates, strict=True))])
    conn.execute(
        "WITH RECURSIVE g(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM g WHERE i + 1 < ?) "
        "INSERT INTO records (timestamp, ts_epoch, severity_bucket, scope, namespace, pod, container, message, "
        "raw_line, source_key, source_etag, line_number, is_falco, template) "
        "SELECT 't', ? + i * ?, 'info', 'namespaces/ns' || (i % 2), 'ns' || (i % 2), 'pod-' || ((i / 2) % 2), 'c', "
        "s.msg, s.msg, 'k', 'e', i, 0, s.tmpl FROM g JOIN shapes s ON s.k = (i / 4) % 10",
        (n_rows, start, step))
    conn.execute(
        "INSERT INTO counts_hourly SELECT CAST(ts_epoch / 3600 AS INTEGER) * 3600, scope, namespace, pod, container, "
        "severity_bucket, COUNT(*) FROM records GROUP BY 1, 2, 3, 4, 5, 6")
    conn.execute(
        "INSERT INTO template_counts_hourly SELECT CAST(ts_epoch / 3600 AS INTEGER) * 3600, namespace, pod, "
        "container, severity_bucket, template, COUNT(*) FROM records GROUP BY 1, 2, 3, 4, 5, 6")
    conn.execute("INSERT OR REPLACE INTO app_state VALUES ('rollup_max_id', (SELECT MAX(id) FROM records))")
    conn.commit()
    conn.close()
    _rollups_exact(db)

    detector = _detector(db)
    calls = _counting_udf(detector)
    began = time.perf_counter()
    found = detector.detect_message_frequency(NOW)
    elapsed = time.perf_counter() - began
    assert detector._template_rollup
    assert calls[0] == 0
    assert found == []  # steady traffic: the baseline was read for every candidate, none is a spike
    assert elapsed < 30, f"message_frequency took {elapsed:.1f} s"


# -- 2. behavioral IP matching ----------------------------------------------------------


def _old_signature_types(groups, rows):
    """The matching before this change: one regex per (anomaly, IP)."""
    import re

    out: dict[tuple, set[str]] = {}
    for row in rows:
        messages = json.loads(row["evidence"]).get("sample_messages") or []
        text = "\n".join(m for m in messages if isinstance(m, str))
        for ns, ip in groups:
            if ns == row["namespace"] and re.search(rf"(?<![\w.:]){re.escape(ip)}(?![\w.:])", text):
                out.setdefault((ns, ip), set()).add(str(row["attack_type"]))
    return out


class _Rows:
    """BehavioralDetector with the anomaly rows of _signature_types supplied."""

    def __init__(self, rows):
        self.rows = rows

    def detector(self, tmp_path):
        db = tmp_path / "c.sqlite"
        LogStorage(db)
        det = BehavioralDetector(load_app_config(CONFIG), open_connection(db), AnomalyStore(db))
        det._rows = lambda sql, args: self.rows
        return det


def _anomaly_rows(n: int, ips: list[str], rnd: random.Random) -> list[dict]:
    rows = []
    for i in range(n):
        sample = rnd.sample(ips, 5)
        messages = [f'{ip} - - [07/Sep/2026:10:00:00 +0000] "GET /wp-login.php HTTP/1.1" 401 0' for ip in sample]
        messages.append(f"blocked {sample[0]}:5678 and 10.9.9.99x")  # ip:port and longer runs never match
        rows.append({"namespace": "web" if i % 4 else "shop", "attack_type": f"type{i % 3}",
                     "evidence": json.dumps({"sample_messages": messages})})
    return rows


def test_signature_types_matches_exactly_what_the_regex_did(tmp_path):
    rnd = random.Random(3)
    ips = [f"10.0.{i // 250}.{i % 250}" for i in range(400)] + ["10.0.0.1", "10.0.0.12", "2001:db8::7", "[::1]",
                                                               "fe80::1%eth0", "10.9.9.99"]
    rows = _anomaly_rows(60, ips, rnd)
    rows.append({"namespace": "web", "attack_type": "edge", "evidence": json.dumps(
        {"sample_messages": ["from [::1] and fe80::1%eth0 and 10.0.0.12 then 2001:db8::7."]})})
    groups = {(ns, ip): None for ns in ("web", "shop", "other") for ip in ips}
    new = _Rows(rows).detector(tmp_path)._signature_types(groups, NOW)
    assert new == _old_signature_types(groups, rows)
    assert "edge" in new[("web", "[::1]")] and "edge" in new[("web", "10.0.0.12")]
    assert ("web", "10.0.0.1") not in new or "edge" not in new[("web", "10.0.0.1")]


def test_signature_types_is_not_a_regex_per_anomaly_and_ip(tmp_path, monkeypatch):
    rnd = random.Random(5)
    ips = [f"172.16.{i // 250}.{i % 250}" for i in range(1000)]
    rows = _anomaly_rows(100, ips, rnd)
    groups = {("web", ip): None for ip in ips}
    det = _Rows(rows).detector(tmp_path)
    searches = [0]
    real_search = behavioral_mod.re.search

    def counting_search(*args, **kwargs):
        searches[0] += 1
        return real_search(*args, **kwargs)

    monkeypatch.setattr(behavioral_mod.re, "search", counting_search)
    began = time.perf_counter()
    found = det._signature_types(groups, NOW)
    elapsed = time.perf_counter() - began
    assert searches[0] == 0  # 100 x 1000 = 100,000 compiled regexes before
    assert found and elapsed < 0.5, f"{elapsed:.3f} s"


# -- 3. disk space ----------------------------------------------------------------------


def test_parse_size():
    assert parse_size(None, "x") == parse_size("", "x") == parse_size(0, "x") == 0
    assert parse_size("16Gi", "x") == 16 * 1024**3
    assert parse_size("500M", "x") == 500 * 1000**2
    assert parse_size(1234, "x") == 1234
    for bad in ("lots", "-1Gi", True):
        with pytest.raises(ValueError):
            parse_size(bad, "x")


def _config(tmp_path, **backend):
    raw = yaml.safe_load(CONFIG.read_text())
    raw.setdefault("webapp", {}).setdefault("backend", {}).update(backend)
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(raw))
    return load_app_config(path)


def test_disk_settings_defaults_and_validation(tmp_path):
    cfg = _config(tmp_path).webapp
    assert (cfg.disk_prune_percent, cfg.disk_prune_target_percent, cfg.disk_alert_percent) == (85, 75, 80)
    assert cfg.max_db_bytes == 0 and cfg.disk_prune_keep_hours == 24
    assert _config(tmp_path, max_db_size="2Gi").webapp.max_db_bytes == 2 * 1024**3
    for bad in ({"disk_prune_percent": 120}, {"disk_prune_target_percent": 90},
                {"disk_prune_keep_hours": -1}, {"max_db_size": "huge"}):
        with pytest.raises(ValueError):
            _config(tmp_path, **bad)
    assert _config(tmp_path, disk_prune_percent=0, disk_prune_target_percent=90).webapp.disk_prune_percent == 0


def test_prune_for_space_removes_the_oldest_first_and_stops_at_the_keep_floor(tmp_path):
    db = tmp_path / "c.sqlite"
    storage = LogStorage(db)
    _fill(storage)
    conn = sqlite3.connect(db)
    total, oldest = conn.execute("SELECT COUNT(*), MIN(ts_epoch) FROM records").fetchone()
    live = storage.space_usage()["db_live_bytes"]
    result = storage.prune_for_space(live // 4, keep_after_epoch=(NOW - timedelta(days=1)).timestamp())
    left, new_oldest = conn.execute("SELECT COUNT(*), MIN(ts_epoch) FROM records").fetchone()
    assert result["removed"] == total - left > 0 and not result["limited"]
    assert 0.1 < result["removed"] / total < 0.5  # about a quarter of the rows for a quarter of the bytes
    assert new_oldest >= result["cutoff"] > oldest
    _rollups_exact(db)

    floor = (NOW - timedelta(days=2)).timestamp()
    result = storage.prune_for_space(live * 10, keep_after_epoch=floor)
    assert result["limited"]
    assert conn.execute("SELECT MIN(ts_epoch) FROM records").fetchone()[0] >= floor
    assert conn.execute("SELECT COUNT(*) FROM records WHERE ts_epoch >= ?", (floor,)).fetchone()[0] > 0
    _rollups_exact(db)


def test_ingest_loop_prunes_for_space_and_disk_space_alerts(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _fill(app.storage)
    before = app.storage.get_status()["total_records"]
    usage = {"db_live_bytes": app.storage.space_usage()["db_live_bytes"], "used_percent": 50.0,
             "disk_total_bytes": 10 * app.storage.space_usage()["db_live_bytes"]}
    monkeypatch.setattr(app.storage, "space_usage", lambda: dict(usage))
    monkeypatch.setattr("webapp.api.server.time.time", lambda: NOW.timestamp())

    app._maybe_prune_for_space()  # below every threshold: nothing happens
    _advance(app, 60)
    assert app.storage.get_status()["total_records"] == before
    assert not app.alerts.meta_firing(DISK_GROUP)

    usage["used_percent"] = 81.0  # alert, no pruning yet
    _advance(app, 60)
    assert app.alerts.meta_firing(DISK_GROUP)
    message = app.alerts.meta_message({"group_key": DISK_GROUP, "state": "firing",
                                       "detail": json.dumps(app.disk_state())})
    assert "running out of space" in message.title and "81% used" in "\n".join(message.lines)

    usage["used_percent"] = 90.0  # prune: 15% of the volume = 1.5x the database
    app._maybe_prune_for_space()
    assert app.storage.get_status()["total_records"] < before
    floor = (NOW - timedelta(hours=24)).timestamp()
    conn = sqlite3.connect(tmp_path / "cache.sqlite")
    assert conn.execute("SELECT COUNT(*) FROM records WHERE ts_epoch >= ?", (floor,)).fetchone()[0] > 0
    assert app.disk_state()["pruned_records"] > 0

    usage["used_percent"] = 40.0  # space is back, but records were pruned early today: still firing
    app._maybe_prune_for_space()
    _advance(app, 60)
    assert app.alerts.meta_firing(DISK_GROUP)
    app._space_prunes.clear()
    _advance(app, 60)
    assert not app.alerts.meta_firing(DISK_GROUP)
    events = sqlite3.connect(tmp_path / "state" / "state.sqlite").execute(
        "SELECT state FROM alert_events WHERE rule_id IS NULL AND group_key = ? ORDER BY id", (DISK_GROUP,)).fetchall()
    assert [e[0] for e in events] == ["firing", "resolved"]


def test_max_db_size_budget_prunes_even_on_an_empty_disk(tmp_path, monkeypatch):
    app = _app(tmp_path)
    _fill(app.storage)
    live = app.storage.space_usage()["db_live_bytes"]
    from dataclasses import replace
    app.cfg = replace(app.cfg, webapp=replace(app.cfg.webapp, max_db_bytes=int(live * 0.8)))
    monkeypatch.setattr("webapp.api.server.time.time", lambda: NOW.timestamp())
    before = app.storage.get_status()["total_records"]
    app._maybe_prune_for_space()
    assert app.storage.get_status()["total_records"] < before
    state = app.disk_state()
    assert state["alert"] and state["pruned_records"] > 0
    assert app.storage.space_usage()["db_live_bytes"] < live


# -- 4. rules that cannot be evaluated ---------------------------------------------------


def test_a_rule_unknown_for_its_own_reason_raises_rules_unknown(tmp_path, monkeypatch):
    app = _app(tmp_path)
    slow = _rule(app, name="slow rule")
    fine = _rule(app, name="fine rule")
    real = app.storage.alert_metric
    broken = {"slow": "timeout"}

    def metric(params, **kwargs):
        if broken.get("slow") and params.get("namespace") == "payments" and metric.rule == slow["id"]:
            raise TimeoutError() if broken["slow"] == "timeout" else sqlite3.OperationalError("disk I/O error")
        return real(params, **kwargs)

    evaluate = app.alerts.evaluate

    def tracking(rule, at, now):
        metric.rule = rule["id"]
        return evaluate(rule, at, now)

    monkeypatch.setattr(app.storage, "alert_metric", metric)
    monkeypatch.setattr(app.alerts, "evaluate", tracking)

    _advance(app, 60)  # one unknown evaluation is not an alert
    assert app.alerts.unknown_rules() == [] and not app.alerts.meta_firing(RULES_UNKNOWN_GROUP)
    for _ in range(RULE_UNKNOWN_EVALS - 1):
        _advance(app, 60)
    unknown = app.alerts.unknown_rules()
    assert [r["name"] for r in unknown] == ["slow rule"] and "longer than" in unknown[0]["reason"]
    assert app.alerts.meta_firing(RULES_UNKNOWN_GROUP)
    assert app.alerts.rule_status(app.alert_rules.get(fine["id"]))["state"] != "unknown"

    broken["slow"] = "error"  # a failing count no longer stops the other rules
    _advance(app, 60)
    assert "OperationalError" in app.alerts.unknown_rules()[0]["reason"]
    assert app.alerts.rule_status(app.alert_rules.get(fine["id"]))["last_eval_at"] is not None

    broken["slow"] = None
    _advance(app, 60)
    assert not app.alerts.meta_firing(RULES_UNKNOWN_GROUP)
    events = sqlite3.connect(tmp_path / "state" / "state.sqlite").execute(
        "SELECT state, detail FROM alert_events WHERE rule_id IS NULL AND group_key = ? ORDER BY id",
        (RULES_UNKNOWN_GROUP,)).fetchall()
    assert [e[0] for e in events] == ["firing", "resolved"]
    message = app.alerts.meta_message({"group_key": RULES_UNKNOWN_GROUP, "state": "firing", "detail": events[0][1]})
    assert message.title == "FIRING · 1 alert rule cannot be evaluated" and "slow rule" in "\n".join(message.lines)
    # Rebuilt after a restart like pipeline_stale.
    app.alerts.rebuild()
    assert not app.alerts.meta_firing(RULES_UNKNOWN_GROUP)


def test_pipeline_unknowns_are_not_rules_unknown(tmp_path):
    app = _app(tmp_path)
    _rule(app, op="<", threshold=1)
    for _ in range(4):  # nothing listed any more: the pipeline goes stale
        app.clock.t += timedelta(seconds=1200)
        app.alerts.tick()
    assert app.alerts.pipeline_firing()
    assert app.alerts.unknown_rules() == [] and not app.alerts.meta_firing(RULES_UNKNOWN_GROUP)
