#!/usr/bin/env python3
"""Synthetic performance benchmark for BurpGuard using an isolated temp SQLite DB."""

import statistics
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "backend"))

from app import create_app  # noqa: E402

SYNTHETIC_TOKEN = "d" * 63 + "0"
BASE_TIME = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)


def percentile(samples, pct):
    ordered = sorted(samples)
    if not ordered:
        return 0.0
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


def make_event(request_id, offset_seconds, host):
    ts = (BASE_TIME + timedelta(seconds=offset_seconds)).isoformat().replace("+00:00", "Z")
    return {
        "request_id": request_id,
        "timestamp": ts,
        "host": host,
        "port": 443,
        "https": True,
        "method": "POST",
        "path": "/login",
        "status_code": 200,
        "outcome": "FAILURE",
    }


def run_benchmark():
    headers = {"X-BurpGuard-Token": SYNTHETIC_TOKEN}
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "bench.db"
        app = create_app(token=SYNTHETIC_TOKEN, db_path=db_path)
        client = app.test_client()

        # 1. Sequential ingestion (100 events across 5 hosts, triggers alerts)
        ingest_ms = []
        alert_ms = []
        t0 = time.perf_counter()
        for i in range(100):
            host = f"bench-{i % 5}.web-security-academy.net"
            ev = make_event(i + 1, i, host)
            s = time.perf_counter()
            resp = client.post("/api/events", json=ev, headers=headers)
            elapsed = (time.perf_counter() - s) * 1000.0
            assert resp.status_code == 200
            ingest_ms.append(elapsed)
            if resp.get_json()["detection_status"] == "ALERT_CREATED":
                alert_ms.append(elapsed)
        ingest_total_s = time.perf_counter() - t0

        # 2. Analytics query latency (30 iterations)
        analytics_ms = []
        for _ in range(30):
            s = time.perf_counter()
            resp = client.get("/api/analytics?bucket_minutes=5", headers=headers)
            elapsed = (time.perf_counter() - s) * 1000.0
            assert resp.status_code == 200
            analytics_ms.append(elapsed)

        # 3. Alert & event history query latency (30 iterations each)
        alerts_q_ms = []
        events_q_ms = []
        for _ in range(30):
            s = time.perf_counter()
            assert client.get("/api/alerts?limit=50", headers=headers).status_code == 200
            alerts_q_ms.append((time.perf_counter() - s) * 1000.0)
            s = time.perf_counter()
            assert client.get("/api/events?limit=50", headers=headers).status_code == 200
            events_q_ms.append((time.perf_counter() - s) * 1000.0)

        # 4. Concurrent mixed workload (8 threads x 10 ops: POST events + GET analytics/alerts)
        conc_errors = []
        conc_ms = []
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker(tid):
            local_client = app.test_client()
            barrier.wait(timeout=5)
            for j in range(10):
                try:
                    s = time.perf_counter()
                    if j % 2 == 0:
                        ev = make_event(1000 + tid * 10 + j, 500 + j, f"conc-{tid}.web-security-academy.net")
                        r = local_client.post("/api/events", json=ev, headers=headers)
                    else:
                        r = local_client.get("/api/analytics?bucket_minutes=5", headers=headers)
                    elapsed = (time.perf_counter() - s) * 1000.0
                    if r.status_code != 200:
                        raise RuntimeError(f"HTTP {r.status_code}")
                    with lock:
                        conc_ms.append(elapsed)
                except Exception as exc:
                    with lock:
                        conc_errors.append(str(exc))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        c_start = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        conc_total_s = time.perf_counter() - c_start

    print(f"Ingestion (n=100): {100 / ingest_total_s:.1f} req/s | p50={statistics.median(ingest_ms):.2f}ms | p95={percentile(ingest_ms, 95):.2f}ms")
    print(f"Alert-creating events (n={len(alert_ms)}): p50={statistics.median(alert_ms):.2f}ms | p95={percentile(alert_ms, 95):.2f}ms")
    print(f"GET /api/alerts (n=30): p50={statistics.median(alerts_q_ms):.2f}ms | p95={percentile(alerts_q_ms, 95):.2f}ms")
    print(f"GET /api/events (n=30): p50={statistics.median(events_q_ms):.2f}ms | p95={percentile(events_q_ms, 95):.2f}ms")
    print(f"GET /api/analytics (n=30): p50={statistics.median(analytics_ms):.2f}ms | p95={percentile(analytics_ms, 95):.2f}ms")
    print(f"Concurrent mixed (8t x 10ops): {len(conc_ms) / conc_total_s:.1f} req/s | p50={statistics.median(conc_ms):.2f}ms | p95={percentile(conc_ms, 95):.2f}ms | errors={len(conc_errors)}")
    if conc_errors:
        print("CONCURRENCY_ERRORS:", conc_errors, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    run_benchmark()
