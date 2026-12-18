"""Performance benchmark: N concurrent asyncio+httpx clients against live uvicorn servers.

Scenarios: direct tool call (no gateway) vs gateway allow, gateway deny, gateway payment. Also audit.verify()
time at 1k/10k/100k rows and server memory. Resource-aware: caps concurrency by CPU count and prints an
ETA; the default run finishes well under 5 minutes on a laptop.

  python -m evals run --suite perf [--perf-seconds 8]
"""
import asyncio
import base64
import contextlib
import ctypes
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import tracemalloc

import httpx

from agentpass import keys
from agentpass.audit import AuditLog, _digest, _head_message
from agentpass.identity import Issuer

from .stats import percentile

ROOT = pathlib.Path(__file__).resolve().parent.parent
POLICY = str(ROOT / "evals" / "policies" / "perf.yaml")
ADMIN, USER = keys.generate(), keys.generate()  # fresh strong keys per run (never defaults)
DEFAULT_SECONDS = 8.0
VERIFY_SIZES = (1_000, 10_000, 100_000)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rss_mb(pid: int) -> float | None:
    """Resident memory of a process, without psutil."""
    try:
        if sys.platform == "win32":
            class PMC(ctypes.Structure):
                _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                            ("PeakPagefileUsage", ctypes.c_size_t)]
            k32, psapi = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
            k32.OpenProcess.restype = ctypes.c_void_p
            h = k32.OpenProcess(0x0410, False, pid)  # QUERY_INFORMATION | VM_READ
            if not h:
                return None
            pmc = PMC()
            pmc.cb = ctypes.sizeof(PMC)
            ok = psapi.GetProcessMemoryInfo(ctypes.c_void_p(h), ctypes.byref(pmc), pmc.cb)
            k32.CloseHandle(ctypes.c_void_p(h))
            return round(pmc.WorkingSetSize / 2 ** 20, 1) if ok else None
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024, 1)
    except (OSError, AttributeError, ValueError):
        return None
    return None


@contextlib.contextmanager
def server(app: str, env: dict):
    port = _free_port()
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--port", str(port), "--log-level", "warning",
                             "--no-access-log"], cwd=ROOT, env={**os.environ, **env},
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                httpx.get(url + "/docs", timeout=0.5)
                break
            except httpx.TransportError:
                if proc.poll() is not None:
                    raise RuntimeError(proc.stderr.read().decode()[-2000:])
                time.sleep(0.1)
        yield url, proc
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()


async def _load(url: str, path: str, body: dict, headers: dict, concurrency: int, seconds: float,
                expect: int) -> dict:
    lat: list[float] = []
    errors = 0
    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)
    async with httpx.AsyncClient(base_url=url, headers=headers, limits=limits, timeout=30) as client:
        for _ in range(min(50, concurrency * 2)):  # warm-up, not measured
            await client.post(path, json=body)
        stop = time.perf_counter() + seconds
        payload = json.dumps(body).encode()

        async def worker():
            nonlocal errors
            while time.perf_counter() < stop:
                t0 = time.perf_counter()
                r = await client.post(path, content=payload, headers={"Content-Type": "application/json"})
                lat.append((time.perf_counter() - t0) * 1000)
                if r.status_code != expect:
                    errors += 1
        t0 = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(concurrency)))
        elapsed = time.perf_counter() - t0
    lat.sort()
    return {"requests": len(lat), "errors": errors, "rps": round(len(lat) / elapsed, 1),
            "p50": round(percentile(lat, 50), 3), "p95": round(percentile(lat, 95), 3),
            "p99": round(percentile(lat, 99), 3), "mean": round(sum(lat) / len(lat), 3) if lat else None}


def build_audit(path: str, n: int, key) -> AuditLog:
    """Write n chained rows quickly (one transaction) so verify() can be timed at scale."""
    every = int(os.environ.get("AGENTPASS_AUDIT_CHECKPOINT_EVERY", "100"))
    log = AuditLog(path, signer=key, checkpoint_every=every)
    prev, rows, cps = log.genesis, [], []
    ts = time.time()
    for i in range(1, n + 1):
        payload = json.dumps({"agent": "bench", "tool": "calendar.read", "decision": "allow", "n": i}, sort_keys=True)
        digest = _digest(prev, ts + i, payload)
        rows.append((i, ts + i, payload, prev, digest))
        if i % every == 0:
            cps.append((i, digest, ts + i, base64.b64encode(key.sign(_head_message(log.log_id, i, digest))).decode()))
        prev = digest
    log.db.executemany("INSERT INTO audit VALUES (?, ?, ?, ?, ?)", rows)
    log.db.executemany("INSERT INTO audit_checkpoints VALUES (?, ?, ?, ?)", cps)
    log.db.commit()
    log.db.close()
    return AuditLog(path, signer=key)  # reopen: head comes from the DB


def bench_verify(sizes=VERIFY_SIZES, log=print) -> dict:
    out = {}
    key = Issuer().key
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        for n in sizes:
            log(f"  audit.verify at {n:,} rows ...")
            audit = build_audit(str(pathlib.Path(d) / f"a{n}.db"), n, key)
            tracemalloc.start()
            t0 = time.perf_counter()
            report = audit.verify_report()
            dt = time.perf_counter() - t0
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            audit.db.close()
            out[str(n)] = {"seconds": round(dt, 4), "valid": report["valid"], "peak_mb": round(peak / 2 ** 20, 1),
                           "rows_per_s": round(n / dt)}
    return out


def run_perf(seconds: float | None = None, quick: bool = False, log=print) -> dict:
    seconds = seconds or DEFAULT_SECONDS
    cpus = os.cpu_count() or 2
    # Client and server share the laptop: past a few clients we only measure queueing, so cap it.
    concurrency = max(2, min(8, cpus // 2))
    scenarios = 5
    eta = scenarios * 2 * (seconds + 1) + 6 + (2 if quick else 25)
    log(f"perf: {cpus} CPUs, latency at 1 client, throughput at {concurrency} clients, "
        f"{seconds:.0f}s per phase, ETA ~{eta:.0f}s")
    result = {"cpus": cpus, "concurrency": concurrency, "seconds_per_scenario": seconds, "latency": {},
              "throughput": {}, "config": {k: os.environ.get(k) for k in (
                  "AGENTPASS_SQLITE_JOURNAL", "AGENTPASS_SQLITE_SYNC", "AGENTPASS_AUDIT_WITNESS",
                  "AGENTPASS_AUDIT_CHECKPOINT_EVERY")}}

    def measure(name, url, path, body, headers, code):
        log(f"  {name}: latency (1 client) ...")
        result["latency"][name] = asyncio.run(_load(url, path, body, headers, 1, seconds, code))
        log(f"  {name}: throughput ({concurrency} clients) ...")
        result["throughput"][name] = asyncio.run(_load(url, path, body, headers, concurrency, seconds, code))

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        env = {"AGENTPASS_POLICY": POLICY, "AGENTPASS_ADMIN_KEY": ADMIN, "AGENTPASS_PROFILE": POLICY,
               "AGENTPASS_USER_KEY": USER,
               # the "allow path" is measured with a bare identity token (policy only), as before; the full
               # stack inside a task mandate is measured separately below
               "AGENTPASS_DEV": "1",
               "AGENTPASS_AUDIT_DB": str(pathlib.Path(d) / "audit.db"),
               "AGENTPASS_STATE_DB": str(pathlib.Path(d) / "state.db")}
        cal = {"tool": "calendar.read", "args": {}}
        with server("evals.perf_direct:app", {}) as (url, _):
            measure("direct", url, "/direct", cal, {}, 200)
        with server("agentpass.gateway:app", env) as (url, proc):
            tok = httpx.post(f"{url}/agents/bench/token", json={"principal": "perf"},
                             headers={"X-Admin-Key": ADMIN}).json()["token"]
            auth = {"Authorization": f"Bearer {tok}"}
            mem_before = rss_mb(proc.pid)
            for name, body, code in [
                ("gateway_allow", cal, 200),
                ("gateway_deny", {"tool": "files.delete", "args": {}}, 403),
                ("gateway_payment", {"tool": "wallet.pay", "args": {"to": "x", "amount": "0.01"}}, 200),
            ]:
                measure(name, url, "/call", body, auth, code)
            # full stack: a confirmed task mandate, so policy, mandate, taint and content all run on every call
            m = httpx.post(f"{url}/tasks", json={"agent": "bench-m", "principal": "perf",
                                                 "request": "Email ops a short status note"},
                           headers={"X-User-Key": USER}).json()
            mtok = httpx.post(f"{url}/tasks/{m['id']}/confirm", headers={"X-User-Key": USER}).json()["token"]
            measure("gateway_mandate_email", url, "/call",
                    {"tool": "email.send", "args": {"to": "ops@example.com", "subject": "status", "body": "all good"}},
                    {"Authorization": f"Bearer {mtok}"}, 200)
            mem_after = rss_mb(proc.pid)
            audit = httpx.get(f"{url}/audit?limit=1", headers={"X-Admin-Key": ADMIN}, timeout=120).json()
            result["server_memory_mb"] = {"after_startup": mem_before, "after_load": mem_after}
            result["audit_rows_written"] = audit["entries"][0]["id"] if audit["entries"] else 0
            result["audit_valid_after_load"] = audit["valid"]
    d, g = result["latency"]["direct"], result["latency"]["gateway_allow"]
    result["overhead_ms"] = {p: round(g[p] - d[p], 3) for p in ("p50", "p95", "p99")}
    fm = result["latency"].get("gateway_mandate_email")
    if fm:  # the full stack (policy + mandate + taint + content) vs the direct call
        result["overhead_full_ms"] = {p: round(fm[p] - d[p], 3) for p in ("p50", "p95", "p99")}
    result["verify"] = bench_verify(VERIFY_SIZES[:2] if quick else VERIFY_SIZES, log)
    return result


def perf_section(perf: dict, charts: list[str]) -> list[str]:
    lines = ["## Performance", "",
             f"{perf['cpus']} CPUs, asyncio + httpx client, one uvicorn worker, on-disk SQLite audit and state, "
             f"{perf['seconds_per_scenario']:.0f} s per phase. Client and server share the machine. Latency is measured "
             f"with 1 client (no queueing); throughput with {perf['concurrency']} concurrent clients.", "",
             f"| Scenario | p50 ms | p95 ms | p99 ms | Requests (1 client) | RPS at {perf['concurrency']} clients | "
             f"p99 ms at {perf['concurrency']} clients | Errors |", "|---|---|---|---|---|---|---|---|"]
    for name, m in perf["latency"].items():
        t = perf.get("throughput", {}).get(name, {})
        lines.append(f"| {name} | {m['p50']} | {m['p95']} | {m['p99']} | {m['requests']} | {t.get('rps')} | "
                     f"{t.get('p99')} | {m['errors'] + t.get('errors', 0)} |")
    o = perf["overhead_ms"]
    lines += ["", f"Gateway overhead vs direct call (allow path, 1 client): p50 +{o['p50']} ms, p95 +{o['p95']} ms, "
                  f"p99 +{o['p99']} ms."
              + (f" Full stack inside a task mandate (policy, mandate, taint, content): p50 "
                 f"+{perf['overhead_full_ms']['p50']} ms, p95 +{perf['overhead_full_ms']['p95']} ms, "
                 f"p99 +{perf['overhead_full_ms']['p99']} ms." if perf.get("overhead_full_ms") else ""),
              "", f"Server memory: {perf['server_memory_mb']['after_startup']} MB after startup, "
                  f"{perf['server_memory_mb']['after_load']} MB after {perf['audit_rows_written']:,} audited calls "
                  f"(chain valid: {perf['audit_valid_after_load']}).", "",
              "| audit.verify() rows | Seconds | Rows/s | Peak Python memory |", "|---|---|---|---|"]
    for n, v in perf["verify"].items():
        lines.append(f"| {int(n):,} | {v['seconds']} | {v['rows_per_s']:,} | {v['peak_mb']} MB |")
    lines.append("")
    if "perf_latency.png" in charts:
        lines += ["![Latency](perf_latency.png)", ""]
    return lines
