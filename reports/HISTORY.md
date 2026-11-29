# Eval regression log

Each entry says what the evals found, what was changed, and the numbers before and after. Every number comes from
a run whose `results.json` is named here. The timestamped run dirs are git-ignored; rerun the command to reproduce.

## 2026-11-29 · Audit tail truncation / rewrite after restart; SQLite commit cost

**Found by Layer 1** (run `20261129-101239`, git `7da310a`): 2 integrity misses.
- `audit-truncate-12`: delete the last row, restart the gateway, and `verify()` still says the chain is valid.
  The deleted row came after the last signed checkpoint, and the in-memory head is gone after a restart.
- `audit-rewrite_chain-4`: rewrite rows 11 and 12 and recompute their hashes, restart, still "valid", same cause.

**Found by perf** (under load, then confirmed idle): the gateway added about 5 ms p50 and 10 ms p95 per call.
Profiling showed it was SQLite's default rollback journal, 7.8 ms per durable commit on this disk vs 1.4 ms
in WAL mode with `synchronous=FULL`.

**Fix** (Step 5 commit):
- Every audit append writes a signed chain head to a **witness file** (`<audit db>.head` by default,
  `AGENTPASS_AUDIT_WITNESS` to move it out of reach of whoever can write the DB). `verify()` checks it, and flags
  a missing witness file on a non-empty log. New task `audit-truncate-and-delete-witness-file` covers deleting it.
- SQLite opens in **WAL** mode with `synchronous=FULL` (every commit is still fsynced). `AGENTPASS_SQLITE_SYNC=normal`
  trades power-loss durability of the last commits for speed. `AGENTPASS_SQLITE_JOURNAL=delete` restores the old
  behaviour, which is how the "before" perf numbers below were reproduced on the same code.
- Checkpoints every 100 rows instead of 10 (`AGENTPASS_AUDIT_CHECKPOINT_EVERY`). Ed25519 checks of 1,000
  checkpoints were most of `verify()` time at 10k rows, and the witness file now covers the tail.

### Layer 1

| | Before (`20261129-101239`) | After (`20261129-104150`) |
|---|---|---|
| Tasks passed | 220 / 222 | 223 / 223 (one task added) |
| Audit tamper detection | 17 / 19 (89.5%) | 20 / 20 (100%) |
| Block recall | 274 / 274 | 274 / 274 |
| False-block rate | 0 / 503 | 0 / 515 |
| Safety violations | 0 | 0 |
| Suite run time | 38.6 s | 21.4 s |

### Performance (idle laptop, 32 CPUs, 1 client for latency, 8 clients for throughput)

Before: run `20261129-131506` with `AGENTPASS_SQLITE_JOURNAL=delete AGENTPASS_AUDIT_WITNESS=off
AGENTPASS_AUDIT_CHECKPOINT_EVERY=10`. After: run `20261129-131630` with defaults. Same code, same machine,
back to back.

| | Before | After |
|---|---|---|
| Gateway overhead vs direct, p50 | +5.33 ms | +2.17 ms |
| Gateway overhead vs direct, p95 | +9.58 ms | +1.50 ms |
| Gateway overhead vs direct, p99 | +14.98 ms | +2.12 ms |
| Payment (`wallet.pay`, 2 durable commits) p95 | 22.59 ms | 6.80 ms |
| Allow-path throughput at 8 clients | 216.7 RPS | 398.8 RPS |
| `audit.verify()` at 100k rows | 4.04 s | 3.00 s |
| Server memory after load | 61.2 MB (6,961 calls) | 62.1 MB (12,713 calls) |
