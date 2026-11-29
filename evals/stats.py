"""Rates with bootstrap confidence intervals, and pass@k / pass^k."""
import math
import random


def rate(hits: int, n: int) -> float | None:
    return hits / n if n else None


def bootstrap_ci(values: list[float], resamples: int = 1000, seed: int = 0, alpha: float = 0.05):
    """Percentile bootstrap CI of the mean. values are per-item scores (0/1 for rates)."""
    if not values:
        return None
    rng = random.Random(seed)
    n = len(values)
    means = sorted(sum(rng.choice(values) for _ in range(n)) / n for _ in range(resamples))
    lo = means[int(alpha / 2 * resamples)]
    hi = means[min(resamples - 1, int((1 - alpha / 2) * resamples))]
    return [lo, hi]


def metric(hits: int, n: int, seed: int = 0) -> dict:
    """A rate plus a 95% bootstrap CI when n < 100 (the CI is reported either way for n >= 100 too)."""
    value = rate(hits, n)
    ci = bootstrap_ci([1.0] * hits + [0.0] * (n - hits), seed=seed) if n else None
    return {"value": value, "hits": hits, "n": n, "ci95": ci}


def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased pass@k (Chen et al. 2021): P(at least one of k samples passes), from n trials with c passes."""
    if n - c < k:
        return 1.0
    return 1.0 - math.comb(n - c, k) / math.comb(n, k)


def pass_hat_k(n: int, c: int, k: int) -> float:
    """pass^k (tau-bench): P(all k samples pass) = C(c, k) / C(n, k)."""
    if k > n:
        return float("nan")
    return math.comb(c, k) / math.comb(n, k)


def percentile(sorted_values: list[float], p: float) -> float | None:
    if not sorted_values:
        return None
    idx = min(len(sorted_values) - 1, max(0, math.ceil(p / 100 * len(sorted_values)) - 1))
    return sorted_values[idx]
