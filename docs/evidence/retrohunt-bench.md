# Retrohunt benchmark (replicated history)

Run 2026-11-30T07:05:00.468Z on darwin arm64, Apple M4, Node v25.2.0, SQLite 3.53.4.
**The history is replicated**: 14104 real corpus events repeated to reach each size, every copy with a new id. This benchmark measures throughput.
Rules: a deterministic sample of the 1193 SigmaHQ rules (every 39th; the first k of them for the larger sizes), each run with the prefilter and again with it forced off; hit sets compared (must be identical).

## 100,000 events (replicated)

Store and index build: 11.2 s (8,951 events/s including the FTS5 trigram index). Database 386 MB, of which the trigram index 165 MB.

| Measure | Value |
|---|---|
| Rules run (prefiltered / full scan) | 30 (26 / 4) |
| Hit sets identical to a full engine scan | yes, all 30 |
| Prefiltered rules: median / p95 / max ms | 80.1 / 137 / 166 |
| Prefiltered rules: share of history confirmed (median / p95) | 0.00% / 1.16% |
| Prefiltered rules: effective throughput, history events covered per second (median) | 1,301,069 |
| Full-scan rules: median / max ms | 1121 / 3212 |
| Engine confirmation throughput with the prefilter off (every stored event through the compiled rule), events per second, median | 112,274 |
| Same rules with the prefilter off: median / p95 ms | 896 / 2062 |
| Speedup of the prefilter, median over prefiltered rules | 11.8x |
| Whole sample, prefilter on / off, seconds | 8.3 / 29.7 |

## 1,000,000 events (replicated)

Store and index build: 220.3 s (4,539 events/s including the FTS5 trigram index). Database 3827 MB, of which the trigram index 1643 MB.

| Measure | Value |
|---|---|
| Rules run (prefiltered / full scan) | 6 (6 / 0) |
| Hit sets identical to a full engine scan | yes, all 6 |
| Prefiltered rules: median / p95 / max ms | 20183 / 26614 / 26614 |
| Prefiltered rules: share of history confirmed (median / p95) | 0.00% / 1.16% |
| Prefiltered rules: effective throughput, history events covered per second (median) | 53,691 |
| Engine confirmation throughput with the prefilter off (every stored event through the compiled rule), events per second, median | 22,152 |
| Same rules with the prefilter off: median / p95 ms | 53756 / 121008 |
| Speedup of the prefilter, median over prefiltered rules | 2.7x |
| Whole sample, prefilter on / off, seconds | 122.4 / 419.6 |

