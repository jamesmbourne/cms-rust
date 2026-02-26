# cms-rust

CDN log JA4 fingerprint frequency analyzer using a Count-Min Sketch.

## What it does

Generates synthetic CDN log traffic and identifies the most frequent [JA4 TLS fingerprints](https://github.com/FoxIO-LLC/ja4) using a space-efficient probabilistic data structure — no exact per-key counters required.

## Approach

### Log generation

`LogGenerator` produces entries with realistic traffic skew:

- **35 fingerprints** — 15 common + 20 rare
- **Zipf-weighted sampling** — common fingerprints use weight `10000 / rank`, rare ones weight `50`, so the top fingerprint receives ~29% of traffic
- **10% noise** — one in ten entries gets a fully random JA4 fingerprint to simulate long-tail client diversity

### Frequency estimation

`Ja4Analyzer` combines two structures:

| Structure                                         | Role                                                                                                          |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| **Count-Min Sketch** (`epsilon=0.01, delta=0.01`) | Estimates per-fingerprint counts in O(1) time and sub-linear space, with bounded overcount error              |
| **Min-heap + HashSet** (size K)                   | Tracks the top-K candidate fingerprints seen so far, evicting the lowest when a higher-count newcomer arrives |

On each ingested entry the sketch is updated, then the fingerprint is promoted into the heap if its estimated count beats the current minimum. Final rankings are read back from the sketch for the heap's candidate set.

### Modes

```
# Batch — process 100,000 entries then print results
cargo run

# Streaming — ingest continuously, refresh display every 5 s
cargo run -- --stream
```

## Dependencies

- [`probabilistic-collections`](https://crates.io/crates/probabilistic-collections) — Count-Min Sketch implementation
- [`rand`](https://crates.io/crates/rand) — Zipf-weighted sampling via `WeightedIndex`
