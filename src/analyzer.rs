use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};

use probabilistic_collections::count_min_sketch::{CountMinSketch, CountMinStrategy};

use crate::log_entry::CdnLogEntry;

pub struct Ja4Analyzer {
    sketch: CountMinSketch<CountMinStrategy, String>,
    heap: BinaryHeap<Reverse<(i64, String)>>,
    in_heap: HashSet<String>,
    k: usize,
    total_entries: u64,
}

pub struct FingerprintStat {
    pub fingerprint: String,
    pub estimated_count: i64,
    pub percentage: f64,
}

impl Ja4Analyzer {
    pub fn new(epsilon: f64, delta: f64, k: usize) -> Self {
        Self {
            sketch: CountMinSketch::from_error(epsilon, delta),
            heap: BinaryHeap::new(),
            in_heap: HashSet::new(),
            k,
            total_entries: 0,
        }
    }

    pub fn ingest(&mut self, entry: &CdnLogEntry) {
        let fp = &entry.ja4_fingerprint;
        self.sketch.insert(fp, 1_i64);
        self.total_entries += 1;
        let count = self.sketch.count(fp);

        if self.in_heap.contains(fp) {
            return;
        }

        if self.heap.len() < self.k {
            self.heap.push(Reverse((count, fp.clone())));
            self.in_heap.insert(fp.clone());
        } else if let Some(&Reverse((min_count, _))) = self.heap.peek() {
            if count > min_count {
                if let Some(Reverse((_, evicted))) = self.heap.pop() {
                    self.in_heap.remove(&evicted);
                }
                self.heap.push(Reverse((count, fp.clone())));
                self.in_heap.insert(fp.clone());
            }
        }
    }

    pub fn ingest_batch(&mut self, entries: &[CdnLogEntry]) {
        for entry in entries {
            self.ingest(entry);
        }
    }

    pub fn top_n(&self, n: usize) -> Vec<FingerprintStat> {
        let total = self.total_entries as f64;
        let mut stats: Vec<FingerprintStat> = self.in_heap.iter().map(|fp| {
            let estimated_count = self.sketch.count(fp);
            FingerprintStat {
                fingerprint: fp.clone(),
                estimated_count,
                percentage: estimated_count as f64 / total * 100.0,
            }
        }).collect();
        stats.sort_by(|a, b| b.estimated_count.cmp(&a.estimated_count));
        stats.truncate(n);
        stats
    }

    pub fn total_entries(&self) -> u64 {
        self.total_entries
    }

    pub fn candidates_tracked(&self) -> usize {
        self.in_heap.len()
    }
}
