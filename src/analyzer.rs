use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::sync::Arc;

use probabilistic_collections::count_min_sketch::{CountMinSketch, CountMinStrategy};

use crate::log_entry::CdnLogEntry;

pub struct Ja4Analyzer {
    sketch: CountMinSketch<CountMinStrategy, String>,
    heap: BinaryHeap<Reverse<(i64, Arc<str>)>>,
    in_heap: HashSet<Arc<str>>,
    k: usize,
    total_entries: u64,
}

pub struct FingerprintStat {
    pub fingerprint: Arc<str>,
    pub estimated_count: i64,
    pub percentage: f64,
}

impl Ja4Analyzer {
    pub fn new(epsilon: f64, delta: f64, k: usize) -> Self {
        Self {
            sketch: CountMinSketch::from_error(epsilon, delta),
            heap: BinaryHeap::with_capacity(k),
            in_heap: HashSet::with_capacity(k),
            k,
            total_entries: 0,
        }
    }

    pub fn ingest(&mut self, entry: &CdnLogEntry) {
        self.ingest_ja4(&entry.ja4_fingerprint);
    }

    pub fn ingest_ja4(&mut self, fp: &str) {
        let fp: &str = fp;
        self.sketch.insert(fp, 1_i64);
        self.total_entries += 1;
        let count = self.sketch.count(fp);

        if self.in_heap.contains(fp) {
            return;
        }

        if self.heap.len() < self.k {
            let rc: Arc<str> = Arc::from(fp);
            self.heap.push(Reverse((count, Arc::clone(&rc))));
            self.in_heap.insert(rc);
        } else if let Some(&Reverse((min_count, _))) = self.heap.peek() {
            if count > min_count {
                if let Some(Reverse((_, evicted))) = self.heap.pop() {
                    self.in_heap.remove(&evicted);
                }
                let rc: Arc<str> = Arc::from(fp);
                self.heap.push(Reverse((count, Arc::clone(&rc))));
                self.in_heap.insert(rc);
            }
        }
    }

    pub fn top_n(&self, n: usize) -> Vec<FingerprintStat> {
        let total = self.total_entries as f64;
        let mut stats: Vec<FingerprintStat> = self.in_heap.iter().map(|fp| {
            let estimated_count = self.sketch.count(&**fp);
            FingerprintStat {
                fingerprint: Arc::clone(fp),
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
