mod log_entry;
mod generator;
mod analyzer;

use generator::LogGenerator;
use analyzer::Ja4Analyzer;

const TOTAL_ENTRIES: usize = 100_000;
const TOP_N: usize = 10;
const EPSILON: f64 = 0.01;
const DELTA: f64 = 0.01;

fn main() {
    println!("Generating {} CDN log entries...", TOTAL_ENTRIES);
    let mut log_gen = LogGenerator::new();
    let entries = log_gen.generate_batch(TOTAL_ENTRIES);

    println!("Analyzing JA4 fingerprint frequencies...");
    let mut analyzer = Ja4Analyzer::new(EPSILON, DELTA, TOP_N);
    analyzer.ingest_batch(&entries);

    let top = analyzer.top_n(TOP_N);

    println!();
    println!("Top {} JA4 Fingerprints", TOP_N);
    println!("{}", "-".repeat(72));
    println!("{:<44} {:>10}  {:>10}", "JA4 Fingerprint", "Est. Count", "Percentage");
    println!("{}", "-".repeat(72));

    for stat in &top {
        println!(
            "{:<44} {:>10}  {:>9.2}%",
            stat.fingerprint,
            stat.estimated_count,
            stat.percentage,
        );
    }

    println!("{}", "-".repeat(72));
    println!(
        "Total entries: {} | Top-K candidates tracked: {}",
        analyzer.total_entries(),
        analyzer.candidates_tracked(),
    );
}
