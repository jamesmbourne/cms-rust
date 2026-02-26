mod log_entry;
mod generator;
mod analyzer;

use std::thread;
use std::time::{Duration, Instant};
use generator::LogGenerator;
use analyzer::Ja4Analyzer;

const TOTAL_ENTRIES: usize = 100_000;
const TOP_N: usize = 10;
const EPSILON: f64 = 0.01;
const DELTA: f64 = 0.01;

fn print_stats(analyzer: &Ja4Analyzer, top_n: usize, throughput: Option<f64>) {
    let top = analyzer.top_n(top_n);

    println!("Top {} JA4 Fingerprints", top_n);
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
    let throughput_str = match throughput {
        Some(rps) => format!(" | Throughput: {:.0} req/s", rps),
        None => String::new(),
    };
    println!(
        "Total entries: {} | Top-K candidates tracked: {}{}",
        analyzer.total_entries(),
        analyzer.candidates_tracked(),
        throughput_str,
    );
}

fn run_streaming(top_n: usize, epsilon: f64, delta: f64, max_rps: Option<u64>) {
    let mut log_gen = LogGenerator::new();
    let mut analyzer = Ja4Analyzer::new(epsilon, delta, top_n);
    let mut last_print = Instant::now();
    let interval = Duration::from_secs(5);
    let mut index: u64 = 0;
    let mut entries_since_last_print: u64 = 0;

    const BATCH: u64 = 1_000;

    let batch_budget: Option<Duration> = max_rps.map(|rps| {
        Duration::from_secs_f64(BATCH as f64 / rps as f64)
    });

    match max_rps {
        Some(rps) => println!("Streaming mode (target: {} req/s) — refreshing every 5s. Press Ctrl+C to stop.", rps),
        None => println!("Streaming mode (unlimited) — refreshing every 5s. Press Ctrl+C to stop."),
    }

    loop {
        let batch_start = Instant::now();

        for _ in 0..BATCH {
            let entry = log_gen.generate_entry(index);
            analyzer.ingest(&entry);
            index += 1;
        }
        entries_since_last_print += BATCH;

        if let Some(budget) = batch_budget {
            let elapsed = batch_start.elapsed();
            if elapsed < budget {
                thread::sleep(budget - elapsed);
            }
        }

        if last_print.elapsed() >= interval {
            let elapsed = last_print.elapsed().as_secs_f64();
            let rps = entries_since_last_print as f64 / elapsed;
            print!("\x1B[2J\x1B[1;1H");
            print_stats(&analyzer, top_n, Some(rps));
            last_print = Instant::now();
            entries_since_last_print = 0;
        }
    }
}

fn parse_rps() -> Option<u64> {
    let args: Vec<String> = std::env::args().collect();
    args.iter().position(|a| a == "--rps").and_then(|i| {
        args.get(i + 1).and_then(|v| v.parse().ok())
    })
}

fn main() {
    let stream_mode = std::env::args().any(|a| a == "--stream");

    if stream_mode {
        run_streaming(TOP_N, EPSILON, DELTA, parse_rps());
    } else {
        println!("Generating {} CDN log entries...", TOTAL_ENTRIES);
        let mut log_gen = LogGenerator::new();
        let mut analyzer = Ja4Analyzer::new(EPSILON, DELTA, TOP_N);

        for i in 0..TOTAL_ENTRIES as u64 {
            let entry = log_gen.generate_entry(i);
            analyzer.ingest(&entry);
        }

        println!("Analyzing JA4 fingerprint frequencies...");
        println!();
        print_stats(&analyzer, TOP_N, None);
    }
}
