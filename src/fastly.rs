use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use sha2::{Digest, Sha256};
use tokio::time::{self, Duration};
use tower_http::limit::RequestBodyLimitLayer;

use crate::analyzer::Ja4Analyzer;
use crate::print_stats;

const TOP_N: usize = 10;
const EPSILON: f64 = 0.01;
const DELTA: f64 = 0.01;

#[derive(Clone)]
struct AppState {
    analyzer: Arc<Mutex<Ja4Analyzer>>,
    challenge_response: String,
    ja4_field: String,
    auth_header: Option<String>,
    auth_value: Option<String>,
    entries_count: Arc<AtomicU64>,
    start_time: Instant,
}

fn compute_challenge(service_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(service_id.as_bytes());
    hex::encode(hasher.finalize())
}

async fn handle_challenge(State(state): State<AppState>) -> impl IntoResponse {
    state.challenge_response.clone()
}

async fn handle_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // Auth check
    if let (Some(header_name), Some(header_value)) = (&state.auth_header, &state.auth_value) {
        match headers.get(header_name.as_str()) {
            Some(v) if v.as_bytes() == header_value.as_bytes() => {}
            _ => return StatusCode::UNAUTHORIZED,
        }
    }

    let body_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => return StatusCode::BAD_REQUEST,
    };

    let entries = parse_log_entries(body_str, &state.ja4_field);
    if entries.is_empty() {
        return StatusCode::OK;
    }

    let count = entries.len() as u64;
    {
        let mut analyzer = state.analyzer.lock().unwrap();
        for ja4 in &entries {
            analyzer.ingest_ja4(ja4);
        }
    }
    state.entries_count.fetch_add(count, Ordering::Relaxed);

    StatusCode::OK
}

fn parse_log_entries(body: &str, ja4_field: &str) -> Vec<String> {
    let mut results = Vec::new();
    let trimmed = body.trim();

    // Try JSON array first
    if trimmed.starts_with('[') {
        if let Ok(serde_json::Value::Array(arr)) =
            serde_json::from_str::<serde_json::Value>(trimmed)
        {
            for item in arr {
                if let Some(ja4) = extract_ja4(&item, ja4_field) {
                    results.push(ja4);
                }
            }
            return results;
        }
    }

    // Fall back to NDJSON
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(ja4) = extract_ja4(&val, ja4_field) {
                results.push(ja4);
            }
        }
    }

    results
}

fn extract_ja4(val: &serde_json::Value, field: &str) -> Option<String> {
    val.get(field)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

async fn display_loop(state: AppState) {
    let mut interval = time::interval(Duration::from_secs(5));
    loop {
        interval.tick().await;

        let elapsed = state.start_time.elapsed().as_secs_f64();
        let total = state.entries_count.load(Ordering::Relaxed);
        let rps = if elapsed > 0.0 {
            total as f64 / elapsed
        } else {
            0.0
        };

        let analyzer = state.analyzer.lock().unwrap();
        if analyzer.total_entries() > 0 {
            print!("\x1B[2J\x1B[1;1H");
            print_stats(&analyzer, TOP_N, Some(rps));
        }
    }
}

pub async fn run_fastly(
    port: u16,
    service_id: String,
    ja4_field: String,
    auth_header: Option<String>,
    auth_value: Option<String>,
) {
    let challenge_response = compute_challenge(&service_id);
    let state = AppState {
        analyzer: Arc::new(Mutex::new(Ja4Analyzer::new(EPSILON, DELTA, TOP_N))),
        challenge_response,
        ja4_field,
        auth_header,
        auth_value,
        entries_count: Arc::new(AtomicU64::new(0)),
        start_time: Instant::now(),
    };

    tokio::spawn(display_loop(state.clone()));

    let app = Router::new()
        .route(
            "/.well-known/fastly/logging/challenge",
            get(handle_challenge),
        )
        .route("/", post(handle_logs))
        .layer(RequestBodyLimitLayer::new(10 * 1024 * 1024)) // 10MB
        .with_state(state);

    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
    println!("Fastly log receiver listening on http://{}", addr);
    println!("Challenge endpoint: GET /.well-known/fastly/logging/challenge");
    println!("Log ingestion: POST /");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind");
    axum::serve(listener, app).await.expect("server error");
}
