use std::borrow::Cow;
use std::fmt::Write;

use rand::distr::weighted::WeightedIndex;
use rand::distr::Distribution;
use rand::seq::IndexedRandom;
use rand::Rng;

use crate::log_entry::CdnLogEntry;

const COMMON_FINGERPRINTS: &[&str] = &[
    "t13d1516h2_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_002f035c0035_e5627efa2ab1",
    "t13d1212h2_8daaf6152771_b0da82dd1658",
    "t13d1516h1_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_8daaf6152771_b0da82dd1658",
    "t13d1112h2_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_002f035c0035_b0da82dd1658",
    "t12d1516h2_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_8daaf6152771_a3f4e2b1c7d9",
    "t13d1516h2_5a8f3c2b1e4d_e5627efa2ab1",
    "t13d1516h2_002f035c0035_a3f4e2b1c7d9",
    "t13d1212h2_002f035c0035_e5627efa2ab1",
    "t13d1112h2_8daaf6152771_b0da82dd1658",
    "t12d1516h1_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_7b3e9a1f5c2d_e5627efa2ab1",
];

const RARE_FINGERPRINTS: &[&str] = &[
    "t10d1516h2_8daaf6152771_e5627efa2ab1",
    "t13d0816h2_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_1a2b3c4d5e6f_e5627efa2ab1",
    "t13d1516h2_8daaf6152771_f1e2d3c4b5a6",
    "t12d1212h1_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_9c8b7a654321_e5627efa2ab1",
    "t13d2016h2_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_aabbccddeeff_e5627efa2ab1",
    "t13d1516h2_8daaf6152771_123456789abc",
    "t11d1516h2_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_deadbeef1234_e5627efa2ab1",
    "t13d1516h2_cafebabe5678_b0da82dd1658",
    "t12d0812h1_002f035c0035_e5627efa2ab1",
    "t13d1516h2_f0e1d2c3b4a5_a3f4e2b1c7d9",
    "t13d1016h2_8daaf6152771_e5627efa2ab1",
    "t13d1516h2_112233445566_e5627efa2ab1",
    "t13d1516h2_8daaf6152771_ffeeddccbbaa",
    "t12d1516h2_5a8f3c2b1e4d_b0da82dd1658",
    "t13d1516h2_0011223344556_e5627efa2ab1",
    "t13d1516h2_8daaf6152771_abcdef012345",
];

const PATHS: &[&str] = &[
    "/",
    "/index.html",
    "/api/v1/users",
    "/api/v1/data",
    "/static/css/main.css",
    "/static/js/app.js",
    "/favicon.ico",
    "/api/v2/events",
    "/health",
    "/metrics",
];

const VERSIONS: &[&str] = &["10", "11", "12", "13"];
const ALPNS: &[&str] = &["h1", "h2", "00"];

/// Fraction of log entries that receive a fully random JA4 fingerprint.
const RANDOM_FP_RATE: f64 = 0.10;

const STATUS_POOL: &[u16] = &[
    200, 200, 200, 200, 200, 200, 200,
    304, 304,
    404, 404, 404,
    500,
];

pub struct LogGenerator {
    fingerprints: Vec<&'static str>,
    dist: WeightedIndex<u32>,
    rng: rand::rngs::ThreadRng,
    buf: String,
}

impl LogGenerator {
    pub fn new() -> Self {
        let mut fingerprints: Vec<&'static str> = Vec::new();
        let mut weights: Vec<u32> = Vec::new();

        for (rank, &fp) in COMMON_FINGERPRINTS.iter().enumerate() {
            fingerprints.push(fp);
            weights.push(10_000 / (rank as u32 + 1));
        }

        for &fp in RARE_FINGERPRINTS.iter() {
            fingerprints.push(fp);
            weights.push(50);
        }

        let dist = WeightedIndex::new(&weights).unwrap();
        let rng = rand::rng();

        Self { fingerprints, dist, rng, buf: String::with_capacity(64) }
    }

    fn gen_random_fingerprint(&mut self) -> String {
        self.buf.clear();
        let version = *VERSIONS.choose(&mut self.rng).unwrap();
        let ciphers = self.rng.random_range(2u8..=20);
        let extensions = self.rng.random_range(2u8..=20);
        let alpn = *ALPNS.choose(&mut self.rng).unwrap();
        write!(self.buf, "t{}d{:02}{:02}{}_", version, ciphers, extensions, alpn).unwrap();
        for _ in 0..12 {
            write!(self.buf, "{:x}", self.rng.random_range(0u8..16)).unwrap();
        }
        self.buf.push('_');
        for _ in 0..12 {
            write!(self.buf, "{:x}", self.rng.random_range(0u8..16)).unwrap();
        }
        self.buf.clone()
    }

    pub fn generate_entry(&mut self, index: u64) -> CdnLogEntry {
        let ja4_fingerprint: Cow<'static, str> = if self.rng.random::<f64>() < RANDOM_FP_RATE {
            Cow::Owned(self.gen_random_fingerprint())
        } else {
            let fp_idx = self.dist.sample(&mut self.rng);
            Cow::Borrowed(self.fingerprints[fp_idx])
        };

        let ip = format!(
            "{}.{}.{}.{}",
            self.rng.random_range(1u8..=254),
            self.rng.random_range(0u8..=255),
            self.rng.random_range(0u8..=255),
            self.rng.random_range(1u8..=254),
        );

        let path = *PATHS.choose(&mut self.rng).unwrap();
        let status_code = *STATUS_POOL.choose(&mut self.rng).unwrap();
        let bytes_sent = self.rng.random_range(100u32..=1_500_000);
        let timestamp_ms = 1_700_000_000_000u64 + index * 100;

        CdnLogEntry {
            timestamp_ms,
            client_ip: ip,
            request_path: Cow::Borrowed(path),
            status_code,
            bytes_sent,
            ja4_fingerprint,
        }
    }
}
