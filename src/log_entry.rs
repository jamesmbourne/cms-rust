use std::borrow::Cow;

#[derive(Debug, Clone)]
pub struct CdnLogEntry {
    pub timestamp_ms: u64,
    pub client_ip: String,
    pub request_path: Cow<'static, str>,
    pub status_code: u16,
    pub bytes_sent: u32,
    pub ja4_fingerprint: Cow<'static, str>,
}
