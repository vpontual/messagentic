use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub fn b64e(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn b64d(s: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::bad("bad_encoding"))
}

/// A random identifier people may type on a command line: hex, so it never starts with
/// `-` (which a CLI would read as a flag) and has no case to get wrong.
pub fn new_id(bytes: usize) -> String {
    hex::encode(random_bytes(bytes))
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).expect("OS randomness");
    v
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

/// Error with an HTTP status and a short machine code. Never carries secrets.
#[derive(Debug)]
pub struct Error {
    pub status: StatusCode,
    pub code: String,
}

impl Error {
    pub fn new(status: StatusCode, code: &str) -> Self {
        Self {
            status,
            code: code.to_string(),
        }
    }
    pub fn bad(code: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code)
    }
    pub fn not_found(code: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, code)
    }
    pub fn forbidden(code: &str) -> Self {
        Self::new(StatusCode::FORBIDDEN, code)
    }
    pub fn internal(e: impl std::fmt::Display) -> Self {
        tracing::error!("internal error: {e}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal")
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.status.as_u16(), self.code)
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::internal(e)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.status, axum::Json(serde_json::json!({ "error": self.code }))).into_response()
    }
}

/// Split a handle `name@host[:port]` into (name, host). The host is a DNS name or
/// IPv4 address with an optional port; IPv6 literals are not supported.
pub fn split_handle(handle: &str) -> Result<(&str, &str), Error> {
    let bad = || Error::bad("bad_handle");
    let (name, host) = handle.rsplit_once('@').ok_or_else(bad)?;
    let ok_name =
        !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    let (hostname, port) = match host.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host, None),
    };
    let ok_hostname = !hostname.is_empty()
        && hostname.len() <= 253
        && hostname.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
    let ok_port = port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
    if !ok_name || !ok_hostname || !ok_port {
        return Err(bad());
    }
    Ok((name, host))
}

/// Lock a mutex, recovering from poisoning: a panic in one request must not
/// take the whole node down. The protected state is SQLite/MLS storage, which
/// stays consistent at the statement level.
pub trait LockExt<T> {
    fn locked(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> LockExt<T> for std::sync::Mutex<T> {
    fn locked(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::split_handle;

    #[test]
    fn handles() {
        assert_eq!(split_handle("a@example.com").unwrap(), ("a", "example.com"));
        assert_eq!(split_handle("a@127.0.0.1:8080").unwrap().1, "127.0.0.1:8080");
        for bad in [
            "a@",
            "@example.com",
            "a@::1",
            "a@[::1]",
            "a@example.com:0",
            "a@example.com:99999",
            "a@example.com:",
            "a b@example.com",
            "a@x_y.com",
        ] {
            assert!(split_handle(bad).is_err(), "{bad} must be rejected");
        }
    }
}
