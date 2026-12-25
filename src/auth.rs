//! Autentikasi HTTP Basic untuk dashboard.
//!
//! Kenapa ini ada: begitu dashboard dibuka ke internet (DuckDNS/Cloudflare
//! Tunnel), endpoint OTA bisa diakses siapa saja. Tanpa autentikasi, orang
//! lain bisa mengunggah firmware dan mengirim perintah OTA ke perangkat.
//!
//! Aturan:
//! - Bila `DASHBOARD_PASSWORD` kosong, autentikasi dimatikan (mode lokal).
//! - `/health` dan unduhan firmware tetap terbuka: yang pertama untuk
//!   monitoring, yang kedua sudah dilindungi token HMAC berbatas waktu.
//! - Perbandingan memakai waktu konstan agar tidak bisa ditebak lewat timing.

use crate::AppState;
use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::env;
use tracing::{info, warn};

/// Kredensial dashboard. Disimpan di memori, tidak pernah dikirim ke browser
/// selain sebagai hasil verifikasi header.
#[derive(Clone)]
pub(crate) struct AuthConfig {
    username: String,
    password: String,
}

impl AuthConfig {
    /// `Ok(None)` berarti autentikasi dimatikan.
    pub(crate) fn from_env() -> anyhow::Result<Option<Self>> {
        let username = env::var("DASHBOARD_USERNAME")
            .unwrap_or_default()
            .trim()
            .to_string();
        let password = env::var("DASHBOARD_PASSWORD").unwrap_or_default();

        if password.trim().is_empty() {
            if !username.is_empty() {
                warn!(
                    "DASHBOARD_USERNAME diisi tetapi DASHBOARD_PASSWORD kosong; \
                     autentikasi dashboard DINONAKTIFKAN."
                );
            }
            return Ok(None);
        }
        if username.is_empty() {
            anyhow::bail!("DASHBOARD_USERNAME wajib diisi bila DASHBOARD_PASSWORD diisi");
        }
        if password.trim().len() < 8 {
            warn!(
                "DASHBOARD_PASSWORD hanya {} karakter. Gunakan minimal 12 karakter, \
                 terutama bila dashboard dapat diakses dari internet.",
                password.trim().len()
            );
        }

        Ok(Some(Self {
            username,
            password,
        }))
    }

    /// Pesan bantuan saat startup agar tidak lupa keamanan.
    pub(crate) fn startup_note(&self) -> &'static str {
        "autentikasi dashboard AKTIF (HTTP Basic)"
    }

    fn accepts(&self, encoded_credentials: &str) -> bool {
        let Ok(decoded) = STANDARD.decode(encoded_credentials.trim()) else {
            return false;
        };
        let Ok(text) = String::from_utf8(decoded) else {
            return false;
        };
        let Some((username, password)) = text.split_once(':') else {
            return false;
        };
        // Kedua perbandingan selalu dijalankan agar waktu eksekusi tidak
        // bergantung pada bagian mana yang lebih dulu salah.
        let user_ok = constant_time_eq(username.as_bytes(), self.username.as_bytes());
        let pass_ok = constant_time_eq(password.as_bytes(), self.password.as_bytes());
        user_ok & pass_ok
    }
}

/// Perbandingan waktu konstan sederhana.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    let len = a.len().min(b.len());
    for i in 0..len {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn is_public_path(path: &str) -> bool {
    if path == "/health" {
        return true;
    }
    // Unduhan firmware dilindungi token HMAC (?token=...), bukan Basic Auth,
    // karena perangkat ESP32 tidak menyimpan kredensial dashboard.
    path.starts_with("/api/ota/firmware/") && path.contains("/download")
}

/// Hanya halaman dan endpoint baca yang disepakati boleh diakses tanpa Basic Auth.
/// Seluruh POST/PUT/PATCH/DELETE tetap memerlukan autentikasi.
fn is_public_request(method: &Method, path: &str) -> bool {
    if method != &Method::GET {
        return false;
    }
    if matches!(path, "/public" | "/api/dashboard" | "/api/ota") {
        return true;
    }
    is_public_path(path)
}

/// Middleware: tolak request tanpa kredensial yang benar.
pub(crate) async fn require_auth(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(auth) = state.auth.as_ref() else {
        return next.run(request).await;
    };

    if is_public_request(request.method(), request.uri().path()) {
        return next.run(request).await;
    }

    let provided = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Basic ")
                .or_else(|| value.strip_prefix("basic "))
        });

    match provided {
        Some(encoded) if auth.accepts(encoded) => next.run(request).await,
        Some(_) => {
            info!("autentikasi dashboard ditolak untuk {}", request.uri().path());
            challenge("kredensial salah")
        }
        None => challenge("kredensial diperlukan"),
    }
}

fn challenge(message: &str) -> Response {
    let mut response = (StatusCode::UNAUTHORIZED, message.to_string()).into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"AromaLab\", charset=\"UTF-8\""),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_comparison_behaves_like_equality() {
        assert!(constant_time_eq(b"rahasia", b"rahasia"));
        assert!(!constant_time_eq(b"rahasia", b"rahasialain"));
        assert!(!constant_time_eq(b"rahasia", b"rahasib"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn accepts_only_correct_credentials() {
        let auth = AuthConfig {
            username: "admin".to_string(),
            password: "kata-sandi-panjang".to_string(),
        };

        let good = STANDARD.encode("admin:kata-sandi-panjang");
        assert!(auth.accepts(&good));

        let wrong_pass = STANDARD.encode("admin:salah");
        assert!(!auth.accepts(&wrong_pass));

        let wrong_user = STANDARD.encode("operator:kata-sandi-panjang");
        assert!(!auth.accepts(&wrong_user));

        assert!(!auth.accepts("bukan-base64!!"));
        assert!(!auth.accepts(&STANDARD.encode("tanpa-titik-dua")));
    }

    #[test]
    fn public_dashboard_is_read_only() {
        assert!(is_public_request(&Method::GET, "/public"));
        assert!(is_public_request(&Method::GET, "/api/dashboard"));
        assert!(is_public_request(&Method::GET, "/api/ota"));
        assert!(!is_public_request(&Method::GET, "/"));
        assert!(!is_public_request(&Method::GET, "/api/ota/storage-check"));
        assert!(!is_public_request(&Method::POST, "/api/dashboard"));
        assert!(!is_public_request(&Method::POST, "/api/ota"));
        assert!(!is_public_request(&Method::POST, "/api/ota/deploy-chunked"));
        assert!(!is_public_request(&Method::POST, "/api/devices/register"));
    }

    #[test]
    fn public_paths_are_limited() {
        assert!(is_public_path("/health"));
        assert!(is_public_path(
            "/api/ota/firmware/fw-abc123/download"
        ));
        assert!(!is_public_path("/"));
        assert!(!is_public_path("/api/dashboard"));
        assert!(!is_public_path("/api/ota/deploy"));
        assert!(!is_public_path("/api/ota/firmware"));
        assert!(!is_public_path("/api/feedback"));
    }
}
