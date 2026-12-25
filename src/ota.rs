//! OTA firmware untuk sisi cloud/backend (Kelas C).
//!
//! Alur lengkap:
//! 1. Firmware `.bin` diunggah lewat dashboard dan disimpan di folder lokal
//!    (`OTA_STORAGE=local`) atau di Azure Blob Storage (`OTA_STORAGE=azure`).
//! 2. Backend membuat URL unduh berbatas waktu, lalu mengirim perintah MQTT
//!    berisi `{"url": "..."}` ke topic OTA perangkat.
//! 3. Firmware mengunduh, melakukan flashing, reboot, lalu mengirim telemetri
//!    yang memuat `firmware_version`.
//! 4. Backend mencocokkan versi pada telemetri dengan rilis yang dikirim dan
//!    menandai deployment sebagai `confirmed`.
//!
//! Status deployment: `sent` -> `confirmed` | `timeout` | `superseded`.
//!
//! Catatan keamanan:
//! - Storage Account key dan Cosmos key hanya dibaca dari `.env`, tidak pernah
//!   dikirim ke browser.
//! - URL unduh lokal memakai token HMAC berbatas waktu; URL Azure memakai SAS
//!   baca-saja berbatas waktu. Keduanya jangan dicatat ke log.

pub(crate) mod chunked;

use crate::{string_at, AppState};
use axum::{
    extract::{Multipart, Path as AxumPath, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use reqwest::Client;
use rumqttc::QoS;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::{
    env,
    path::PathBuf,
    sync::atomic::Ordering,
    time::{Duration, SystemTime},
};
use tracing::{error, info, warn};
use urlencoding::encode as url_encode;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const AZURE_API_VERSION: &str = "2022-11-02";
/// Partition key Cosmos untuk dokumen firmware (bukan perangkat sungguhan).
const FIRMWARE_PARTITION: &str = "_firmware";
const MAX_NOTES_LEN: usize = 500;
const MAX_VERSION_LEN: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StorageMode {
    Local,
    Azure,
}

impl StorageMode {
    fn as_str(self) -> &'static str {
        match self {
            StorageMode::Local => "local",
            StorageMode::Azure => "azure",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PayloadMode {
    /// `{"url": ..., "version": ..., "sha256": ..., "size": ..., "command_id": ...}`
    Extended,
    /// `{"url": ...}` — format yang sudah diterima firmware Kelas A saat ini.
    UrlOnly,
}

impl PayloadMode {
    fn as_str(self) -> &'static str {
        match self {
            PayloadMode::Extended => "extended",
            PayloadMode::UrlOnly => "url_only",
        }
    }
}

/// Konfigurasi OTA yang dibaca sekali saat startup.
#[derive(Clone)]
pub(crate) struct OtaConfig {
    storage: StorageMode,
    azure: Option<AzureBlobConfig>,
    dir: PathBuf,
    public_base_url: Option<String>,
    topic: String,
    payload_mode: PayloadMode,
    token_secret: String,
    token_ttl_minutes: i64,
    confirm_timeout_minutes: i64,
    max_bytes: usize,
    client: Client,
}

impl OtaConfig {
    pub(crate) fn from_env(token_secret: String) -> anyhow::Result<Self> {
        let storage = match env::var("OTA_STORAGE")
            .unwrap_or_else(|_| "local".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "local" => StorageMode::Local,
            "azure" | "blob" => StorageMode::Azure,
            other => anyhow::bail!(
                "OTA_STORAGE tidak dikenal: '{other}'. Gunakan 'local' atau 'azure'."
            ),
        };

        let azure = if storage == StorageMode::Azure {
            Some(AzureBlobConfig::from_env()?)
        } else {
            None
        };

        let payload_mode = match env::var("OTA_PAYLOAD_MODE")
            .unwrap_or_else(|_| "extended".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "extended" => PayloadMode::Extended,
            "url_only" | "url-only" | "minimal" => PayloadMode::UrlOnly,
            other => anyhow::bail!(
                "OTA_PAYLOAD_MODE tidak dikenal: '{other}'. Gunakan 'extended' atau 'url_only'."
            ),
        };

        let max_mb: f64 = env::var("OTA_MAX_FIRMWARE_MB")
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(1.9);
        if !(0.1..=8.0).contains(&max_mb) {
            anyhow::bail!("OTA_MAX_FIRMWARE_MB harus antara 0.1 dan 8.0");
        }
        let max_bytes = (max_mb * 1024.0 * 1024.0) as usize;

        let dir = PathBuf::from(
            env::var("OTA_DIR").unwrap_or_else(|_| "ota_firmware".to_string()),
        );

        let public_base_url = env::var("OTA_PUBLIC_BASE_URL")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .filter(|value| !value.is_empty());
        if let Some(url) = &public_base_url {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                anyhow::bail!("OTA_PUBLIC_BASE_URL harus dimulai dengan http:// atau https://");
            }
        }

        let topic = env::var("MQTT_OTA_TOPIC")
            .unwrap_or_else(|_| "iot5/{tenant}/{device_id}/ota/offer".to_string())
            .trim()
            .to_string();
        if topic.is_empty() {
            anyhow::bail!("MQTT_OTA_TOPIC tidak boleh kosong");
        }

        let token_ttl_minutes = env::var("OTA_TOKEN_TTL_MINUTES")
            .ok()
            .and_then(|value| value.trim().parse::<i64>().ok())
            .filter(|value| (1..=1440).contains(value))
            .unwrap_or(30);

        let confirm_timeout_minutes = env::var("OTA_CONFIRM_TIMEOUT_MINUTES")
            .ok()
            .and_then(|value| value.trim().parse::<i64>().ok())
            .filter(|value| (1..=1440).contains(value))
            .unwrap_or(10);

        let client = Client::builder().timeout(Duration::from_secs(60)).build()?;

        Ok(Self {
            storage,
            azure,
            dir,
            public_base_url,
            topic,
            payload_mode,
            token_secret,
            token_ttl_minutes,
            confirm_timeout_minutes,
            max_bytes,
            client,
        })
    }

    pub(crate) fn storage_label(&self) -> &'static str {
        self.storage.as_str()
    }

    /// Batas body HTTP untuk multipart upload (berkas + field lain).
    pub(crate) fn body_limit_bytes(&self) -> usize {
        self.max_bytes + 512 * 1024
    }

    /// Tandai deployment yang tidak pernah konfirmasi sebagai `timeout`.
    async fn expire_stale(&self, state: &AppState) -> anyhow::Result<()> {
        let cutoff =
            (Utc::now() - ChronoDuration::minutes(self.confirm_timeout_minutes)).to_rfc3339();
        let rows = sqlx::query(
            "SELECT id FROM ota_deployments
             WHERE status = 'sent' AND sent_at IS NOT NULL AND sent_at < ?",
        )
        .bind(&cutoff)
        .fetch_all(&state.db)
        .await?;

        for row in rows {
            let id: String = row.try_get("id")?;
            let changed = sqlx::query(
                "UPDATE ota_deployments SET status = 'timeout', error = ?
                 WHERE id = ? AND status = 'sent'",
            )
            .bind(format!(
                "perangkat tidak melaporkan versi baru dalam {} menit",
                self.confirm_timeout_minutes
            ))
            .bind(&id)
            .execute(&state.db)
            .await?;
            if changed.rows_affected() == 0 {
                continue;
            }
            sqlx::query(
                "INSERT INTO ota_events (deployment_id, event, detail, created_at)
                 VALUES (?, 'timeout', ?, ?)",
            )
            .bind(&id)
            .bind("batas waktu konfirmasi terlampaui")
            .bind(Utc::now().to_rfc3339())
            .execute(&state.db)
            .await?;
            if let Err(e) = queue_deployment_document(state, &id).await {
                warn!("gagal menyinkronkan status timeout {id} ke Cosmos: {e}");
            }
        }
        Ok(())
    }
}

/// Hasil pemeriksaan koneksi ke container Azure.
struct ContainerStatus {
    reachable: bool,
    http_status: Option<u16>,
    message: String,
}

/// Konfigurasi Azure Blob Storage (hanya dipakai bila `OTA_STORAGE=azure`).
#[derive(Clone)]
struct AzureBlobConfig {
    account: String,
    key_b64: String,
    container: String,
    endpoint: String,
}

impl AzureBlobConfig {
    fn from_env() -> anyhow::Result<Self> {
        let account = env::var("AZURE_STORAGE_ACCOUNT")
            .unwrap_or_default()
            .trim()
            .to_string();
        let key_b64 = env::var("AZURE_STORAGE_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let container = env::var("AZURE_STORAGE_CONTAINER")
            .unwrap_or_else(|_| "firmware".to_string())
            .trim()
            .to_ascii_lowercase();

        if account.is_empty() || key_b64.is_empty() {
            anyhow::bail!(
                "OTA_STORAGE=azure membutuhkan AZURE_STORAGE_ACCOUNT dan AZURE_STORAGE_KEY di .env"
            );
        }
        STANDARD
            .decode(&key_b64)
            .map_err(|_| anyhow::anyhow!("AZURE_STORAGE_KEY bukan account key Base64 yang valid"))?;
        if container.len() < 3 || container.len() > 63 {
            anyhow::bail!("AZURE_STORAGE_CONTAINER harus 3-63 karakter");
        }

        let endpoint = env::var("AZURE_BLOB_ENDPOINT")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| format!("https://{account}.blob.core.windows.net"));

        // Jebakan umum: baris contoh di .env.example ikut di-uncomment sehingga
        // endpoint berisi placeholder "<account>". Gagal cepat di sini jauh
        // lebih jelas daripada error DNS saat upload pertama.
        if endpoint.contains('<') || endpoint.contains('>') {
            anyhow::bail!(
                "AZURE_BLOB_ENDPOINT masih berisi placeholder. Hapus baris itu (backend otomatis memakai https://{account}.blob.core.windows.net) atau isi dengan URL akun yang sebenarnya."
            );
        }
        if !endpoint.starts_with("https://")
            && !endpoint.starts_with("http://127.0.0.1")
            && !endpoint.starts_with("http://localhost")
        {
            anyhow::bail!(
                "AZURE_BLOB_ENDPOINT harus memakai https:// (http hanya diizinkan untuk 127.0.0.1/localhost saat pengujian)"
            );
        }

        Ok(Self {
            account,
            key_b64,
            container,
            endpoint,
        })
    }

    async fn upload_blob(&self, client: &Client, blob_name: &str, bytes: &[u8]) -> anyhow::Result<()> {
        self.ensure_container(client).await?;

        let date = httpdate::fmt_http_date(SystemTime::now());
        let content_type = "application/octet-stream";
        // Canonicalized headers wajib urut abjad dan diakhiri newline.
        let canonical_headers = format!(
            "x-ms-blob-type:BlockBlob\nx-ms-date:{date}\nx-ms-version:{AZURE_API_VERSION}\n"
        );
        let canonical_resource = format!("/{}/{}/{}", self.account, self.container, blob_name);
        let signature = self.sign_shared_key(&azure_signature_string(
            "PUT",
            bytes.len(),
            content_type,
            &canonical_headers,
            &canonical_resource,
        ))?;

        let url = format!("{}/{}/{}", self.endpoint, self.container, blob_name);
        let response = client
            .put(url)
            .header("x-ms-date", date)
            .header("x-ms-version", AZURE_API_VERSION)
            .header("x-ms-blob-type", "BlockBlob")
            .header(
                "authorization",
                format!("SharedKey {}:{}", self.account, signature),
            )
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_LENGTH, bytes.len().to_string())
            .body(bytes.to_vec())
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            anyhow::bail!("Azure Blob menolak upload (HTTP {status}): {body}");
        }
        Ok(())
    }

    /// Membuat container bila belum ada. Container tetap privat.
    async fn ensure_container(&self, client: &Client) -> anyhow::Result<()> {
        let date = httpdate::fmt_http_date(SystemTime::now());
        let canonical_headers = format!("x-ms-date:{date}\nx-ms-version:{AZURE_API_VERSION}\n");
        let canonical_resource = format!("/{}/{}\nrestype:container", self.account, self.container);
        let signature = self.sign_shared_key(&azure_signature_string(
            "PUT",
            0,
            "",
            &canonical_headers,
            &canonical_resource,
        ))?;

        let url = format!("{}/{}?restype=container", self.endpoint, self.container);
        let response = client
            .put(url)
            .header("x-ms-date", date)
            .header("x-ms-version", AZURE_API_VERSION)
            .header(
                "authorization",
                format!("SharedKey {}:{}", self.account, signature),
            )
            .header(header::CONTENT_LENGTH, "0")
            .send()
            .await?;

        let status = response.status();
        if status.is_success() || status == reqwest::StatusCode::CONFLICT {
            return Ok(());
        }
        let body = response.text().await.unwrap_or_default();
        anyhow::bail!(
            "gagal memastikan container Azure '{}' (HTTP {status}): {body}",
            self.container
        );
    }

    /// Cek apakah container benar-benar bisa diakses dengan kredensial ini.
    ///
    /// HEAD pada container memakai header `restype=container`. Ini membuktikan
    /// tiga hal sekaligus: endpoint bisa dijangkau, account key valid, dan
    /// container ada. Tidak menulis apa pun.
    async fn container_status(&self, client: &Client) -> ContainerStatus {
        let date = httpdate::fmt_http_date(SystemTime::now());
        let canonical_headers = format!("x-ms-date:{date}\nx-ms-version:{AZURE_API_VERSION}\n");
        let canonical_resource = format!("/{}/{}\nrestype:container", self.account, self.container);
        let signature = match self.sign_shared_key(&azure_signature_string(
            "HEAD",
            0,
            "",
            &canonical_headers,
            &canonical_resource,
        )) {
            Ok(value) => value,
            Err(e) => {
                return ContainerStatus {
                    reachable: false,
                    http_status: None,
                    message: format!("gagal menandatangani permintaan: {e}"),
                }
            }
        };

        let url = format!("{}/{}?restype=container", self.endpoint, self.container);
        let response = client
            .head(url)
            .header("x-ms-date", date)
            .header("x-ms-version", AZURE_API_VERSION)
            .header(
                "authorization",
                format!("SharedKey {}:{}", self.account, signature),
            )
            .send()
            .await;

        match response {
            Ok(response) => {
                let status = response.status();
                let code = status.as_u16();
                if status.is_success() {
                    ContainerStatus {
                        reachable: true,
                        http_status: Some(code),
                        message: "container dapat diakses".to_string(),
                    }
                } else if status == reqwest::StatusCode::NOT_FOUND {
                    ContainerStatus {
                        reachable: false,
                        http_status: Some(code),
                        message: "container belum ada; buat container 'firmware' atau biarkan backend membuatnya saat upload pertama".to_string(),
                    }
                } else if status == reqwest::StatusCode::FORBIDDEN {
                    ContainerStatus {
                        reachable: false,
                        http_status: Some(code),
                        message: "ditolak Azure: periksa account key, dan pastikan 'Allow storage account key access' = Enabled".to_string(),
                    }
                } else {
                    ContainerStatus {
                        reachable: false,
                        http_status: Some(code),
                        message: format!("Azure membalas HTTP {code}"),
                    }
                }
            }
            Err(e) => ContainerStatus {
                reachable: false,
                http_status: None,
                message: format!("tidak bisa menjangkau endpoint: {e}"),
            },
        }
    }

    /// URL baca-saja (SAS) berbatas waktu untuk satu blob firmware.
    fn sas_url(&self, blob_name: &str, ttl_minutes: i64) -> anyhow::Result<String> {
        let now = Utc::now();
        let start = now - ChronoDuration::minutes(5);
        let expiry = now + ChronoDuration::minutes(ttl_minutes.max(1));
        let st = start.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let se = expiry.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        // Untuk service SAS versi 2015-02-21+, canonicalizedResource WAJIB
        // memakai prefix "/blob/" (lihat dokumentasi "Create a service SAS").
        let canonical_resource = format!(
            "/blob/{}/{}/{}",
            self.account, self.container, blob_name
        );

        // Service SAS untuk satu blob, permission baca, hanya HTTPS.
        let string_to_sign = azure_sas_string_to_sign(
            "r",
            &st,
            &se,
            &canonical_resource,
            "https",
            AZURE_API_VERSION,
            "b",
        );
        let signature = self.sign_shared_key(&string_to_sign)?;

        Ok(format!(
            "{}/{}/{}?sp=r&st={}&se={}&spr=https&sv={}&sr=b&sig={}",
            self.endpoint,
            self.container,
            blob_name,
            url_encode(&st),
            url_encode(&se),
            AZURE_API_VERSION,
            url_encode(&signature)
        ))
    }

    fn sign_shared_key(&self, string_to_sign: &str) -> anyhow::Result<String> {
        let key = STANDARD
            .decode(&self.key_b64)
            .map_err(|_| anyhow::anyhow!("AZURE_STORAGE_KEY bukan Base64 valid"))?;
        let mut mac = HmacSha256::new_from_slice(&key)
            .map_err(|_| anyhow::anyhow!("AZURE_STORAGE_KEY tidak bisa dipakai untuk HMAC"))?;
        mac.update(string_to_sign.as_bytes());
        Ok(STANDARD.encode(mac.finalize().into_bytes()))
    }
}

fn azure_signature_string(
    verb: &str,
    content_length: usize,
    content_type: &str,
    canonical_headers: &str,
    canonical_resource: &str,
) -> String {
    let length = if content_length == 0 {
        String::new()
    } else {
        content_length.to_string()
    };
    format!(
        "{verb}\n\n\n{length}\n\n{content_type}\n\n\n\n\n\n\n{canonical_headers}{canonical_resource}"
    )
}

/// String-to-sign untuk service SAS versi 2020-12-06+.
///
/// 16 field: permissions, start, expiry, resource, identifier, ip, protocol,
/// version, sr, snapshot, encryption scope, rscc, rscd, rsce, rscl, rsct.
/// Field opsional tetap dikirim sebagai string kosong.
fn azure_sas_string_to_sign(
    permissions: &str,
    start: &str,
    expiry: &str,
    canonical_resource: &str,
    protocol: &str,
    version: &str,
    resource_type: &str,
) -> String {
    format!(
        "{permissions}\n{start}\n{expiry}\n{canonical_resource}\n\n\n{protocol}\n{version}\n{resource_type}\n\n\n\n\n\n\n"
    )
}

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------

pub(crate) async fn initialize_database(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ota_firmwares (
            id TEXT PRIMARY KEY,
            version TEXT NOT NULL UNIQUE,
            filename TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            notes TEXT NULL,
            storage TEXT NOT NULL,
            blob_name TEXT NULL,
            created_at TEXT NOT NULL
        )",
    )
    .execute(db)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ota_deployments (
            id TEXT PRIMARY KEY,
            firmware_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            topic TEXT NOT NULL,
            status TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            sent_at TEXT NULL,
            confirmed_at TEXT NULL,
            error TEXT NULL
        )",
    )
    .execute(db)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_ota_deployments_device
         ON ota_deployments(device_id, status)",
    )
    .execute(db)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ota_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            deployment_id TEXT NULL,
            device_id TEXT NULL,
            event TEXT NOT NULL,
            detail TEXT NULL,
            created_at TEXT NOT NULL
        )",
    )
    .execute(db)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS app_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )",
    )
    .execute(db)
    .await?;

    chunked::initialize_database(db).await?;
    Ok(())
}

/// Secret HMAC untuk URL unduh lokal. Dibuat sekali dan disimpan di SQLite,
/// jadi tautan yang sudah dikirim tetap valid setelah backend restart.
pub(crate) async fn load_or_create_token_secret(db: &SqlitePool) -> anyhow::Result<String> {
    if let Some(value) = sqlx::query_scalar::<_, String>(
        "SELECT value FROM app_meta WHERE key = 'ota_token_secret'",
    )
    .fetch_optional(db)
    .await?
    {
        if !value.trim().is_empty() {
            return Ok(value);
        }
    }

    let generated = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO app_meta (key, value) VALUES ('ota_token_secret', ?)
         ON CONFLICT(key) DO NOTHING",
    )
    .bind(&generated)
    .execute(db)
    .await?;

    let stored = sqlx::query_scalar::<_, String>(
        "SELECT value FROM app_meta WHERE key = 'ota_token_secret'",
    )
    .fetch_one(db)
    .await?;
    Ok(stored)
}

// ---------------------------------------------------------------------------
// Error response
// ---------------------------------------------------------------------------

pub(crate) struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({ "ok": false, "error": self.message })),
        )
            .into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        error!("database OTA error: {error}");
        Self::internal("kesalahan database")
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        error!("kesalahan internal OTA: {error}");
        Self::internal("kesalahan internal OTA")
    }
}

// ---------------------------------------------------------------------------
// Handler: daftar firmware + deployment
// ---------------------------------------------------------------------------

pub(crate) async fn list_ota(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    if let Err(e) = state.ota.expire_stale(&state).await {
        warn!("gagal memperbarui status deployment OTA: {e}");
    }

    let firmware_rows = sqlx::query(
        "SELECT id, version, filename, size_bytes, sha256, notes, storage, created_at
         FROM ota_firmwares ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await?;

    let mut firmwares = Vec::with_capacity(firmware_rows.len());
    for row in firmware_rows {
        let id: String = row.try_get("id")?;
        let version: String = row.try_get("version")?;
        let filename: String = row.try_get("filename")?;
        let size_bytes: i64 = row.try_get("size_bytes")?;
        let sha256: String = row.try_get("sha256")?;
        let notes: Option<String> = row.try_get("notes")?;
        let storage: String = row.try_get("storage")?;
        let created_at: String = row.try_get("created_at")?;
        firmwares.push(json!({
            "id": id,
            "version": version,
            "filename": filename,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "notes": notes,
            "storage": storage,
            "created_at": created_at
        }));
    }

    let deployment_rows = sqlx::query(
        "SELECT d.id, d.device_id, d.status, d.topic, d.created_at, d.sent_at,
                d.confirmed_at, d.error, d.payload_json, f.version AS firmware_version
         FROM ota_deployments d
         LEFT JOIN ota_firmwares f ON f.id = d.firmware_id
         ORDER BY d.created_at DESC LIMIT 100",
    )
    .fetch_all(&state.db)
    .await?;

    let mut deployments = Vec::with_capacity(deployment_rows.len());
    for row in deployment_rows {
        let id: String = row.try_get("id")?;
        let device_id: String = row.try_get("device_id")?;
        let status: String = row.try_get("status")?;
        let topic: String = row.try_get("topic")?;
        let created_at: String = row.try_get("created_at")?;
        let sent_at: Option<String> = row.try_get("sent_at")?;
        let confirmed_at: Option<String> = row.try_get("confirmed_at")?;
        let error_text: Option<String> = row.try_get("error")?;
        let firmware_version: Option<String> = row.try_get("firmware_version")?;
        let manifest_text: String = row.try_get("payload_json")?;
        let manifest: Value = serde_json::from_str(&manifest_text).unwrap_or(Value::Null);
        let chunks_total = manifest.get("chunk_count").and_then(Value::as_i64);
        let chunks_received: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ota_chunk_events WHERE campaign_id=? AND kind='ack' AND accepted=1",
        )
        .bind(&id)
        .fetch_one(&state.db)
        .await?;
        let latest_status = sqlx::query(
            "SELECT state, created_at FROM ota_chunk_events WHERE campaign_id=? AND kind='status' ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&id)
        .fetch_optional(&state.db)
        .await?;
        let current_state: Option<String> = latest_status.as_ref().and_then(|r| r.try_get("state").ok());
        let state_since: Option<String> = latest_status.as_ref().and_then(|r| r.try_get("created_at").ok());
        let dwell_origin = state_since.as_deref().or(sent_at.as_deref()).unwrap_or(&created_at);
        let dwell_seconds = chrono::DateTime::parse_from_rfc3339(dwell_origin).ok()
            .map(|d| (Utc::now() - d.with_timezone(&Utc)).num_seconds().max(0));
        let stall_after = env::var("OTA_STALL_AFTER_SEC").ok().and_then(|x| x.parse::<i64>().ok()).filter(|x| *x > 0).unwrap_or(900);
        let is_stalled = matches!(status.as_str(), "sent" | "queued" | "in_progress")
            && dwell_seconds.map(|seconds| seconds >= stall_after).unwrap_or(false);
        deployments.push(json!({
            "id": id,
            "device_id": device_id,
            "status": status,
            "topic": topic,
            "firmware_version": firmware_version,
            "created_at": created_at,
            "sent_at": sent_at,
            "confirmed_at": confirmed_at,
            "error": error_text,
            "current_state": current_state,
            "state_since": state_since,
            "dwell_seconds": dwell_seconds,
            "chunks_total": chunks_total,
            "chunks_received": chunks_received,
            "stalled": is_stalled
        }));
    }

    let mqtt_client_ready = state.mqtt_client.read().await.is_some();
    let ota_synthetic = env::var("OTA_SYNTHETIC").map(|x| x.trim().eq_ignore_ascii_case("true")).unwrap_or(false);
    let ota_live_requested = env::var("OTA_LIVE_ENABLED").map(|x| x.trim().eq_ignore_ascii_case("true")).unwrap_or(false);
    let ota_live_device_id = env::var("OTA_LIVE_DEVICE_ID").ok().map(|x| x.trim().to_string()).filter(|x| chunked::valid_id(x));
    let ota_config_conflict = ota_synthetic && ota_live_requested;

    Ok(Json(json!({
        "storage": state.ota.storage_label(),
        "public_base_url": state.ota.public_base_url,
        "topic": "iot5/{tenant}/{device_id}/ota/offer", // display contract; chunked publisher uses tenant + device_id per campaign
        "payload_mode": state.ota.payload_mode.as_str(),
        "max_firmware_bytes": state.ota.max_bytes,
        "confirm_timeout_minutes": state.ota.confirm_timeout_minutes,
        "mqtt_configured": crate::mqtt_configured(),
        "mqtt_client_ready": mqtt_client_ready,
        "mqtt_connected": state.mqtt_connected.load(Ordering::Relaxed),
        "mqtt_tenant_id": env::var("MQTT_TENANT_ID").unwrap_or_default().trim().to_ascii_lowercase(),
        "ota_synthetic": ota_synthetic && !ota_live_requested,
        "ota_live_enabled": ota_live_requested && !ota_synthetic && ota_live_device_id.is_some(),
        "ota_live_device_id": ota_live_device_id,
        "ota_config_conflict": ota_config_conflict,
        "firmwares": firmwares,
        "deployments": deployments
    })))
}

// ---------------------------------------------------------------------------
// Handler: cek koneksi penyimpanan
// ---------------------------------------------------------------------------

/// `GET /api/ota/storage-check`
///
/// Membuktikan backend benar-benar terhubung ke penyimpanan yang dikonfigurasi.
/// Untuk mode Azure, endpoint ini melakukan HEAD ke container (tanpa menulis
/// apa pun) sehingga hasilnya mencerminkan kredensial dan jaringan sebenarnya.
pub(crate) async fn storage_check(State(state): State<AppState>) -> Json<Value> {
    match state.ota.storage {
        StorageMode::Local => {
            let dir = state.ota.dir.clone();
            let writable = tokio::fs::create_dir_all(&dir)
                .await
                .and_then(|_| std::fs::metadata(&dir).map(|_| ()))
                .is_ok();
            let files = match std::fs::read_dir(&dir) {
                Ok(entries) => entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.path().extension().map(|ext| ext == "bin").unwrap_or(false))
                    .count(),
                Err(_) => 0,
            };
            Json(json!({
                "storage": "local",
                "reachable": writable,
                "path": dir.display().to_string(),
                "firmware_files": files,
                "message": if writable {
                    format!("folder lokal siap dipakai ({files} berkas .bin)")
                } else {
                    "folder lokal tidak bisa dibuat/ditulis".to_string()
                }
            }))
        }
        StorageMode::Azure => match state.ota.azure.as_ref() {
            Some(azure) => {
                let status = azure.container_status(&state.ota.client).await;
                Json(json!({
                    "storage": "azure",
                    "reachable": status.reachable,
                    "http_status": status.http_status,
                    "account": azure.account,
                    "container": azure.container,
                    "endpoint": azure.endpoint,
                    "message": status.message
                }))
            }
            None => Json(json!({
                "storage": "azure",
                "reachable": false,
                "message": "konfigurasi Azure tidak tersedia"
            })),
        },
    }
}

// ---------------------------------------------------------------------------
// Handler: unggah firmware
// ---------------------------------------------------------------------------

pub(crate) async fn upload_firmware(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<Json<Value>, ApiError> {
    let mut version = String::new();
    let mut notes = String::new();
    let mut uploaded: Option<(String, Vec<u8>)> = None;

    while let Some(field) = multipart.next_field().await.map_err(|e| {
        ApiError::bad_request(format!(
            "form upload tidak valid atau melebihi batas {} byte: {e}",
            state.ota.max_bytes
        ))
    })? {
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "version" => {
                version = field
                    .text()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("field version tidak valid: {e}")))?
                    .trim()
                    .to_string();
            }
            "notes" => {
                notes = field
                    .text()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("field notes tidak valid: {e}")))?
                    .trim()
                    .to_string();
            }
            "file" => {
                let filename = field.file_name().unwrap_or("firmware.bin").to_string();
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("berkas firmware tidak valid: {e}")))?;
                uploaded = Some((filename, bytes.to_vec()));
            }
            _ => {
                let _ = field.bytes().await;
            }
        }
    }

    if version.is_empty() {
        return Err(ApiError::bad_request("versi firmware wajib diisi"));
    }
    if version.len() > MAX_VERSION_LEN
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    {
        return Err(ApiError::bad_request(
            "versi hanya boleh berisi huruf, angka, titik, minus, underscore, atau plus",
        ));
    }
    if notes.chars().count() > MAX_NOTES_LEN {
        notes = notes.chars().take(MAX_NOTES_LEN).collect();
    }

    let (filename, bytes) =
        uploaded.ok_or_else(|| ApiError::bad_request("berkas firmware .bin wajib diunggah"))?;
    if !filename.to_ascii_lowercase().ends_with(".bin") {
        return Err(ApiError::bad_request("berkas firmware harus berekstensi .bin"));
    }
    if bytes.is_empty() {
        return Err(ApiError::bad_request("berkas firmware kosong"));
    }
    if bytes.len() > state.ota.max_bytes {
        return Err(ApiError::payload_too_large(format!(
            "ukuran firmware {} byte melebihi batas {} byte",
            bytes.len(),
            state.ota.max_bytes
        )));
    }

    let duplicate: Option<String> =
        sqlx::query_scalar("SELECT id FROM ota_firmwares WHERE version = ?")
            .bind(&version)
            .fetch_optional(&state.db)
            .await?;
    if duplicate.is_some() {
        return Err(ApiError::conflict(format!(
            "versi {version} sudah pernah diunggah; gunakan nomor versi baru"
        )));
    }

    let id = format!("fw-{}", Uuid::new_v4().simple());
    let created_at = Utc::now().to_rfc3339();
    let sha256 = to_hex(&Sha256::digest(&bytes));
    let size_bytes = bytes.len() as i64;

    let blob_name = match state.ota.storage {
        StorageMode::Local => {
            tokio::fs::create_dir_all(&state.ota.dir)
                .await
                .map_err(|e| {
                    error!("gagal membuat folder OTA {}: {e}", state.ota.dir.display());
                    ApiError::internal("gagal menyiapkan folder penyimpanan firmware")
                })?;
            let path = state.ota.dir.join(format!("{id}.bin"));
            tokio::fs::write(&path, &bytes).await.map_err(|e| {
                error!("gagal menulis firmware ke {}: {e}", path.display());
                ApiError::internal("gagal menyimpan berkas firmware")
            })?;
            Some(format!("{id}.bin"))
        }
        StorageMode::Azure => {
            let azure = state
                .ota
                .azure
                .as_ref()
                .ok_or_else(|| ApiError::internal("konfigurasi Azure tidak tersedia"))?;
            let name = format!("firmware/{version}/{id}.bin");
            azure
                .upload_blob(&state.ota.client, &name, &bytes)
                .await
                .map_err(|e| {
                    error!("upload Azure Blob gagal: {e}");
                    ApiError::internal("gagal mengunggah firmware ke Azure Blob")
                })?;
            Some(name)
        }
    };

    let insert = sqlx::query(
        "INSERT INTO ota_firmwares
            (id, version, filename, size_bytes, sha256, notes, storage, blob_name, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&version)
    .bind(&filename)
    .bind(size_bytes)
    .bind(&sha256)
    .bind(if notes.is_empty() { None } else { Some(notes.clone()) })
    .bind(state.ota.storage.as_str())
    .bind(&blob_name)
    .bind(&created_at)
    .execute(&state.db)
    .await;

    if let Err(e) = insert {
        // Hindari berkas yatim bila pencatatan database gagal.
        if state.ota.storage == StorageMode::Local {
            let _ = tokio::fs::remove_file(state.ota.dir.join(format!("{id}.bin"))).await;
        }
        return Err(ApiError::from(e));
    }

    if state.cosmos.is_some() {
        let document = json!({
            "id": format!("firmware-{id}"),
            "document_type": "firmware",
            "device_id": FIRMWARE_PARTITION,
            "version": version,
            "filename": filename,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "storage": state.ota.storage.as_str(),
            "notes": if notes.is_empty() { Value::Null } else { Value::String(notes.clone()) },
            "created_at": created_at
        });
        if let Err(e) = queue_cosmos_doc(&state.db, &format!("firmware:{id}"), &document).await {
            warn!("firmware {id} tersimpan lokal, tetapi gagal masuk antrean Cosmos: {e}");
        }
    }

    info!("firmware {version} ({id}) tersimpan di {}", state.ota.storage_label());

    Ok(Json(json!({
        "ok": true,
        "firmware": {
            "id": id,
            "version": version,
            "filename": filename,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "notes": if notes.is_empty() { Value::Null } else { Value::String(notes) },
            "storage": state.ota.storage.as_str(),
            "created_at": created_at
        }
    })))
}

// ---------------------------------------------------------------------------
// Handler: kirim perintah OTA
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(crate) struct DeployRequest {
    pub firmware_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
}

pub(crate) async fn deploy_firmware(
    State(state): State<AppState>,
    Json(input): Json<DeployRequest>,
) -> Result<Json<Value>, ApiError> {
    let firmware = sqlx::query(
        "SELECT id, version, size_bytes, sha256, storage, blob_name
         FROM ota_firmwares WHERE id = ?",
    )
    .bind(&input.firmware_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("firmware tidak ditemukan"))?;

    let firmware_id: String = firmware.try_get("id")?;
    let version: String = firmware.try_get("version")?;
    let size_bytes: i64 = firmware.try_get("size_bytes")?;
    let sha256: String = firmware.try_get("sha256")?;
    let storage: String = firmware.try_get("storage")?;
    let blob_name: Option<String> = firmware.try_get("blob_name")?;

    let device_id = match input
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => value.to_string(),
        None => latest_device_id(&state.db)
            .await?
            .unwrap_or_else(|| "ESP32-01".to_string()),
    };

    let mqtt_client = {
        let guard = state.mqtt_client.read().await;
        guard.clone()
    };
    if mqtt_client.is_none() || !state.mqtt_connected.load(Ordering::Relaxed) {
        return Err(ApiError::conflict(
            "MQTT belum terhubung, perintah OTA tidak dikirim. Periksa MQTT_HOST/MQTT_USERNAME/MQTT_PASSWORD lalu coba lagi.",
        ));
    }

    let download_url = if storage == "azure" {
        let azure = state
            .ota
            .azure
            .as_ref()
            .ok_or_else(|| ApiError::internal("konfigurasi Azure tidak tersedia"))?;
        let name = blob_name
            .clone()
            .ok_or_else(|| ApiError::internal("nama blob firmware tidak tercatat"))?;
        azure.sas_url(&name, state.ota.token_ttl_minutes).map_err(|e| {
            error!("gagal membuat URL SAS: {e}");
            ApiError::internal("gagal membuat URL unduh firmware")
        })?
    } else {
        let base = state.ota.public_base_url.clone().ok_or_else(|| {
            ApiError::conflict(
                "OTA_PUBLIC_BASE_URL belum diisi di .env. Isi dengan alamat backend yang bisa dijangkau ESP32, misalnya http://192.168.1.10:8080",
            )
        })?;
        let exp = Utc::now().timestamp() + state.ota.token_ttl_minutes * 60;
        let token = sign_download_token(&state.ota.token_secret, &firmware_id, exp)?;
        format!("{base}/api/ota/firmware/{firmware_id}/download?token={token}")
    };

    let deployment_id = format!("dep-{}", Uuid::new_v4().simple());
    let payload = match state.ota.payload_mode {
        PayloadMode::UrlOnly => json!({ "url": download_url }),
        PayloadMode::Extended => json!({
            "url": download_url,
            "version": version,
            "sha256": sha256,
            "size": size_bytes,
            "command_id": deployment_id
        }),
    };
    let payload_json = serde_json::to_string(&payload)
        .map_err(|e| ApiError::internal(format!("gagal menyusun payload OTA: {e}")))?;

    let topic = state
        .ota
        .topic
        .replace("{device_id}", &device_id)
        .replace("{deviceId}", &device_id);

    let created_at = Utc::now().to_rfc3339();

    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE ota_deployments SET status = 'superseded'
         WHERE device_id = ? AND status IN ('sent', 'queued')",
    )
    .bind(&device_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO ota_deployments
            (id, firmware_id, device_id, topic, status, payload_json, created_at, sent_at)
         VALUES (?, ?, ?, ?, 'sent', ?, ?, ?)",
    )
    .bind(&deployment_id)
    .bind(&firmware_id)
    .bind(&device_id)
    .bind(&topic)
    .bind(&payload_json)
    .bind(&created_at)
    .bind(&created_at)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO ota_events (deployment_id, device_id, event, detail, created_at)
         VALUES (?, ?, 'sent', ?, ?)",
    )
    .bind(&deployment_id)
    .bind(&device_id)
    .bind(format!("perintah OTA versi {version} dikirim ke topic {topic}"))
    .bind(&created_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    // Publish setelah data tercatat, supaya kegagalan MQTT terlihat di riwayat.
    let publish = mqtt_client
        .as_ref()
        .expect("client dicek di atas")
        .publish(&topic, QoS::AtLeastOnce, false, payload_json.clone().into_bytes())
        .await;

    if let Err(e) = publish {
        error!("gagal publish perintah OTA {deployment_id}: {e}");
        sqlx::query("UPDATE ota_deployments SET status = 'failed', error = ? WHERE id = ?")
            .bind("publish MQTT gagal")
            .bind(&deployment_id)
            .execute(&state.db)
            .await?;
        let _ = queue_deployment_document(&state, &deployment_id).await;
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "gagal mengirim perintah OTA ke broker MQTT",
        ));
    }

    if let Err(e) = queue_deployment_document(&state, &deployment_id).await {
        warn!("deployment {deployment_id} gagal masuk antrean Cosmos: {e}");
    }

    info!(
        "perintah OTA {deployment_id}: versi {version} -> perangkat {device_id} pada topic {topic}"
    );

    Ok(Json(json!({
        "ok": true,
        "deployment": {
            "id": deployment_id,
            "device_id": device_id,
            "topic": topic,
            "status": "sent",
            "firmware_version": version,
            "payload": payload,
            "created_at": created_at,
            "confirm_timeout_minutes": state.ota.confirm_timeout_minutes
        }
    })))
}

// ---------------------------------------------------------------------------
// Handler: unduh firmware (mode lokal)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(crate) struct DownloadQuery {
    pub token: Option<String>,
}

pub(crate) async fn download_firmware(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<DownloadQuery>,
) -> Result<Response, ApiError> {
    if state.ota.storage != StorageMode::Local {
        return Err(ApiError::not_found(
            "unduhan langsung hanya tersedia pada OTA_STORAGE=local",
        ));
    }
    if !is_safe_id(&id) {
        return Err(ApiError::bad_request("id firmware tidak valid"));
    }
    let token = query
        .token
        .as_deref()
        .ok_or_else(|| ApiError::unauthorized("token unduhan wajib diisi"))?;
    if !verify_download_token(&state.ota.token_secret, &id, token) {
        return Err(ApiError::unauthorized(
            "token unduhan tidak valid atau sudah kedaluwarsa",
        ));
    }

    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM ota_firmwares WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await?;
    if exists.is_none() {
        return Err(ApiError::not_found("firmware tidak ditemukan"));
    }

    let path = state.ota.dir.join(format!("{id}.bin"));
    let bytes = tokio::fs::read(&path).await.map_err(|e| {
        error!("gagal membaca firmware {}: {e}", path.display());
        ApiError::not_found("berkas firmware tidak tersedia")
    })?;

    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{id}.bin\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Konfirmasi versi dari telemetri
// ---------------------------------------------------------------------------

/// Dipanggil untuk setiap payload telemetri. Bila payload memuat
/// `firmware_version` yang cocok dengan deployment `sent`, deployment
/// ditandai `confirmed`.
pub(crate) async fn observe_telemetry(state: &AppState, payload: &Value) -> anyhow::Result<()> {
    let Some(reported) = string_at(
        payload,
        &["firmware_version", "firmwareVersion", "fw_version", "fwVersion"],
    ) else {
        return Ok(());
    };
    let reported_version = normalize_version(&reported);
    if reported_version.is_empty() {
        return Ok(());
    }
    let device_id =
        string_at(payload, &["device_id", "deviceId"]).unwrap_or_else(|| "ESP32-01".to_string());

    let rows = sqlx::query(
        "SELECT d.id, f.version AS firmware_version
         FROM ota_deployments d
         JOIN ota_firmwares f ON f.id = d.firmware_id
         WHERE d.device_id = ? AND d.status IN ('sent', 'queued')",
    )
    .bind(&device_id)
    .fetch_all(&state.db)
    .await?;

    for row in rows {
        let target_version: String = row.try_get("firmware_version")?;
        if normalize_version(&target_version) != reported_version {
            continue;
        }
        let deployment_id: String = row.try_get("id")?;
        let confirmed_at = Utc::now().to_rfc3339();
        let changed = sqlx::query(
            "UPDATE ota_deployments SET status = 'confirmed', confirmed_at = ?, error = NULL
             WHERE id = ? AND status IN ('sent', 'queued')",
        )
        .bind(&confirmed_at)
        .bind(&deployment_id)
        .execute(&state.db)
        .await?;
        if changed.rows_affected() == 0 {
            continue;
        }
        sqlx::query(
            "INSERT INTO ota_events (deployment_id, device_id, event, detail, created_at)
             VALUES (?, ?, 'confirmed', ?, ?)",
        )
        .bind(&deployment_id)
        .bind(&device_id)
        .bind(format!(
            "perangkat melaporkan firmware_version {reported}"
        ))
        .bind(&confirmed_at)
        .execute(&state.db)
        .await?;
        info!("OTA {deployment_id} terkonfirmasi di {device_id} (versi {reported})");

        if let Err(e) = queue_deployment_document(state, &deployment_id).await {
            warn!("gagal menyinkronkan konfirmasi {deployment_id} ke Cosmos: {e}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

async fn latest_device_id(db: &SqlitePool) -> anyhow::Result<Option<String>> {
    let device_id = sqlx::query_scalar::<_, String>(
        "SELECT device_id FROM readings ORDER BY timestamp DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await?;
    Ok(device_id)
}

async fn queue_cosmos_doc(
    db: &SqlitePool,
    outbox_id: &str,
    document: &Value,
) -> anyhow::Result<()> {
    let document_json = serde_json::to_string(document)?;
    sqlx::query(
        "INSERT INTO cosmos_outbox (id, document_json, created_at) VALUES (?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET document_json = excluded.document_json,
                                       created_at = excluded.created_at",
    )
    .bind(outbox_id)
    .bind(document_json)
    .bind(Utc::now().to_rfc3339())
    .execute(db)
    .await?;
    Ok(())
}

async fn queue_deployment_document(state: &AppState, deployment_id: &str) -> anyhow::Result<()> {
    if state.cosmos.is_none() {
        return Ok(());
    }
    let row = sqlx::query(
        "SELECT d.id, d.device_id, d.firmware_id, d.topic, d.status, d.payload_json,
                d.created_at, d.sent_at, d.confirmed_at, d.error,
                f.version AS firmware_version
         FROM ota_deployments d
         LEFT JOIN ota_firmwares f ON f.id = d.firmware_id
         WHERE d.id = ?",
    )
    .bind(deployment_id)
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = row else {
        return Ok(());
    };

    let payload_text: String = row.try_get("payload_json")?;
    let payload: Value = serde_json::from_str(&payload_text).unwrap_or(Value::Null);
    let document = json!({
        "id": format!("deployment-{deployment_id}"),
        "document_type": "ota_deployment",
        "device_id": row.try_get::<String, _>("device_id")?,
        "firmware_id": row.try_get::<String, _>("firmware_id")?,
        "firmware_version": row.try_get::<Option<String>, _>("firmware_version")?,
        "topic": row.try_get::<String, _>("topic")?,
        "status": row.try_get::<String, _>("status")?,
        "payload": payload,
        "created_at": row.try_get::<String, _>("created_at")?,
        "sent_at": row.try_get::<Option<String>, _>("sent_at")?,
        "confirmed_at": row.try_get::<Option<String>, _>("confirmed_at")?,
        "error": row.try_get::<Option<String>, _>("error")?
    });

    queue_cosmos_doc(
        &state.db,
        &format!("deployment:{deployment_id}"),
        &document,
    )
    .await
}

fn sign_download_token(secret: &str, firmware_id: &str, exp: i64) -> anyhow::Result<String> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| anyhow::anyhow!("secret HMAC tidak valid"))?;
    mac.update(format!("{firmware_id}:{exp}").as_bytes());
    Ok(format!("{exp}.{}", to_hex(&mac.finalize().into_bytes())))
}

fn verify_download_token(secret: &str, firmware_id: &str, token: &str) -> bool {
    let Some((exp_raw, signature_hex)) = token.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp_raw.parse::<i64>() else {
        return false;
    };
    if exp <= Utc::now().timestamp() {
        return false;
    }
    let Ok(signature) = from_hex(signature_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(format!("{firmware_id}:{exp}").as_bytes());
    mac.verify_slice(&signature).is_ok()
}

fn is_safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn normalize_version(value: &str) -> String {
    let trimmed = value.trim();
    let without_prefix = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    without_prefix.trim().to_string()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn from_hex(value: &str) -> Result<Vec<u8>, ()> {
    if value.len() % 2 != 0 {
        return Err(());
    }
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let high = (bytes[index] as char).to_digit(16).ok_or(())?;
        let low = (bytes[index + 1] as char).to_digit(16).ok_or(())?;
        output.push(((high << 4) | low) as u8);
        index += 2;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_round_trip_and_rejection() {
        let secret = "rahasia-uji";
        let exp = Utc::now().timestamp() + 60;
        let token = sign_download_token(secret, "fw-abc123", exp).expect("token");

        assert!(verify_download_token(secret, "fw-abc123", &token));
        assert!(!verify_download_token(secret, "fw-lain", &token));
        assert!(!verify_download_token("secret-lain", "fw-abc123", &token));
        assert!(!verify_download_token(secret, "fw-abc123", "bukan-token"));

        let expired = Utc::now().timestamp() - 60;
        let expired_token = sign_download_token(secret, "fw-abc123", expired).expect("token");
        assert!(!verify_download_token(secret, "fw-abc123", &expired_token));
    }

    #[test]
    fn hex_helpers_round_trip() {
        let bytes = [0u8, 1, 15, 16, 127, 128, 255];
        let hex = to_hex(&bytes);
        assert_eq!(hex, "00010f107f80ff");
        assert_eq!(from_hex(&hex).expect("hex valid"), bytes.to_vec());
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn azure_signature_layout_is_stable() {
        let value = azure_signature_string(
            "PUT",
            12,
            "application/octet-stream",
            "x-ms-date:Sat, 01 Jan 2022 00:00:00 GMT\n",
            "/akun/container/blob.bin",
        );
        assert_eq!(
            value,
            "PUT\n\n\n12\n\napplication/octet-stream\n\n\n\n\n\n\nx-ms-date:Sat, 01 Jan 2022 00:00:00 GMT\n/akun/container/blob.bin"
        );
    }

    #[test]
    fn version_normalization() {
        assert_eq!(normalize_version(" v1.0.3 "), "1.0.3");
        assert_eq!(normalize_version("1.0.3"), "1.0.3");
    }

    #[test]
    fn service_sas_string_to_sign_has_sixteen_fields() {
        // Format resmi Azure untuk service SAS 2020-12-06+ punya 16 field.
        // Kalau jumlahnya meleset, Azure membalas 403 AuthenticationFailed.
        let value = azure_sas_string_to_sign(
            "r",
            "2026-10-20T03:00:00Z",
            "2026-10-20T04:00:00Z",
            "/blob/akun/firmware/firmware/1.0.3/fw-abc.bin",
            "https",
            "2022-11-02",
            "b",
        );
        let fields: Vec<&str> = value.split('\n').collect();
        assert_eq!(fields.len(), 16, "jumlah field SAS: {}", fields.len());
        assert_eq!(fields[0], "r");
        assert_eq!(fields[3], "/blob/akun/firmware/firmware/1.0.3/fw-abc.bin");
        assert_eq!(fields[6], "https");
        assert_eq!(fields[8], "b");
        assert!(fields[4].is_empty(), "signedIdentifier harus kosong");
        assert!(fields[15].is_empty(), "rsct harus kosong");
    }

    #[test]
    fn sas_url_is_private_read_only_and_scoped_to_one_blob() {
        let config = AzureBlobConfig {
            account: "flowlabfw2026".to_string(),
            key_b64: STANDARD.encode(b"kunci-uji-32-byte-panjangnya!!"),
            container: "firmware".to_string(),
            endpoint: "https://flowlabfw2026.blob.core.windows.net".to_string(),
        };

        let url = config
            .sas_url("firmware/1.0.3/fw-abc.bin", 30)
            .expect("sas url");

        assert!(url.starts_with(
            "https://flowlabfw2026.blob.core.windows.net/firmware/firmware/1.0.3/fw-abc.bin?"
        ));
        assert!(url.contains("sp=r&"), "izin harus baca saja: {url}");
        assert!(!url.contains("sp=rw"), "tidak boleh ada izin tulis");
        assert!(url.contains("spr=https"), "harus HTTPS saja");
        assert!(url.contains("sr=b"), "scope harus satu blob");
        assert!(url.contains("sv=2022-11-02"));
        assert!(url.contains("&sig="), "signature wajib ada");
        // Base64 tidak boleh muncul mentah (+, /, =) di query.
        let signature = url.split("&sig=").nth(1).expect("sig");
        assert!(!signature.contains('+'));
        assert!(!signature.contains('/'));
        assert!(!signature.contains('='));
    }

    async fn test_state() -> (crate::AppState, SqlitePool) {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("sqlite in-memory");
        initialize_database(&db).await.expect("skema OTA");

        let config = OtaConfig::from_env("secret-uji".to_string()).expect("konfigurasi OTA");
        let state = crate::AppState {
            db: db.clone(),
            mqtt_connected: Arc::new(AtomicBool::new(false)),
            mqtt_client: Arc::new(tokio::sync::RwLock::new(None)),
            cosmos: None,
            cosmos_connected: Arc::new(AtomicBool::new(false)),
            ota: Arc::new(config),
            auth: None,
        };
        (state, db)
    }

    async fn seed_deployment(db: &SqlitePool, version: &str) {
        sqlx::query(
            "INSERT INTO ota_firmwares
                (id, version, filename, size_bytes, sha256, notes, storage, blob_name, created_at)
             VALUES ('fw-uji', ?, 'uji.bin', 1024, 'deadbeef', NULL, 'local', 'fw-uji.bin', '2026-01-01T00:00:00+00:00')",
        )
        .bind(version)
        .execute(db)
        .await
        .expect("firmware uji");

        sqlx::query(
            "INSERT INTO ota_deployments
                (id, firmware_id, device_id, topic, status, payload_json, created_at, sent_at)
             VALUES ('dep-uji', 'fw-uji', 'kel16_ac', 'iot5/kelompok_16/kel16_ac/ota/offer', 'sent', '{}', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
        )
        .execute(db)
        .await
        .expect("deployment uji");
    }

    #[tokio::test]
    async fn telemetry_confirms_only_matching_version() {
        let (state, db) = test_state().await;
        seed_deployment(&db, "1.0.3").await;

        // Versi lain tidak boleh mengonfirmasi deployment.
        observe_telemetry(
            &state,
            &json!({"device_id": "kel16_ac", "firmware_version": "1.0.2"}),
        )
        .await
        .expect("telemetri versi lain");
        let status: String =
            sqlx::query_scalar("SELECT status FROM ota_deployments WHERE id = 'dep-uji'")
                .fetch_one(&db)
                .await
                .expect("status");
        assert_eq!(status, "sent");

        // Prefix "v" dinormalisasi; versi yang cocok menandai confirmed.
        observe_telemetry(
            &state,
            &json!({"device_id": "kel16_ac", "firmware_version": "v1.0.3"}),
        )
        .await
        .expect("telemetri versi cocok");
        let (status, confirmed_at, error_text): (String, Option<String>, Option<String>) =
            sqlx::query_as(
                "SELECT status, confirmed_at, error FROM ota_deployments WHERE id = 'dep-uji'",
            )
            .fetch_one(&db)
            .await
            .expect("status konfirmasi");
        assert_eq!(status, "confirmed");
        assert!(confirmed_at.is_some());
        assert!(error_text.is_none());

        let events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ota_events WHERE deployment_id = 'dep-uji' AND event = 'confirmed'",
        )
        .fetch_one(&db)
        .await
        .expect("event");
        assert_eq!(events, 1);
    }
}
