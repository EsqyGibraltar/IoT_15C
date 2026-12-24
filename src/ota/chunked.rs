//! Pengirim OTA manifest + chunk untuk Kelas C.
//! Endpoint ini terpisah dari endpoint URL lama agar migrasi dapat diuji aman.
use super::{ApiError, StorageMode};
use crate::AppState;
use axum::{extract::State, http::StatusCode, Json};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use rumqttc::QoS;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::{env, path::Path, sync::atomic::Ordering, time::Duration};
use tracing::{error, info, warn};
use uuid::Uuid;

const DEFAULT_CHUNK_SIZE: usize = 1024;
const MIN_CHUNK_SIZE: usize = 256;
const MAX_CHUNK_SIZE: usize = 4096;

#[derive(Debug, Deserialize)]
pub(crate) struct ChunkedDeployRequest {
    /// Versi rilis yang sudah diunggah melalui panel OTA.
    pub version: String,
    /// Device ID simulator/perangkat. Wajib; tidak ada broadcast ke grup.
    pub device_id: String,
    /// Opsional untuk versi yang tidak mengikuti pola angka major.minor.patch.
    pub fw_version_code: Option<i64>,
}

pub(crate) async fn initialize_database(db: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS ota_chunk_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campaign_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            seq INTEGER NULL,
            state TEXT NULL,
            accepted INTEGER NULL,
            hash_ok INTEGER NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(campaign_id, kind, seq)
        )",
    )
    .execute(db)
    .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_ota_chunk_events_campaign
         ON ota_chunk_events(campaign_id, created_at)",
    )
    .execute(db)
    .await?;
    Ok(())
}

pub(crate) async fn deploy_chunked(
    State(state): State<AppState>,
    Json(input): Json<ChunkedDeployRequest>,
) -> Result<Json<Value>, ApiError> {
    let version = input.version.trim();
    let device_id = input.device_id.trim();
    if version.is_empty() || version.len() > 64 {
        return Err(ApiError::bad_request("version harus diisi dan maksimal 64 karakter"));
    }
    if !valid_id(device_id) {
        return Err(ApiError::bad_request(
            "device_id harus huruf kecil, angka, underscore, atau hyphen; contoh: kel16_ac",
        ));
    }
    let synthetic_mode = env::var("OTA_SYNTHETIC")
        .map(|x| x.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let live_mode = env::var("OTA_LIVE_ENABLED")
        .map(|x| x.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if synthetic_mode && live_mode {
        return Err(ApiError::conflict(
            "konfigurasi OTA ambigu: aktifkan hanya salah satu dari OTA_SYNTHETIC atau OTA_LIVE_ENABLED",
        ));
    }
    if synthetic_mode {
        let simulator_id = env::var("OTA_SIMULATOR_DEVICE_ID")
            .unwrap_or_else(|_| "kel16_ac".to_string());
        if device_id != simulator_id {
            return Err(ApiError::conflict(format!(
                "target ditolak: mode simulator hanya mengizinkan OTA_SIMULATOR_DEVICE_ID={simulator_id}"
            )));
        }
    } else if live_mode {
        let live_device_id = env::var("OTA_LIVE_DEVICE_ID").unwrap_or_default().trim().to_string();
        if !valid_id(&live_device_id) {
            return Err(ApiError::conflict(
                "OTA live diaktifkan tetapi OTA_LIVE_DEVICE_ID tidak valid/terisi; deploy ditolak",
            ));
        }
        if device_id != live_device_id {
            return Err(ApiError::conflict(format!(
                "target ditolak: OTA live hanya mengizinkan perangkat yang dikunci di konfigurasi"
            )));
        }
    } else {
        return Err(ApiError::conflict(
            "deploy chunked dinonaktifkan: aktifkan OTA_SYNTHETIC untuk simulator atau OTA_LIVE_ENABLED dengan OTA_LIVE_DEVICE_ID eksplisit",
        ));
    }

    let tenant = env::var("MQTT_TENANT_ID").unwrap_or_default().trim().to_ascii_lowercase();
    if !valid_id(&tenant) {
        return Err(ApiError::conflict(
            "MQTT_TENANT_ID belum diisi dengan tenant resmi kelompok di .env",
        ));
    }

    let row = sqlx::query(
        "SELECT id, version, filename, size_bytes, sha256, notes, storage, blob_name
         FROM ota_firmwares WHERE version = ?",
    )
    .bind(version)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("versi firmware belum diunggah"))?;
    let firmware_id: String = row.try_get("id")?;
    let fw_version: String = row.try_get("version")?;
    let expected_size: i64 = row.try_get("size_bytes")?;
    let expected_sha: String = row.try_get("sha256")?;
    let notes: Option<String> = row.try_get("notes")?;
    let storage: String = row.try_get("storage")?;
    let blob_name: Option<String> = row.try_get("blob_name")?;

    let chunk_size = env::var("OTA_CHUNK_SIZE_BYTES")
        .ok()
        .and_then(|x| x.parse::<usize>().ok())
        .unwrap_or(DEFAULT_CHUNK_SIZE);
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(ApiError::bad_request(format!(
            "OTA_CHUNK_SIZE_BYTES harus {MIN_CHUNK_SIZE}..={MAX_CHUNK_SIZE}"
        )));
    }
    let version_code = match input.fw_version_code {
        Some(code) if code >= 0 => code,
        Some(_) => return Err(ApiError::bad_request("fw_version_code tidak boleh negatif")),
        None => version_code_from_text(&fw_version).ok_or_else(|| {
            ApiError::bad_request(
                "versi harus major.minor.patch (contoh 1.2.3) atau kirim fw_version_code",
            )
        })?,
    };

    let azure_ttl = state.ota.token_ttl_minutes;
    let bytes = match state.ota.storage {
        StorageMode::Local => {
            if storage != "local" {
                return Err(ApiError::conflict("firmware tersimpan di storage berbeda dari konfigurasi aktif"));
            }
            let name = blob_name.as_deref().ok_or_else(|| ApiError::internal("blob_name tidak tercatat"))?;
            if Path::new(name).components().count() != 1 || name.contains('/') || name.contains('\\') {
                return Err(ApiError::internal("nama firmware lokal tidak aman"));
            }
            tokio::fs::read(state.ota.dir.join(name)).await.map_err(|e| {
                error!("gagal membaca firmware lokal untuk chunk OTA: {e}");
                ApiError::not_found("berkas firmware lokal tidak tersedia")
            })?
        }
        StorageMode::Azure => {
            if storage != "azure" {
                return Err(ApiError::conflict("firmware tersimpan di storage berbeda dari konfigurasi aktif"));
            }
            let azure = state.ota.azure.as_ref().ok_or_else(|| ApiError::internal("konfigurasi Azure tidak tersedia"))?;
            let name = blob_name.as_deref().ok_or_else(|| ApiError::internal("blob_name tidak tercatat"))?;
            let sas_url = azure.sas_url(name, azure_ttl).map_err(|e| {
                error!("gagal membuat SAS URL untuk pembacaan internal OTA: {e}");
                ApiError::internal("gagal membuat URL baca firmware dari Azure")
            })?;
            let response = state.ota.client.get(sas_url).send().await.map_err(|e| {
                error!("gagal mengambil blob untuk chunk OTA: {e}");
                ApiError::new(StatusCode::BAD_GATEWAY, "gagal mengambil firmware dari Azure Blob")
            })?;
            if !response.status().is_success() {
                return Err(ApiError::new(StatusCode::BAD_GATEWAY, "Azure Blob gagal mengirim firmware"));
            }
            response.bytes().await.map_err(|e| {
                error!("gagal membaca body firmware Azure: {e}");
                ApiError::new(StatusCode::BAD_GATEWAY, "gagal membaca firmware dari Azure Blob")
            })?.to_vec()
        }
    };

    if bytes.len() as i64 != expected_size {
        return Err(ApiError::conflict("ukuran blob berbeda dari metadata firmware; batalkan kampanye"));
    }
    let actual_sha = hex(&Sha256::digest(&bytes));
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        return Err(ApiError::conflict("SHA-256 blob berbeda dari metadata; firmware tidak dikirim"));
    }

    let chunk_count = bytes.len().div_ceil(chunk_size);
    let campaign_id = format!("ota-{}", Uuid::new_v4().simple());
    let offer_topic = env::var("MQTT_OTA_OFFER_TOPIC")
        .unwrap_or_else(|_| "iot5/{tenant}/{device_id}/ota/offer".to_string())
        .replace("{tenant}", &tenant)
        .replace("{device_id}", device_id);
    let chunk_topic = env::var("MQTT_OTA_CHUNK_TOPIC")
        .unwrap_or_else(|_| "iot5/{tenant}/{device_id}/ota/chunk".to_string())
        .replace("{tenant}", &tenant)
        .replace("{device_id}", device_id);

    if !offer_topic.starts_with(&format!("iot5/{tenant}/{device_id}/ota/"))
        || !chunk_topic.starts_with(&format!("iot5/{tenant}/{device_id}/ota/"))
    {
        return Err(ApiError::bad_request("topic OTA harus berada di namespace device pada kontrak iot5"));
    }

    let client = state.mqtt_client.read().await.clone()
        .ok_or_else(|| ApiError::conflict("MQTT client belum tersedia"))?;
    if !state.mqtt_connected.load(Ordering::Relaxed) {
        return Err(ApiError::conflict("MQTT belum terhubung; kampanye tidak dikirim"));
    }

    let created_at = Utc::now().to_rfc3339();
    let synthetic = env::var("OTA_SYNTHETIC").map(|x| x.trim().eq_ignore_ascii_case("true")).unwrap_or(false);
    let mode = if synthetic { "replay" } else { "live" };
    let manifest = json!({
        "schema_version": "1.0",
        "device_id": device_id,
        "msg_id": format!("{campaign_id}-offer"),
        "ts": created_at,
        "ts_sync": true,
        "uptime_ms": 0,
        "fw_version": fw_version,
        "mode": mode,
        "synthetic": synthetic,
        "campaign_id": campaign_id,
        "fw_version_code": version_code,
        "fw_sha256": actual_sha,
        "fw_size_byte": bytes.len(),
        "chunk_size_byte": chunk_size,
        "chunk_count": chunk_count,
        "chunk_encoding": "base64",
        "min_fw_version_code": env::var("OTA_MIN_FW_VERSION_CODE").ok().and_then(|x| x.parse::<i64>().ok()).unwrap_or(0),
        "allow_downgrade": false,
        "timeout_unduh_s": env::var("OTA_DOWNLOAD_TIMEOUT_SEC").ok().and_then(|x| x.parse::<u64>().ok()).unwrap_or(300),
        "timeout_self_test_s": env::var("OTA_SELF_TEST_TIMEOUT_SEC").ok().and_then(|x| x.parse::<u64>().ok()).unwrap_or(60),
        "catatan": notes,
    });
    let manifest_json = serde_json::to_string(&manifest).map_err(|e| ApiError::internal(format!("gagal menyusun manifest: {e}")))?;

    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE ota_deployments SET status='superseded'
         WHERE device_id=? AND status IN ('sent','queued','in_progress')",
    )
    .bind(device_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO ota_deployments
         (id, firmware_id, device_id, topic, status, payload_json, created_at, sent_at)
         VALUES (?, ?, ?, ?, 'queued', ?, ?, NULL)",
    )
    .bind(&campaign_id)
    .bind(&firmware_id)
    .bind(device_id)
    .bind(&offer_topic)
    .bind(&manifest_json)
    .bind(&created_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let offer_payload = manifest_json.into_bytes();
    if let Err(e) = client.publish(&offer_topic, QoS::AtLeastOnce, false, offer_payload).await {
        fail_campaign(&state, &campaign_id, device_id, &format!("publish manifest gagal: {e}")).await;
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, "gagal mengirim manifest OTA"));
    }

    for (seq, part) in bytes.chunks(chunk_size).enumerate() {
        let chunk_payload = json!({
            "schema_version": "1.0",
            "device_id": device_id,
            "msg_id": format!("{campaign_id}-chunk-{seq}"),
            "ts": Utc::now().to_rfc3339(),
            "ts_sync": true,
            "uptime_ms": 0,
            "fw_version": fw_version,
            "mode": mode,
            "synthetic": synthetic,
            "campaign_id": campaign_id,
            "seq": seq,
            "total": chunk_count,
            "data": STANDARD.encode(part),
            "chunk_sha256": hex(&Sha256::digest(part)),
        });
        let payload = serde_json::to_vec(&chunk_payload).map_err(|e| ApiError::internal(format!("gagal menyusun chunk: {e}")))?;
        if let Err(e) = client.publish(&chunk_topic, QoS::AtLeastOnce, false, payload).await {
            fail_campaign(&state, &campaign_id, device_id, &format!("publish chunk {seq} gagal: {e}")).await;
            return Err(ApiError::new(StatusCode::BAD_GATEWAY, format!("gagal mengirim chunk {seq}")));
        }
        // Jaga antrean QoS agar tidak membanjiri broker saat firmware besar.
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let sent_at = Utc::now().to_rfc3339();
    sqlx::query("UPDATE ota_deployments SET status='sent', sent_at=? WHERE id=?")
        .bind(&sent_at)
        .bind(&campaign_id)
        .execute(&state.db)
        .await?;
    sqlx::query(
        "INSERT INTO ota_events (deployment_id, device_id, event, detail, created_at)
         VALUES (?, ?, 'manifest_and_chunks_sent', ?, ?)",
    )
    .bind(&campaign_id)
    .bind(device_id)
    .bind(format!("{chunk_count} chunks, {chunk_size} bytes each, SHA-256 verified before publish"))
    .bind(&sent_at)
    .execute(&state.db)
    .await?;
    if let Err(e) = super::queue_deployment_document(&state, &campaign_id).await {
        warn!("deployment {campaign_id} gagal masuk antrean Cosmos: {e}");
    }
    info!("OTA chunked {campaign_id} dikirim ke {device_id}: {chunk_count} chunks");

    Ok(Json(json!({
        "ok": true,
        "deployment": {
            "campaign_id": campaign_id,
            "firmware_id": firmware_id,
            "version": fw_version,
            "device_id": device_id,
            "offer_topic": offer_topic,
            "chunk_topic": chunk_topic,
            "status": "sent",
            "size_bytes": bytes.len(),
            "chunk_size_bytes": chunk_size,
            "chunk_count": chunk_count,
            "sha256": actual_sha,
            "synthetic": synthetic,
        }
    })))
}

async fn fail_campaign(state: &AppState, campaign: &str, device: &str, reason: &str) {
    let _ = sqlx::query("UPDATE ota_deployments SET status='failed', error=? WHERE id=?")
        .bind(reason)
        .bind(campaign)
        .execute(&state.db)
        .await;
    let _ = sqlx::query(
        "INSERT INTO ota_events (deployment_id, device_id, event, detail, created_at)
         VALUES (?, ?, 'failed', ?, ?)",
    )
    .bind(campaign)
    .bind(device)
    .bind(reason)
    .bind(Utc::now().to_rfc3339())
    .execute(&state.db)
    .await;
}

pub(crate) async fn observe_ota_message(
    state: &AppState,
    topic: &str,
    payload: &Value,
) -> anyhow::Result<()> {
    let Some(device) = payload.get("device_id").and_then(Value::as_str) else { return Ok(()); };
    let Some(campaign) = payload.get("campaign_id").and_then(Value::as_str) else { return Ok(()); };
    if !topic.ends_with("/ota/status") && !topic.ends_with("/ota/ack") { return Ok(()); }
    let kind = if topic.ends_with("/ota/status") { "status" } else { "ack" };
    let created_at = Utc::now().to_rfc3339();
    let payload_json = serde_json::to_string(payload)?;
    let seq = payload.get("seq").and_then(Value::as_i64);
    let state_name = payload.get("state").and_then(Value::as_str).map(str::to_string);
    let accepted = payload.get("diterima").and_then(Value::as_bool).map(|x| if x {1_i64} else {0_i64});
    let hash_ok = payload.get("chunk_hash_cocok").and_then(Value::as_bool).map(|x| if x {1_i64} else {0_i64});

    sqlx::query(
        "INSERT INTO ota_chunk_events
         (campaign_id, device_id, kind, seq, state, accepted, hash_ok, payload_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(campaign_id, kind, seq) DO UPDATE SET
           state=excluded.state, accepted=excluded.accepted, hash_ok=excluded.hash_ok,
           payload_json=excluded.payload_json, created_at=excluded.created_at",
    )
    .bind(campaign).bind(device).bind(kind).bind(seq).bind(&state_name)
    .bind(accepted).bind(hash_ok).bind(payload_json.clone()).bind(&created_at)
    .execute(&state.db).await?;

    if kind == "status" {
        let deployment_status = match state_name.as_deref() {
            Some("CONFIRMED") => Some("confirmed"),
            Some("FAILED") => Some("failed"),
            Some("ROLLED_BACK") => Some("rolled_back"),
            Some("OFFERED" | "DOWNLOADING" | "VERIFYING" | "READY_TO_BOOT" | "REBOOTING" | "SELF_TEST") => Some("in_progress"),
            _ => None,
        };
        if let Some(status) = deployment_status {
            let confirmed = if status == "confirmed" { Some(created_at.as_str()) } else { None };
            sqlx::query("UPDATE ota_deployments SET status=?, confirmed_at=COALESCE(?, confirmed_at), error=? WHERE id=? AND device_id=?")
                .bind(status).bind(confirmed)
                .bind(payload.get("alasan").and_then(Value::as_str))
                .bind(campaign).bind(device).execute(&state.db).await?;
            sqlx::query("INSERT INTO ota_events (deployment_id, device_id, event, detail, created_at) VALUES (?, ?, ?, ?, ?)")
                .bind(campaign).bind(device).bind(format!("device_{state_name:?}"))
                .bind(payload_json).bind(&created_at).execute(&state.db).await?;
            if status == "confirmed" || status == "failed" || status == "rolled_back" {
                if let Err(e) = super::queue_deployment_document(state, campaign).await {
                    warn!("gagal mengantrekan status OTA {campaign} ke Cosmos: {e}");
                }
            }
        }
    }
    Ok(())
}

pub(super) fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value == value.to_ascii_lowercase()
        && value.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn version_code_from_text(version: &str) -> Option<i64> {
    let v = version.trim().trim_start_matches(['v', 'V']);
    let parts: Vec<i64> = v.split('.').take(3).map(|p| p.parse::<i64>().ok()).collect::<Option<Vec<_>>>()?;
    if parts.len() != 3 || parts.iter().any(|x| *x < 0 || *x > 999) { return None; }
    Some(parts[0] * 1_000_000 + parts[1] * 1_000 + parts[2])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
