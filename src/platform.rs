//! Ingestion and dashboard data for the Gas Sensor Array platform.
//! MQTT payloads are validated against the shared Lampiran A contract before storage.
use crate::AppState;
use axum::{extract::State, http::StatusCode, Json};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use std::env;
use tracing::warn;

const SCHEMA_VERSION: &str = "1.0";
const MAX_DASHBOARD_INFERENCES: i64 = 1000;
const MAX_DASHBOARD_RAW: i64 = 300;
const MAX_DASHBOARD_ALARMS: i64 = 100;
const MAX_MQTT_PAYLOAD_BYTES: usize = 4096;

#[derive(Debug)]
struct TopicInfo {
    tenant: String,
    device_id: String,
    kind: &'static str,
}

#[derive(Debug)]
struct CommonFields {
    tenant: String,
    device_id: String,
    msg_id: String,
    event_time: String,
    received_at: String,
    fw_version: String,
    mode: String,
    synthetic: bool,
    schema_version: String,
    ts_sync: bool,
    uptime_ms: i64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RegisterDeviceRequest {
    pub device_id: String,
    pub display_name: Option<String>,
}

pub(crate) async fn initialize_database(db: &SqlitePool) -> anyhow::Result<()> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS platform_messages (
            device_id TEXT NOT NULL,
            msg_id TEXT NOT NULL,
            topic TEXT NOT NULL,
            kind TEXT NOT NULL,
            received_at TEXT NOT NULL,
            synthetic INTEGER NOT NULL,
            PRIMARY KEY(device_id, msg_id)
        )",
        "CREATE INDEX IF NOT EXISTS idx_platform_messages_received ON platform_messages(received_at DESC)",
        "CREATE TABLE IF NOT EXISTS telemetry_inference (
            device_id TEXT NOT NULL,
            msg_id TEXT NOT NULL,
            tenant TEXT NOT NULL,
            event_time TEXT NOT NULL,
            received_at TEXT NOT NULL,
            schema_version TEXT NOT NULL,
            fw_version TEXT NOT NULL,
            mode TEXT NOT NULL,
            synthetic INTEGER NOT NULL,
            ts_sync INTEGER NOT NULL,
            uptime_ms INTEGER NOT NULL,
            model_id TEXT NULL,
            model_sha256 TEXT NULL,
            task TEXT NOT NULL,
            label TEXT NULL,
            label_idx INTEGER NULL,
            scores_json TEXT NULL,
            value_json TEXT NULL,
            value_unit TEXT NULL,
            latency_us INTEGER NULL,
            source_sample TEXT NULL,
            payload_json TEXT NOT NULL,
            PRIMARY KEY(device_id, msg_id)
        )",
        "CREATE INDEX IF NOT EXISTS idx_inference_device_time ON telemetry_inference(device_id, event_time DESC)",
        "CREATE INDEX IF NOT EXISTS idx_inference_mode_synthetic ON telemetry_inference(mode, synthetic, event_time DESC)",
        "CREATE TABLE IF NOT EXISTS telemetry_raw (
            device_id TEXT NOT NULL,
            msg_id TEXT NOT NULL,
            tenant TEXT NOT NULL,
            event_time TEXT NOT NULL,
            received_at TEXT NOT NULL,
            schema_version TEXT NOT NULL,
            fw_version TEXT NOT NULL,
            mode TEXT NOT NULL,
            synthetic INTEGER NOT NULL,
            ts_sync INTEGER NOT NULL,
            uptime_ms INTEGER NOT NULL,
            channels_json TEXT NOT NULL,
            adc_json TEXT NOT NULL,
            value_unit TEXT NOT NULL,
            resistances_json TEXT NOT NULL,
            temperature_c REAL NULL,
            humidity_rh REAL NULL,
            payload_json TEXT NOT NULL,
            PRIMARY KEY(device_id, msg_id)
        )",
        "CREATE INDEX IF NOT EXISTS idx_raw_device_time ON telemetry_raw(device_id, event_time DESC)",
        "CREATE TABLE IF NOT EXISTS telemetry_health (
            device_id TEXT NOT NULL,
            msg_id TEXT NOT NULL,
            tenant TEXT NOT NULL,
            event_time TEXT NOT NULL,
            received_at TEXT NOT NULL,
            schema_version TEXT NOT NULL,
            fw_version TEXT NOT NULL,
            mode TEXT NOT NULL,
            synthetic INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            PRIMARY KEY(device_id, msg_id)
        )",
        "CREATE INDEX IF NOT EXISTS idx_health_device_time ON telemetry_health(device_id, event_time DESC)",
        "CREATE TABLE IF NOT EXISTS device_presence (
            device_id TEXT PRIMARY KEY,
            tenant TEXT NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            last_telemetry_at TEXT NULL,
            firmware_version TEXT NULL,
            mode TEXT NULL,
            synthetic INTEGER NOT NULL DEFAULT 0
        )",
        "CREATE INDEX IF NOT EXISTS idx_presence_tenant_seen ON device_presence(tenant, last_seen_at DESC)",
        "CREATE TABLE IF NOT EXISTS device_registry (
            device_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            registered_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS device_state_events (
            device_id TEXT NOT NULL,
            msg_id TEXT NOT NULL,
            tenant TEXT NOT NULL,
            state TEXT NOT NULL,
            reason TEXT NULL,
            active_slot TEXT NULL,
            event_time TEXT NOT NULL,
            received_at TEXT NOT NULL,
            mode TEXT NOT NULL,
            synthetic INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            PRIMARY KEY(device_id, msg_id)
        )",
        "CREATE INDEX IF NOT EXISTS idx_device_state_latest ON device_state_events(device_id, event_time DESC)",
        "CREATE TABLE IF NOT EXISTS alarm_events (
            device_id TEXT NOT NULL,
            msg_id TEXT NOT NULL,
            tenant TEXT NOT NULL,
            kind TEXT NOT NULL,
            severity TEXT NOT NULL,
            trigger_value REAL NULL,
            threshold REAL NULL,
            message TEXT NOT NULL,
            active INTEGER NULL,
            event_time TEXT NOT NULL,
            received_at TEXT NOT NULL,
            mode TEXT NOT NULL,
            synthetic INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            PRIMARY KEY(device_id, msg_id)
        )",
        "CREATE INDEX IF NOT EXISTS idx_alarm_time ON alarm_events(event_time DESC)",
        "CREATE TABLE IF NOT EXISTS ingestion_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL CHECK(category IN ('accepted','rejected','duplicate')),
            topic TEXT NOT NULL,
            device_id TEXT NULL,
            reason TEXT NULL,
            synthetic INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )",
        "CREATE INDEX IF NOT EXISTS idx_ingestion_events_time ON ingestion_events(created_at DESC, category)",
        "CREATE TABLE IF NOT EXISTS dead_letters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            topic TEXT NOT NULL,
            device_id TEXT NULL,
            msg_id TEXT NULL,
            reason TEXT NOT NULL,
            schema_expected TEXT NOT NULL,
            received_at TEXT NOT NULL,
            payload_text TEXT NOT NULL
        )",
        "CREATE INDEX IF NOT EXISTS idx_dead_letters_time ON dead_letters(received_at DESC)",
    ] {
        sqlx::query(statement).execute(db).await?;
    }
    Ok(())
}

pub(crate) async fn ingest_mqtt_message(
    state: &AppState,
    topic: &str,
    bytes: &[u8],
) -> anyhow::Result<bool> {
    let received_at = Utc::now().to_rfc3339();
    if bytes.len() > MAX_MQTT_PAYLOAD_BYTES {
        write_rejection(state, topic, None, None, "terlalu_besar", &received_at, &String::from_utf8_lossy(&bytes[..MAX_MQTT_PAYLOAD_BYTES])).await?;
        return Ok(false);
    }
    let payload_text = String::from_utf8_lossy(bytes).into_owned();
    let parsed: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(_) => {
            write_rejection(state, topic, None, None, "json_tidak_sah", &received_at, &payload_text).await?;
            return Ok(false);
        }
    };

    let topic_info = match parse_topic(topic) {
        Ok(info) => info,
        Err(reason) => {
            let device = parsed.get("device_id").and_then(Value::as_str);
            let msg_id = parsed.get("msg_id").and_then(Value::as_str);
            write_rejection(state, topic, device, msg_id, reason, &received_at, &payload_text).await?;
            return Ok(false);
        }
    };
    let common = match validate_common(&topic_info, &parsed, &received_at) {
        Ok(fields) => fields,
        Err(reason) => {
            let device = parsed.get("device_id").and_then(Value::as_str);
            let msg_id = parsed.get("msg_id").and_then(Value::as_str);
            write_rejection(state, topic, device, msg_id, reason, &received_at, &payload_text).await?;
            return Ok(false);
        }
    };
    if let Err(reason) = validate_kind_payload(topic_info.kind, &parsed) {
        write_rejection(state, topic, Some(&common.device_id), Some(&common.msg_id), reason, &received_at, &payload_text).await?;
        return Ok(false);
    }

    let mut tx = state.db.begin().await?;
    let inserted = sqlx::query(
        "INSERT OR IGNORE INTO platform_messages
         (device_id, msg_id, topic, kind, received_at, synthetic) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&common.device_id)
    .bind(&common.msg_id)
    .bind(topic)
    .bind(topic_info.kind)
    .bind(&common.received_at)
    .bind(if common.synthetic { 1_i64 } else { 0_i64 })
    .execute(&mut *tx)
    .await?;

    if inserted.rows_affected() == 0 {
        sqlx::query(
            "INSERT INTO ingestion_events (category, topic, device_id, reason, synthetic, created_at)
             VALUES ('duplicate', ?, ?, 'msg_id_sudah_ada', ?, ?)",
        )
        .bind(topic)
        .bind(&common.device_id)
        .bind(if common.synthetic { 1_i64 } else { 0_i64 })
        .bind(&common.received_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(true);
    }

    let payload_json = serde_json::to_string(&parsed)?;
    match topic_info.kind {
        "inference" => store_inference(&mut tx, &topic_info, &common, &parsed, &payload_json).await?,
        "raw" => store_raw(&mut tx, &topic_info, &common, &parsed, &payload_json).await?,
        "health" => store_health(&mut tx, &topic_info, &common, &payload_json).await?,
        "online" => store_online_state(&mut tx, &topic_info, &common, &parsed, &payload_json).await?,
        "alarm" => store_alarm(&mut tx, &topic_info, &common, &parsed, &payload_json).await?,
        _ => unreachable!("parse_topic only returns supported kinds"),
    }

    sqlx::query(
        "INSERT INTO device_presence
         (device_id, tenant, first_seen_at, last_seen_at, last_telemetry_at, firmware_version, mode, synthetic)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(device_id) DO UPDATE SET
           tenant=excluded.tenant,
           last_seen_at=excluded.last_seen_at,
           last_telemetry_at=CASE WHEN ? THEN excluded.last_seen_at ELSE device_presence.last_telemetry_at END,
           firmware_version=COALESCE(excluded.firmware_version, device_presence.firmware_version),
           mode=excluded.mode,
           synthetic=excluded.synthetic",
    )
    .bind(&common.device_id)
    .bind(&common.tenant)
    .bind(&common.received_at)
    .bind(&common.received_at)
    .bind(if matches!(topic_info.kind, "inference" | "raw" | "health") { Some(common.received_at.as_str()) } else { None })
    .bind(if matches!(topic_info.kind, "inference" | "raw" | "health") { Some(common.fw_version.as_str()) } else { None })
    .bind(&common.mode)
    .bind(if common.synthetic { 1_i64 } else { 0_i64 })
    .bind(if matches!(topic_info.kind, "inference" | "raw" | "health") { 1_i64 } else { 0_i64 })
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO ingestion_events (category, topic, device_id, reason, synthetic, created_at)
         VALUES ('accepted', ?, ?, NULL, ?, ?)",
    )
    .bind(topic)
    .bind(&common.device_id)
    .bind(if common.synthetic { 1_i64 } else { 0_i64 })
    .bind(&common.received_at)
    .execute(&mut *tx)
    .await?;

    if state.cosmos.is_some() {
        let doc_id = format!("telemetry:{}:{}", common.device_id, common.msg_id);
        let document = json!({
            "id": doc_id,
            "document_type": format!("telemetry_{}", topic_info.kind),
            "device_id": common.device_id,
            "tenant": common.tenant,
            "topic": topic,
            "event_time": common.event_time,
            "received_at": common.received_at,
            "mode": common.mode,
            "synthetic": common.synthetic,
            "schema_version": common.schema_version,
            "payload": parsed
        });
        let document_json = serde_json::to_string(&document)?;
        sqlx::query(
            "INSERT INTO cosmos_outbox (id, document_json, created_at) VALUES (?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET document_json=excluded.document_json, created_at=excluded.created_at",
        )
        .bind(doc_id)
        .bind(document_json)
        .bind(&common.received_at)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(true)
}

fn parse_topic(topic: &str) -> Result<TopicInfo, &'static str> {
    let parts: Vec<&str> = topic.split('/').collect();
    if parts.len() != 5 || parts[0] != "iot5" {
        return Err("topik_tidak_dikenal");
    }
    let tenant = parts[1];
    let device_id = parts[2];
    if !valid_id(tenant) || !valid_id(device_id) {
        return Err("id_topik_tidak_sah");
    }
    let configured_tenant = env::var("MQTT_TENANT_ID").unwrap_or_default().trim().to_ascii_lowercase();
    if !configured_tenant.is_empty() && tenant != configured_tenant {
        return Err("tenant_tidak_cocok");
    }
    let kind = match (parts[3], parts[4]) {
        ("telemetry", "inference") => "inference",
        ("telemetry", "raw") => "raw",
        ("telemetry", "health") => "health",
        ("event", "alarm") => "alarm",
        ("state", "online") => "online",
        _ => return Err("topik_tidak_dikenal"),
    };
    Ok(TopicInfo { tenant: tenant.to_string(), device_id: device_id.to_string(), kind })
}

fn validate_common(
    topic: &TopicInfo,
    payload: &Value,
    received_at: &str,
) -> Result<CommonFields, &'static str> {
    if !payload.is_object() {
        return Err("payload_bukan_objek");
    }
    let schema_version = payload.get("schema_version").and_then(Value::as_str).ok_or("medan_hilang:schema_version")?;
    if schema_version != SCHEMA_VERSION {
        return Err("versi_tidak_dikenal");
    }
    let device_id = payload.get("device_id").and_then(Value::as_str).ok_or("medan_hilang:device_id")?;
    if device_id != topic.device_id {
        return Err("id_tidak_cocok");
    }
    let msg_id = payload.get("msg_id").and_then(Value::as_str).ok_or("medan_hilang:msg_id")?;
    if msg_id.is_empty() || msg_id.len() > 128 || !msg_id.chars().all(|c| c.is_ascii_alphanumeric() || "-_:./".contains(c)) {
        return Err("msg_id_tidak_sah");
    }
    let ts = payload.get("ts").and_then(Value::as_str).ok_or("medan_hilang:ts")?;
    let parsed_ts = DateTime::parse_from_rfc3339(ts).map_err(|_| "ts_bukan_rfc3339")?;
    let ts_sync = payload.get("ts_sync").and_then(Value::as_bool).ok_or("medan_hilang:ts_sync")?;
    let uptime_ms = payload.get("uptime_ms").and_then(Value::as_i64).ok_or("medan_hilang:uptime_ms")?;
    if uptime_ms < 0 { return Err("uptime_ms_negatif"); }
    let fw_version = payload.get("fw_version").and_then(Value::as_str).ok_or("medan_hilang:fw_version")?;
    if fw_version.is_empty() || fw_version.len() > 64 { return Err("fw_version_tidak_sah"); }
    let mode = payload.get("mode").and_then(Value::as_str).ok_or("medan_hilang:mode")?;
    if mode != "live" && mode != "replay" { return Err("mode_tidak_dikenal"); }
    let synthetic = payload.get("synthetic").and_then(Value::as_bool).ok_or("medan_hilang:synthetic")?;
    let event_time = if ts_sync { parsed_ts.with_timezone(&Utc).to_rfc3339() } else { received_at.to_string() };
    Ok(CommonFields {
        tenant: topic.tenant.clone(),
        device_id: device_id.to_string(),
        msg_id: msg_id.to_string(),
        event_time,
        received_at: received_at.to_string(),
        fw_version: fw_version.to_string(),
        mode: mode.to_string(),
        synthetic,
        schema_version: schema_version.to_string(),
        ts_sync,
        uptime_ms,
    })
}

fn validate_kind_payload(kind: &str, payload: &Value) -> Result<(), &'static str> {
    match kind {
        "inference" => {
            let model_id = payload.get("model_id").and_then(Value::as_str).ok_or("medan_hilang:model_id")?;
            if model_id.is_empty() || model_id.len() > 128 { return Err("tipe_salah:model_id"); }
            let model_hash = payload.get("model_sha256").and_then(Value::as_str).ok_or("medan_hilang:model_sha256")?;
            if model_hash.len() != 64 || !model_hash.chars().all(|c| c.is_ascii_hexdigit()) { return Err("tipe_salah:model_sha256"); }
            let task = payload.get("tugas").and_then(Value::as_str).ok_or("medan_hilang:tugas")?;
            if task != "klasifikasi" && task != "regresi" { return Err("tugas_tidak_dikenal"); }
            let label = payload.get("label").ok_or("medan_hilang:label")?;
            let label_idx = payload.get("label_idx").ok_or("medan_hilang:label_idx")?;
            let scores = payload.get("skor").ok_or("medan_hilang:skor")?;
            let value = payload.get("nilai").ok_or("medan_hilang:nilai")?;
            let unit = payload.get("nilai_satuan").ok_or("medan_hilang:nilai_satuan")?;
            match task {
                "klasifikasi" => {
                    if label.as_str().filter(|s| !s.is_empty()).is_none() || label_idx.as_i64().filter(|i| *i >= 0).is_none() { return Err("tipe_salah:label"); }
                    if !scores.is_null() && !scores.as_array().map(|a| a.iter().all(Value::is_number)).unwrap_or(false) { return Err("tipe_salah:skor"); }
                    if !value.is_null() || !unit.is_null() { return Err("tipe_salah:nilai_klasifikasi"); }
                }
                "regresi" => {
                    if !label.is_null() || !label_idx.is_null() || !scores.is_null() { return Err("tipe_salah:hasil_regresi"); }
                    let values = value.as_object().filter(|v| !v.is_empty()).ok_or("tipe_salah:nilai")?;
                    if !values.values().all(Value::is_number) { return Err("tipe_salah:nilai"); }
                    if unit.as_str().filter(|s| !s.is_empty()).is_none() { return Err("tipe_salah:nilai_satuan"); }
                }
                _ => unreachable!(),
            }
            let latency = payload.get("latensi_inferensi_us").ok_or("medan_hilang:latensi_inferensi_us")?;
            if latency.as_i64().filter(|x| *x >= 0).is_none() { return Err("tipe_salah:latensi_inferensi_us"); }
            if payload.get("sumber_cuplikan").and_then(Value::as_str).is_none() { return Err("medan_hilang:sumber_cuplikan"); }
        }
        "raw" => {
            let channels = payload.get("kanal").and_then(Value::as_array).ok_or("medan_hilang:kanal")?;
            let adc = payload.get("nilai_adc").and_then(Value::as_array).ok_or("medan_hilang:nilai_adc")?;
            let resistances = payload.get("resistansi_kohm").and_then(Value::as_array).ok_or("medan_hilang:resistansi_kohm")?;
            if payload.get("nilai_satuan").and_then(Value::as_str).is_none() { return Err("medan_hilang:nilai_satuan"); }
            if channels.is_empty() || channels.len() != adc.len() || channels.len() != resistances.len() { return Err("panjang_array_sensor_tidak_cocok"); }
            if !channels.iter().all(|v| v.as_str().filter(|s| !s.is_empty()).is_some()) || !adc.iter().all(|v| v.as_i64().is_some()) || !resistances.iter().all(Value::is_number) {
                return Err("tipe_array_sensor_tidak_sah");
            }
            for key in ["suhu_c", "kelembapan_rh"] {
                let v = payload.get(key).ok_or(if key == "suhu_c" { "medan_hilang:suhu_c" } else { "medan_hilang:kelembapan_rh" })?;
                if !v.is_null() && !v.is_number() { return Err(if key == "suhu_c" { "tipe_salah:suhu_c" } else { "tipe_salah:kelembapan_rh" }); }
            }
        }
        "alarm" => {
            let kind = payload.get("jenis").and_then(Value::as_str).ok_or("medan_hilang:jenis")?;
            if kind.is_empty() || kind.len() > 64 { return Err("tipe_salah:jenis"); }
            let severity = payload.get("tingkat").and_then(Value::as_str).ok_or("medan_hilang:tingkat")?;
            if !["info", "peringatan", "kritis"].contains(&severity) { return Err("tingkat_alarm_tidak_sah"); }
            let message = payload.get("pesan").and_then(Value::as_str).ok_or("medan_hilang:pesan")?;
            if message.len() > 256 || message.chars().any(char::is_control) { return Err("pesan_alarm_tidak_sah"); }
            for key in ["nilai_pemicu", "ambang"] {
                let v = payload.get(key).ok_or(if key == "nilai_pemicu" { "medan_hilang:nilai_pemicu" } else { "medan_hilang:ambang" })?;
                if !v.is_null() && !v.is_number() { return Err("tipe_salah:nilai_alarm"); }
            }
            if let Some(active) = payload.get("aktif") { if !active.is_null() && !active.is_boolean() { return Err("tipe_salah:aktif"); } }
        }
        "online" => {
            let status = payload.get("status").and_then(Value::as_str).ok_or("medan_hilang:status")?;
            if status != "online" && status != "offline" { return Err("status_online_tidak_sah"); }
            let reason = payload.get("alasan").ok_or("medan_hilang:alasan")?;
            if reason.as_str().is_none() { return Err("tipe_salah:alasan"); }
            let slot = payload.get("slot_aktif").ok_or("medan_hilang:slot_aktif")?;
            if !slot.is_null() && !["A", "B"].contains(&slot.as_str().unwrap_or("")) { return Err("tipe_salah:slot_aktif"); }
        }
        "health" => {
            for (key, integer) in [("heap_bebas_byte", true), ("rssi_dbm", true), ("reconnect_count", true), ("publish_gagal_count", true)] {
                let v = payload.get(key).ok_or(match key { "heap_bebas_byte"=>"medan_hilang:heap_bebas_byte","rssi_dbm"=>"medan_hilang:rssi_dbm","reconnect_count"=>"medan_hilang:reconnect_count",_=>"medan_hilang:publish_gagal_count"})?;
                if !v.is_number() || (integer && v.as_i64().is_none()) { return Err("tipe_salah:telemetry_health"); }
            }
            for key in ["reset_reason", "slot_aktif"] {
                if payload.get(key).and_then(Value::as_str).is_none() { return Err(if key == "reset_reason" { "medan_hilang:reset_reason" } else { "medan_hilang:slot_aktif" }); }
            }
        }
        _ => return Err("topik_tidak_dikenal"),
    }
    Ok(())
}

async fn store_inference(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    _topic: &TopicInfo,
    common: &CommonFields,
    payload: &Value,
    payload_json: &str,
) -> Result<(), sqlx::Error> {
    let task = payload.get("tugas").and_then(Value::as_str).unwrap_or("");
    if task != "klasifikasi" && task != "regresi" {
        return Err(sqlx::Error::Protocol("tugas_harus_klasifikasi_atau_regresi".into()));
    }
    if task == "klasifikasi" && payload.get("label").and_then(Value::as_str).is_none() {
        return Err(sqlx::Error::Protocol("medan_hilang:label".into()));
    }
    if task == "regresi" && !payload.get("nilai").map(Value::is_object).unwrap_or(false) {
        return Err(sqlx::Error::Protocol("regresi_memerlukan_nilai_objek".into()));
    }
    if let Some(scores) = payload.get("skor") {
        if !scores.is_null() && !scores.as_array().map(|a| a.iter().all(Value::is_number)).unwrap_or(false) {
            return Err(sqlx::Error::Protocol("skor_harus_array_angka_atau_null".into()));
        }
    }
    let label = payload.get("label").and_then(Value::as_str);
    let label_idx = payload.get("label_idx").and_then(Value::as_i64);
    let scores_json = payload.get("skor").map(serde_json::to_string).transpose().map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    let value_json = payload.get("nilai").map(serde_json::to_string).transpose().map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    let value_unit = payload.get("nilai_satuan").and_then(Value::as_str);
    let latency = payload.get("latensi_inferensi_us").and_then(Value::as_i64);
    let model_id = payload.get("model_id").and_then(Value::as_str);
    let model_sha = payload.get("model_sha256").and_then(Value::as_str);
    let source_sample = payload.get("sumber_cuplikan").and_then(Value::as_str);

    sqlx::query(
        "INSERT INTO telemetry_inference
         (device_id,msg_id,tenant,event_time,received_at,schema_version,fw_version,mode,synthetic,ts_sync,uptime_ms,
          model_id,model_sha256,task,label,label_idx,scores_json,value_json,value_unit,latency_us,source_sample,payload_json)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&common.device_id).bind(&common.msg_id).bind(&common.tenant).bind(&common.event_time)
    .bind(&common.received_at).bind(&common.schema_version).bind(&common.fw_version).bind(&common.mode)
    .bind(if common.synthetic { 1_i64 } else { 0_i64 }).bind(if common.ts_sync { 1_i64 } else { 0_i64 })
    .bind(common.uptime_ms).bind(model_id).bind(model_sha).bind(task).bind(label).bind(label_idx)
    .bind(scores_json).bind(value_json).bind(value_unit).bind(latency).bind(source_sample).bind(payload_json)
    .execute(&mut **tx).await?;
    Ok(())
}

async fn store_raw(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    _topic: &TopicInfo,
    common: &CommonFields,
    payload: &Value,
    payload_json: &str,
) -> Result<(), sqlx::Error> {
    let channels = payload.get("kanal").and_then(Value::as_array).ok_or_else(|| sqlx::Error::Protocol("medan_hilang:kanal".into()))?;
    let adc = payload.get("nilai_adc").and_then(Value::as_array).ok_or_else(|| sqlx::Error::Protocol("medan_hilang:nilai_adc".into()))?;
    let resistances = payload.get("resistansi_kohm").and_then(Value::as_array).ok_or_else(|| sqlx::Error::Protocol("medan_hilang:resistansi_kohm".into()))?;
    let unit = payload.get("nilai_satuan").and_then(Value::as_str).ok_or_else(|| sqlx::Error::Protocol("medan_hilang:nilai_satuan".into()))?;
    if channels.is_empty() || channels.len() != adc.len() || channels.len() != resistances.len() {
        return Err(sqlx::Error::Protocol("panjang_array_sensor_tidak_cocok".into()));
    }
    if !channels.iter().all(Value::is_string) || !adc.iter().all(Value::is_number) || !resistances.iter().all(Value::is_number) {
        return Err(sqlx::Error::Protocol("tipe_array_sensor_tidak_sah".into()));
    }
    let channels_json = serde_json::to_string(channels).map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    let adc_json = serde_json::to_string(adc).map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    let resistance_json = serde_json::to_string(resistances).map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    let temp = number(payload.get("suhu_c"));
    let humidity = number(payload.get("kelembapan_rh"));
    sqlx::query(
        "INSERT INTO telemetry_raw
         (device_id,msg_id,tenant,event_time,received_at,schema_version,fw_version,mode,synthetic,ts_sync,uptime_ms,
          channels_json,adc_json,value_unit,resistances_json,temperature_c,humidity_rh,payload_json)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&common.device_id).bind(&common.msg_id).bind(&common.tenant).bind(&common.event_time)
    .bind(&common.received_at).bind(&common.schema_version).bind(&common.fw_version).bind(&common.mode)
    .bind(if common.synthetic { 1_i64 } else { 0_i64 }).bind(if common.ts_sync { 1_i64 } else { 0_i64 })
    .bind(common.uptime_ms).bind(channels_json).bind(adc_json).bind(unit).bind(resistance_json)
    .bind(temp).bind(humidity).bind(payload_json).execute(&mut **tx).await?;
    Ok(())
}

async fn store_health(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    _topic: &TopicInfo,
    common: &CommonFields,
    payload_json: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO telemetry_health (device_id,msg_id,tenant,event_time,received_at,schema_version,fw_version,mode,synthetic,payload_json)
         VALUES (?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&common.device_id).bind(&common.msg_id).bind(&common.tenant).bind(&common.event_time)
    .bind(&common.received_at).bind(&common.schema_version).bind(&common.fw_version).bind(&common.mode)
    .bind(if common.synthetic { 1_i64 } else { 0_i64 }).bind(payload_json)
    .execute(&mut **tx).await?;
    Ok(())
}

async fn store_online_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    _topic: &TopicInfo,
    common: &CommonFields,
    payload: &Value,
    payload_json: &str,
) -> Result<(), sqlx::Error> {
    let status = payload.get("status").and_then(Value::as_str).ok_or_else(|| sqlx::Error::Protocol("medan_hilang:status".into()))?;
    if status != "online" && status != "offline" {
        return Err(sqlx::Error::Protocol("status_online_tidak_sah".into()));
    }
    let reason = payload.get("alasan").and_then(Value::as_str);
    let slot = payload.get("slot_aktif").and_then(Value::as_str);
    sqlx::query(
        "INSERT INTO device_state_events (device_id,msg_id,tenant,state,reason,active_slot,event_time,received_at,mode,synthetic,payload_json)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&common.device_id).bind(&common.msg_id).bind(&common.tenant).bind(status).bind(reason).bind(slot)
    .bind(&common.event_time).bind(&common.received_at).bind(&common.mode)
    .bind(if common.synthetic { 1_i64 } else { 0_i64 }).bind(payload_json)
    .execute(&mut **tx).await?;
    Ok(())
}

async fn store_alarm(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    _topic: &TopicInfo,
    common: &CommonFields,
    payload: &Value,
    payload_json: &str,
) -> Result<(), sqlx::Error> {
    let kind = payload.get("jenis").and_then(Value::as_str).ok_or_else(|| sqlx::Error::Protocol("medan_hilang:jenis".into()))?;
    let severity = payload.get("tingkat").and_then(Value::as_str).ok_or_else(|| sqlx::Error::Protocol("medan_hilang:tingkat".into()))?;
    if !["info", "peringatan", "kritis"].contains(&severity) {
        return Err(sqlx::Error::Protocol("tingkat_alarm_tidak_sah".into()));
    }
    let message = payload.get("pesan").and_then(Value::as_str).ok_or_else(|| sqlx::Error::Protocol("medan_hilang:pesan".into()))?;
    if message.len() > 256 { return Err(sqlx::Error::Protocol("pesan_alarm_terlalu_panjang".into())); }
    let active = payload.get("aktif").and_then(Value::as_bool).map(|v| if v { 1_i64 } else { 0_i64 });
    sqlx::query(
        "INSERT INTO alarm_events
         (device_id,msg_id,tenant,kind,severity,trigger_value,threshold,message,active,event_time,received_at,mode,synthetic,payload_json)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&common.device_id).bind(&common.msg_id).bind(&common.tenant).bind(kind).bind(severity)
    .bind(number(payload.get("nilai_pemicu"))).bind(number(payload.get("ambang"))).bind(message).bind(active)
    .bind(&common.event_time).bind(&common.received_at).bind(&common.mode)
    .bind(if common.synthetic { 1_i64 } else { 0_i64 }).bind(payload_json)
    .execute(&mut **tx).await?;
    Ok(())
}

fn number(value: Option<&Value>) -> Option<f64> {
    value.and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok())))
}

async fn write_rejection(
    state: &AppState,
    topic: &str,
    device_id: Option<&str>,
    msg_id: Option<&str>,
    reason: &str,
    received_at: &str,
    payload_text: &str,
) -> anyhow::Result<()> {
    let limited = payload_text.chars().take(65536).collect::<String>();
    let synthetic = serde_json::from_str::<Value>(payload_text).ok()
        .and_then(|v| v.get("synthetic").and_then(Value::as_bool)).unwrap_or(false);
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO dead_letters (topic,device_id,msg_id,reason,schema_expected,received_at,payload_text)
         VALUES (?,?,?,?,?,?,?)",
    )
    .bind(topic).bind(device_id).bind(msg_id).bind(reason).bind(SCHEMA_VERSION).bind(received_at).bind(limited)
    .execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO ingestion_events (category,topic,device_id,reason,synthetic,created_at)
         VALUES ('rejected',?,?,?,?,?)",
    )
    .bind(topic).bind(device_id).bind(reason).bind(if synthetic { 1_i64 } else { 0_i64 }).bind(received_at)
    .execute(&mut *tx).await?;
    tx.commit().await?;
    warn!("MQTT payload ditolak dan masuk dead-letter: topic={topic}, reason={reason}");
    Ok(())
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s == s.to_ascii_lowercase()
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub(crate) async fn register_device(
    State(state): State<AppState>,
    Json(input): Json<RegisterDeviceRequest>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let device_id = input.device_id.trim();
    if !valid_id(device_id) {
        return Err((StatusCode::BAD_REQUEST, "device_id harus huruf kecil, angka, underscore, atau hyphen".into()));
    }
    let display_name = input.display_name.as_deref().unwrap_or(device_id).trim();
    if display_name.is_empty() || display_name.len() > 80 || display_name.chars().any(char::is_control) {
        return Err((StatusCode::BAD_REQUEST, "display_name harus 1–80 karakter tanpa karakter kontrol".into()));
    }
    let registered_at = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO device_registry (device_id,display_name,registered_at) VALUES (?,?,?)
         ON CONFLICT(device_id) DO UPDATE SET display_name=excluded.display_name",
    )
    .bind(device_id).bind(display_name).bind(&registered_at)
    .execute(&state.db).await.map_err(db_error)?;
    Ok(Json(json!({"ok":true,"device_id":device_id,"display_name":display_name})))
}

/// Machine-readable MQTT payload contract for device teams.
pub(crate) async fn ingest_schema() -> Json<Value> {
    let common = json!({
        "type": "object",
        "required": [
            "schema_version", "device_id", "msg_id", "ts", "ts_sync",
            "uptime_ms", "fw_version", "mode", "synthetic"
        ],
        "properties": {
            "schema_version": {"const": SCHEMA_VERSION},
            "device_id": {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[a-z0-9_-]+$"},
            "msg_id": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9_:./-]+$"},
            "ts": {"type": "string", "format": "date-time", "description": "Wajib berupa timestamp RFC3339, termasuk saat ts_sync=false; null tidak diterima."},
            "ts_sync": {"type": "boolean"},
            "uptime_ms": {"type": "integer", "minimum": 0},
            "fw_version": {"type": "string", "minLength": 1, "maxLength": 64},
            "mode": {"enum": ["live", "replay"]},
            "synthetic": {"type": "boolean"}
        }
    });
    let combine = |specific: Value| json!({"allOf": [common.clone(), specific]});

    let inference_classification = combine(json!({
        "type": "object",
        "required": ["model_id", "model_sha256", "tugas", "label", "label_idx", "skor", "nilai", "nilai_satuan", "latensi_inferensi_us", "sumber_cuplikan"],
        "properties": {
            "model_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "model_sha256": {"type": "string", "pattern": "^[A-Fa-f0-9]{64}$"},
            "tugas": {"const": "klasifikasi"},
            "label": {"type": "string", "minLength": 1},
            "label_idx": {"type": "integer", "minimum": 0},
            "skor": {"oneOf": [{"type": "array", "items": {"type": "number"}}, {"type": "null"}]},
            "nilai": {"type": "null"},
            "nilai_satuan": {"type": "null"},
            "latensi_inferensi_us": {"type": "integer", "minimum": 0},
            "sumber_cuplikan": {"type": "string"}
        }
    }));
    let inference_regression = combine(json!({
        "type": "object",
        "required": ["model_id", "model_sha256", "tugas", "label", "label_idx", "skor", "nilai", "nilai_satuan", "latensi_inferensi_us", "sumber_cuplikan"],
        "properties": {
            "model_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "model_sha256": {"type": "string", "pattern": "^[A-Fa-f0-9]{64}$"},
            "tugas": {"const": "regresi"},
            "label": {"type": "null"},
            "label_idx": {"type": "null"},
            "skor": {"type": "null"},
            "nilai": {"type": "object", "minProperties": 1, "additionalProperties": {"type": "number"}},
            "nilai_satuan": {"type": "string", "minLength": 1},
            "latensi_inferensi_us": {"type": "integer", "minimum": 0},
            "sumber_cuplikan": {"type": "string"}
        }
    }));

    let topics = json!({
        "telemetry/inference": {
            "topic": "iot5/{tenant}/{device_id}/telemetry/inference",
            "payload": {"oneOf": [inference_classification, inference_regression]}
        },
        "telemetry/raw": {
            "topic": "iot5/{tenant}/{device_id}/telemetry/raw",
            "payload": combine(json!({
                "type": "object",
                "required": ["kanal", "nilai_adc", "resistansi_kohm", "nilai_satuan", "suhu_c", "kelembapan_rh"],
                "properties": {
                    "kanal": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                    "nilai_adc": {"type": "array", "minItems": 1, "items": {"type": "integer"}},
                    "resistansi_kohm": {"type": "array", "minItems": 1, "items": {"type": "number"}},
                    "nilai_satuan": {"type": "string"},
                    "suhu_c": {"type": ["number", "null"]},
                    "kelembapan_rh": {"type": ["number", "null"]}
                },
                "description": "Panjang kanal, nilai_adc, dan resistansi_kohm harus sama."
            }))
        },
        "telemetry/health": {
            "topic": "iot5/{tenant}/{device_id}/telemetry/health",
            "payload": combine(json!({
                "type": "object",
                "required": ["heap_bebas_byte", "rssi_dbm", "reconnect_count", "publish_gagal_count", "reset_reason", "slot_aktif"],
                "properties": {
                    "heap_bebas_byte": {"type": "integer"},
                    "rssi_dbm": {"type": "integer"},
                    "reconnect_count": {"type": "integer"},
                    "publish_gagal_count": {"type": "integer"},
                    "reset_reason": {"type": "string"},
                    "slot_aktif": {"type": "string"}
                }
            }))
        },
        "event/alarm": {
            "topic": "iot5/{tenant}/{device_id}/event/alarm",
            "payload": combine(json!({
                "type": "object",
                "required": ["jenis", "tingkat", "pesan", "nilai_pemicu", "ambang"],
                "properties": {
                    "jenis": {"type": "string", "minLength": 1, "maxLength": 64},
                    "tingkat": {"enum": ["info", "peringatan", "kritis"]},
                    "pesan": {"type": "string", "maxLength": 256},
                    "nilai_pemicu": {"type": ["number", "null"]},
                    "ambang": {"type": ["number", "null"]},
                    "aktif": {"type": ["boolean", "null"]}
                }
            }))
        },
        "state/online": {
            "topic": "iot5/{tenant}/{device_id}/state/online",
            "payload": combine(json!({
                "type": "object",
                "required": ["status", "alasan", "slot_aktif"],
                "properties": {
                    "status": {"enum": ["online", "offline"]},
                    "alasan": {"type": "string"},
                    "slot_aktif": {"enum": ["A", "B", null]}
                }
            }))
        }
    });

    Json(json!({
        "schema_format": "JSON Schema Draft 2020-12 fragments keyed by MQTT topic suffix",
        "title": "FlowLab MQTT Ingestion Contract",
        "schema_version": SCHEMA_VERSION,
        "max_payload_bytes": MAX_MQTT_PAYLOAD_BYTES,
        "tenant": {
            "source": "MQTT_TENANT_ID",
            "configured_example": env::var("MQTT_TENANT_ID").unwrap_or_default(),
            "topic_rule": "tenant pada topic harus sama dengan tenant backend"
        },
        "device_id_rule": "device_id pada payload harus sama persis dengan device_id pada topic; hanya huruf kecil, angka, '-' dan '_' (maksimum 64 karakter).",
        "timestamp_rule": {
            "ts": "Wajib string RFC3339; null ditolak.",
            "ts_sync_true": "event_time diambil dari ts.",
            "ts_sync_false": "ts tetap wajib valid, tetapi event_time menggunakan waktu penerimaan backend."
        },
        "common_payload_schema": common,
        "topics": topics
    }))
}

pub(crate) async fn dashboard(
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let timeout_sec = env::var("DEVICE_LOST_AFTER_SEC").ok().and_then(|s| s.parse::<i64>().ok()).filter(|n| *n > 0).unwrap_or(180);
    let cutoff = (Utc::now() - ChronoDuration::seconds(3600)).to_rfc3339();
    let counts = sqlx::query(
        "SELECT category, synthetic, COUNT(*) AS n FROM ingestion_events WHERE created_at >= ? GROUP BY category, synthetic",
    )
    .bind(&cutoff).fetch_all(&state.db).await.map_err(db_error)?;
    let mut ingestion = json!({
        "window_seconds": 3600,
        "live": {"accepted":0,"rejected":0,"duplicate":0},
        "synthetic": {"accepted":0,"rejected":0,"duplicate":0}
    });
    for row in counts {
        let category: String = row.try_get("category").map_err(db_error)?;
        let synthetic: i64 = row.try_get("synthetic").map_err(db_error)?;
        let n: i64 = row.try_get("n").map_err(db_error)?;
        let group = if synthetic == 1 { "synthetic" } else { "live" };
        if let Some(object) = ingestion.get_mut(group).and_then(Value::as_object_mut) {
            object.insert(category, json!(n));
        }
    }
    for group in ["live", "synthetic"] {
        let accepted = ingestion[group]["accepted"].as_i64().unwrap_or(0);
        let rejected = ingestion[group]["rejected"].as_i64().unwrap_or(0);
        let duplicate = ingestion[group]["duplicate"].as_i64().unwrap_or(0);
        ingestion[group]["accepted_per_min"] = json!(accepted as f64 / 60.0);
        ingestion[group]["rejected_per_min"] = json!(rejected as f64 / 60.0);
        ingestion[group]["duplicate_per_min"] = json!(duplicate as f64 / 60.0);
    }

    let inference_summary = sqlx::query(
        "SELECT SUM(CASE WHEN synthetic=0 THEN 1 ELSE 0 END) AS live_count,
                SUM(CASE WHEN synthetic=1 THEN 1 ELSE 0 END) AS synthetic_count,
                AVG(CASE WHEN synthetic=0 THEN latency_us END) AS mean_latency_us
         FROM telemetry_inference",
    ).fetch_one(&state.db).await.map_err(db_error)?;

    let inference_rows = sqlx::query(
        "SELECT device_id,msg_id,event_time,received_at,fw_version,mode,synthetic,model_id,model_sha256,task,label,label_idx,
                scores_json,value_json,value_unit,latency_us,source_sample
         FROM telemetry_inference ORDER BY event_time DESC LIMIT ?",
    ).bind(MAX_DASHBOARD_INFERENCES).fetch_all(&state.db).await.map_err(db_error)?;
    let mut inferences = Vec::with_capacity(inference_rows.len());
    for r in inference_rows {
        let scores_text: Option<String> = r.try_get("scores_json").map_err(db_error)?;
        let value_text: Option<String> = r.try_get("value_json").map_err(db_error)?;
        inferences.push(json!({
            "device_id": r.try_get::<String,_>("device_id").map_err(db_error)?,
            "msg_id": r.try_get::<String,_>("msg_id").map_err(db_error)?,
            "timestamp": r.try_get::<String,_>("event_time").map_err(db_error)?,
            "received_at": r.try_get::<String,_>("received_at").map_err(db_error)?,
            "fw_version": r.try_get::<String,_>("fw_version").map_err(db_error)?,
            "mode": r.try_get::<String,_>("mode").map_err(db_error)?,
            "synthetic": r.try_get::<i64,_>("synthetic").map_err(db_error)? == 1,
            "model_id": r.try_get::<Option<String>,_>("model_id").map_err(db_error)?,
            "model_sha256": r.try_get::<Option<String>,_>("model_sha256").map_err(db_error)?,
            "task": r.try_get::<String,_>("task").map_err(db_error)?,
            "label": r.try_get::<Option<String>,_>("label").map_err(db_error)?,
            "label_idx": r.try_get::<Option<i64>,_>("label_idx").map_err(db_error)?,
            "scores": scores_text.and_then(|s| serde_json::from_str::<Value>(&s).ok()),
            "value": value_text.and_then(|s| serde_json::from_str::<Value>(&s).ok()),
            "value_unit": r.try_get::<Option<String>,_>("value_unit").map_err(db_error)?,
            "latency_us": r.try_get::<Option<i64>,_>("latency_us").map_err(db_error)?,
            "source_sample": r.try_get::<Option<String>,_>("source_sample").map_err(db_error)?
        }));
    }

    let raw_rows = sqlx::query(
        "SELECT device_id,msg_id,event_time,received_at,fw_version,mode,synthetic,channels_json,adc_json,value_unit,resistances_json,temperature_c,humidity_rh
         FROM telemetry_raw ORDER BY event_time DESC LIMIT ?",
    ).bind(MAX_DASHBOARD_RAW).fetch_all(&state.db).await.map_err(db_error)?;
    let mut raw = Vec::with_capacity(raw_rows.len());
    for r in raw_rows {
        let channels: String = r.try_get("channels_json").map_err(db_error)?;
        let adc: String = r.try_get("adc_json").map_err(db_error)?;
        let resistances: String = r.try_get("resistances_json").map_err(db_error)?;
        raw.push(json!({
            "device_id": r.try_get::<String,_>("device_id").map_err(db_error)?,
            "msg_id": r.try_get::<String,_>("msg_id").map_err(db_error)?,
            "timestamp": r.try_get::<String,_>("event_time").map_err(db_error)?,
            "received_at": r.try_get::<String,_>("received_at").map_err(db_error)?,
            "fw_version": r.try_get::<String,_>("fw_version").map_err(db_error)?,
            "mode": r.try_get::<String,_>("mode").map_err(db_error)?,
            "synthetic": r.try_get::<i64,_>("synthetic").map_err(db_error)? == 1,
            "channels": serde_json::from_str::<Value>(&channels).unwrap_or(Value::Null),
            "nilai_adc": serde_json::from_str::<Value>(&adc).unwrap_or(Value::Null),
            "nilai_satuan": r.try_get::<String,_>("value_unit").map_err(db_error)?,
            "resistansi_kohm": serde_json::from_str::<Value>(&resistances).unwrap_or(Value::Null),
            "suhu_c": r.try_get::<Option<f64>,_>("temperature_c").map_err(db_error)?,
            "kelembapan_rh": r.try_get::<Option<f64>,_>("humidity_rh").map_err(db_error)?
        }));
    }

    let ids = sqlx::query(
        "SELECT device_id FROM device_registry UNION SELECT device_id FROM device_presence UNION SELECT device_id FROM device_state_events",
    ).fetch_all(&state.db).await.map_err(db_error)?;
    let mut devices = Vec::with_capacity(ids.len());
    for id_row in ids {
        let device_id: String = id_row.try_get("device_id").map_err(db_error)?;
        let registry = sqlx::query("SELECT display_name,registered_at FROM device_registry WHERE device_id=?")
            .bind(&device_id).fetch_optional(&state.db).await.map_err(db_error)?;
        let presence = sqlx::query("SELECT tenant,last_seen_at,last_telemetry_at,firmware_version,mode,synthetic FROM device_presence WHERE device_id=?")
            .bind(&device_id).fetch_optional(&state.db).await.map_err(db_error)?;
        let state_row = sqlx::query("SELECT state,reason,active_slot,event_time,received_at FROM device_state_events WHERE device_id=? ORDER BY event_time DESC LIMIT 1")
            .bind(&device_id).fetch_optional(&state.db).await.map_err(db_error)?;
        let health_row = sqlx::query("SELECT payload_json,event_time FROM telemetry_health WHERE device_id=? ORDER BY event_time DESC LIMIT 1")
            .bind(&device_id).fetch_optional(&state.db).await.map_err(db_error)?;
        let display_name = registry.as_ref().and_then(|r| r.try_get::<String,_>("display_name").ok());
        let registered_at = registry.as_ref().and_then(|r| r.try_get::<String,_>("registered_at").ok());
        let tenant = presence.as_ref().and_then(|r| r.try_get::<String,_>("tenant").ok()).unwrap_or_else(|| env::var("MQTT_TENANT_ID").unwrap_or_default());
        let last_seen = presence.as_ref().and_then(|r| r.try_get::<String,_>("last_seen_at").ok());
        let last_telemetry = presence.as_ref().and_then(|r| r.try_get::<Option<String>,_>("last_telemetry_at").ok().flatten());
        let firmware = presence.as_ref().and_then(|r| r.try_get::<Option<String>,_>("firmware_version").ok().flatten());
        let mode = presence.as_ref().and_then(|r| r.try_get::<Option<String>,_>("mode").ok().flatten());
        let synthetic = presence.as_ref().and_then(|r| r.try_get::<i64,_>("synthetic").ok()).unwrap_or(0)==1;
        let state_name = state_row.as_ref().and_then(|r| r.try_get::<String,_>("state").ok());
        let state_reason = state_row.as_ref().and_then(|r| r.try_get::<Option<String>,_>("reason").ok().flatten());
        let active_slot = state_row.as_ref().and_then(|r| r.try_get::<Option<String>,_>("active_slot").ok().flatten());
        let state_time = state_row.as_ref().and_then(|r| r.try_get::<String,_>("event_time").ok());
        let health_payload = health_row.as_ref().and_then(|r| r.try_get::<String,_>("payload_json").ok()).and_then(|s| serde_json::from_str::<Value>(&s).ok());
        let age_seconds = last_seen.as_deref().and_then(|s| DateTime::parse_from_rfc3339(s).ok()).map(|d| (Utc::now()-d.with_timezone(&Utc)).num_seconds().max(0));
        let status_reason = state_reason.as_deref().unwrap_or("");
        let status = match state_name.as_deref() {
            Some("offline") if status_reason == "shutdown" && age_seconds.map(|a| a <= timeout_sec).unwrap_or(true) => "offline_notified",
            Some("offline") if status_reason == "will" => "lost_contact",
            Some("offline") if age_seconds.map(|a| a > timeout_sec).unwrap_or(false) => "lost_contact",
            Some("offline") => "offline_notified",
            Some("online") if age_seconds.map(|a| a <= timeout_sec).unwrap_or(false) => "online",
            _ if age_seconds.map(|a| a > timeout_sec).unwrap_or(false) => "lost_contact",
            _ if age_seconds.is_some() => "online",
            _ => "unknown",
        };
        devices.push(json!({
            "device_id":device_id,"display_name":display_name,"registered":registry.is_some(),"registered_at":registered_at,
            "tenant":tenant,"status":status,"state_reason":state_reason,"state_time":state_time,
            "last_seen_at":last_seen,"last_telemetry_at":last_telemetry,"last_seen_age_seconds":age_seconds,
            "firmware_version":firmware,"mode":mode,"synthetic":synthetic,"active_slot":active_slot,"health":health_payload
        }));
    }

    let alarm_rows = sqlx::query(
        "SELECT device_id,msg_id,kind,severity,trigger_value,threshold,message,active,event_time,mode,synthetic
         FROM alarm_events ORDER BY event_time DESC LIMIT ?",
    ).bind(MAX_DASHBOARD_ALARMS).fetch_all(&state.db).await.map_err(db_error)?;
    let mut alarms = Vec::with_capacity(alarm_rows.len());
    for r in alarm_rows {
        alarms.push(json!({
            "device_id":r.try_get::<String,_>("device_id").map_err(db_error)?,
            "msg_id":r.try_get::<String,_>("msg_id").map_err(db_error)?,
            "kind":r.try_get::<String,_>("kind").map_err(db_error)?,
            "severity":r.try_get::<String,_>("severity").map_err(db_error)?,
            "trigger_value":r.try_get::<Option<f64>,_>("trigger_value").map_err(db_error)?,
            "threshold":r.try_get::<Option<f64>,_>("threshold").map_err(db_error)?,
            "message":r.try_get::<String,_>("message").map_err(db_error)?,
            "active":r.try_get::<Option<i64>,_>("active").map_err(db_error)?.map(|v|v==1),
            "timestamp":r.try_get::<String,_>("event_time").map_err(db_error)?,
            "mode":r.try_get::<String,_>("mode").map_err(db_error)?,
            "synthetic":r.try_get::<i64,_>("synthetic").map_err(db_error)?==1
        }));
    }

    let dead_letter_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dead_letters WHERE received_at >= ?")
        .bind(&cutoff).fetch_one(&state.db).await.map_err(db_error)?;
    let live_count: i64 = inference_summary.try_get::<Option<i64>,_>("live_count").map_err(db_error)?.unwrap_or(0);
    let synthetic_count: i64 = inference_summary.try_get::<Option<i64>,_>("synthetic_count").map_err(db_error)?.unwrap_or(0);
    let mean_latency: Option<f64> = inference_summary.try_get("mean_latency_us").map_err(db_error)?;

    Ok(Json(json!({
        "tenant_id":env::var("MQTT_TENANT_ID").unwrap_or_default().trim().to_ascii_lowercase(),
        "device_timeout_seconds":timeout_sec,
        "mqtt_connected":state.mqtt_connected.load(std::sync::atomic::Ordering::Relaxed),
        "cosmos_configured":state.cosmos.is_some(),
        "cosmos_connected":state.cosmos_connected.load(std::sync::atomic::Ordering::Relaxed),
        "cosmos_pending":sqlx::query_scalar::<_,i64>("SELECT COUNT(*) FROM cosmos_outbox").fetch_one(&state.db).await.map_err(db_error)?,
        "summary":{"inference_live":live_count,"inference_synthetic":synthetic_count,"mean_latency_us_live":mean_latency},
        "ingestion":ingestion,
        "dead_letter_last_hour":dead_letter_count,
        "devices":devices,
        "inferences":inferences,
        "raw":raw,
        "alarms":alarms
    })))
}

fn db_error(error: sqlx::Error) -> (StatusCode,String) {
    tracing::error!("platform database error: {error}");
    (StatusCode::INTERNAL_SERVER_ERROR,"kesalahan database platform".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_contract_topics() {
        assert_eq!(parse_topic("iot5/kelompok_16/kel16_ac/telemetry/inference").unwrap().kind,"inference");
        assert_eq!(parse_topic("iot5/kelompok_16/kel16_ac/state/online").unwrap().kind,"online");
        assert!(parse_topic("legacy/esp32/prediction").is_err());
    }

    #[test]
    fn validates_identifier_format() {
        assert!(valid_id("kelompok_16"));
        assert!(valid_id("kel16_ac"));
        assert!(!valid_id("kel16_AC"));
        assert!(!valid_id("bad/id"));
    }

    #[test]
    fn accepts_contract_classification_and_rejects_bad_raw_lengths() {
        let valid_inference = json!({
            "model_id":"P1-v1", "model_sha256":"a".repeat(64), "tugas":"klasifikasi",
            "label":"etanol", "label_idx":0, "skor":[0.8,0.2], "nilai":null,
            "nilai_satuan":null, "latensi_inferensi_us":1200, "sumber_cuplikan":"D1:batch01:row00001"
        });
        assert!(validate_kind_payload("inference", &valid_inference).is_ok());
        let invalid_raw = json!({
            "kanal":["s00","s01"], "nilai_adc":[12], "nilai_satuan":"LSB",
            "resistansi_kohm":[1.0,2.0], "suhu_c":null, "kelembapan_rh":null
        });
        assert_eq!(validate_kind_payload("raw", &invalid_raw), Err("panjang_array_sensor_tidak_cocok"));
    }

    #[test]
    fn uses_receive_time_when_device_clock_is_unsynced() {
        let topic = parse_topic("iot5/kelompok_16/kel16_ac/telemetry/inference").unwrap();
        let received = "2026-09-29T10:00:00+00:00";
        let payload = json!({
            "schema_version":"1.0", "device_id":"kel16_ac", "msg_id":"m-1",
            "ts":"2020-01-01T00:00:00Z", "ts_sync":false, "uptime_ms":20,
            "fw_version":"1.2.3", "mode":"replay", "synthetic":true
        });
        let common = validate_common(&topic, &payload, received).unwrap();
        assert_eq!(common.event_time, received);
        assert!(common.synthetic);
    }
}
