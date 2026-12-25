mod auth;
mod ota;
mod platform;

use axum::{
    extract::{DefaultBodyLimit, State},
    http::header,
    response::{Html, IntoResponse},
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hmac::{Hmac, Mac};
use reqwest::Client;
use rumqttc::{AsyncClient, Event, MqttOptions, Packet, QoS, Transport};
use serde_json::{json, Value};
use sha2::Sha256;
use sqlx::{sqlite::SqliteConnectOptions, Row, SqlitePool};
use std::{
    env,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime},
};
use tokio::time::sleep;
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};
use urlencoding::encode as url_encode;

const DASHBOARD: &str = include_str!("../index.html");
const COSMOS_API_VERSION: &str = "2018-12-31";

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
struct AppState {
    db: SqlitePool,
    mqtt_connected: Arc<AtomicBool>,
    mqtt_client: Arc<tokio::sync::RwLock<Option<AsyncClient>>>,
    cosmos: Option<Arc<CosmosConfig>>,
    cosmos_connected: Arc<AtomicBool>,
    ota: Arc<ota::OtaConfig>,
    auth: Option<Arc<auth::AuthConfig>>,
}

struct CosmosConfig {
    endpoint: String,
    key: String,
    database: String,
    container: String,
    client: Client,
}

impl CosmosConfig {
    fn from_env() -> anyhow::Result<Option<Self>> {
        let endpoint = env::var("COSMOS_ENDPOINT").unwrap_or_default().trim().to_string();
        let key = env::var("COSMOS_KEY").unwrap_or_default().trim().to_string();
        let database = env::var("COSMOS_DATABASE").unwrap_or_default().trim().to_string();
        let container = env::var("COSMOS_CONTAINER").unwrap_or_default().trim().to_string();

        let values = [&endpoint, &key, &database, &container];
        if values.iter().all(|value| value.is_empty()) {
            return Ok(None);
        }
        if values.iter().any(|value| value.is_empty()) {
            anyhow::bail!("Konfigurasi Cosmos tidak lengkap. Isi COSMOS_ENDPOINT, COSMOS_KEY, COSMOS_DATABASE, dan COSMOS_CONTAINER di .env.");
        }
        if !endpoint.starts_with("https://") {
            anyhow::bail!("COSMOS_ENDPOINT harus memakai https://");
        }
        STANDARD
            .decode(&key)
            .map_err(|_| anyhow::anyhow!("COSMOS_KEY bukan account key Base64 yang valid"))?;

        let client = Client::builder()
            .timeout(Duration::from_secs(20))
            .build()?;

        Ok(Some(Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            key,
            database,
            container,
            client,
        }))
    }

    async fn upsert_document(&self, document: &Value) -> anyhow::Result<()> {
        let id = document
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("Dokumen Cosmos tidak memiliki field id string"))?;
        let device_id = document
            .get("device_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("Dokumen Cosmos tidak memiliki field device_id string"))?;

        // Partition key container disetel ke /device_id. Header harus berupa JSON array.
        let partition_key_header = serde_json::to_string(&json!([device_id]))?;
        let resource_link = format!("dbs/{}/colls/{}", self.database, self.container);
        let url = format!(
            "{}/dbs/{}/colls/{}/docs",
            self.endpoint,
            url_encode(&self.database),
            url_encode(&self.container)
        );
        let date = httpdate::fmt_http_date(SystemTime::now());
        let authorization = self.authorization("POST", "docs", &resource_link, &date)?;

        let response = self
            .client
            .post(url)
            .header("authorization", authorization)
            .header("x-ms-date", date.as_str())
            .header("x-ms-version", COSMOS_API_VERSION)
            .header("x-ms-documentdb-is-upsert", "true")
            .header("x-ms-documentdb-partitionkey", partition_key_header)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .json(document)
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            anyhow::bail!("Cosmos DB menolak dokumen {id} (HTTP {status}): {body}");
        }
        Ok(())
    }

    fn authorization(
        &self,
        verb: &str,
        resource_type: &str,
        resource_link: &str,
        date: &str,
    ) -> anyhow::Result<String> {
        let key_bytes = STANDARD
            .decode(&self.key)
            .map_err(|_| anyhow::anyhow!("COSMOS_KEY bukan account key Base64 yang valid"))?;
        let string_to_sign = format!(
            "{}\n{}\n{}\n{}\n\n",
            verb.to_ascii_lowercase(),
            resource_type.to_ascii_lowercase(),
            resource_link,
            date.to_ascii_lowercase()
        );
        let mut mac = HmacSha256::new_from_slice(&key_bytes)
            .map_err(|_| anyhow::anyhow!("Gagal menyiapkan HMAC untuk Cosmos DB"))?;
        mac.update(string_to_sign.as_bytes());
        let signature = STANDARD.encode(mac.finalize().into_bytes());
        let token = format!("type=master&ver=1.0&sig={signature}");
        Ok(url_encode(&token).into_owned())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            env::var("RUST_LOG")
                .unwrap_or_else(|_| "flowlab_dashboard=info,tower_http=info".into()),
        )
        .init();

    let db_path = env::var("DATABASE_PATH").unwrap_or_else(|_| "flowlab.sqlite".to_string());
    let options = SqliteConnectOptions::from_str(&format!("sqlite://{db_path}"))?.create_if_missing(true);
    let db = SqlitePool::connect_with(options).await?;
    initialize_database(&db).await?;

    let ota_secret = ota::load_or_create_token_secret(&db).await?;
    let ota_config = ota::OtaConfig::from_env(ota_secret)?;
    let ota_body_limit = ota_config.body_limit_bytes();
    info!("OTA firmware aktif dengan penyimpanan {}.", ota_config.storage_label());

    let auth = auth::AuthConfig::from_env()?.map(Arc::new);
    match &auth {
        Some(config) => info!("{}", config.startup_note()),
        None => info!("autentikasi dashboard nonaktif (DASHBOARD_PASSWORD kosong)"),
    }

    let cosmos = CosmosConfig::from_env()?.map(Arc::new);
    let state = AppState {
        db,
        mqtt_connected: Arc::new(AtomicBool::new(false)),
        mqtt_client: Arc::new(tokio::sync::RwLock::new(None)),
        cosmos_connected: Arc::new(AtomicBool::new(false)),
        cosmos,
        ota: Arc::new(ota_config),
        auth,
    };

    if state.cosmos.is_some() {
        info!("Cosmos DB diaktifkan; dokumen akan dikirim lewat outbox dengan retry.");
        tokio::spawn(run_cosmos_sync(state.clone()));
    } else {
        info!("Cosmos DB belum dikonfigurasi; data disimpan ke SQLite lokal saja.");
    }

    if mqtt_configured() {
        tokio::spawn(run_mqtt(state.clone()));
    } else {
        info!("MQTT belum dikonfigurasi; dashboard tetap berjalan dalam mode lokal.");
    }

    let app = Router::new()
        .route("/", get(index))
        .route("/public", get(index))
        .route("/api/dashboard", get(platform::dashboard))
        .route("/ingest/skema", get(platform::ingest_schema))
        .route("/api/devices/register", post(platform::register_device))
        .route("/api/ota", get(ota::list_ota))
        .route("/api/ota/firmware", post(ota::upload_firmware))
        .route("/api/ota/deploy-chunked", post(ota::chunked::deploy_chunked))
        .route("/api/ota/firmware/:id/download", get(ota::download_firmware))
        .route("/api/ota/storage-check", get(ota::storage_check))
        .route("/health", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(ota_body_limit))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let address = env::var("APP_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let listener = tokio::net::TcpListener::bind(&address).await?;
    info!("FlowLab dashboard listening on http://{address}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn initialize_database(db: &SqlitePool) -> anyhow::Result<()> {
    // Kept only to open existing SQLite databases without destructive migration;
    // the Gas Sensor dashboard reads the contract-backed platform tables.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS readings (
            id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            prediction TEXT NOT NULL,
            confidence REAL NOT NULL,
            sensors_json TEXT NOT NULL,
            feedback TEXT NULL,
            corrected_label TEXT NULL,
            raw_payload TEXT NOT NULL
        )",
    ).execute(db).await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_readings_timestamp ON readings(timestamp DESC)").execute(db).await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS cosmos_outbox (
            id TEXT PRIMARY KEY,
            document_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
    )
    .execute(db)
    .await?;
    platform::initialize_database(db).await?;
    ota::initialize_database(db).await?;
    Ok(())
}

async fn index() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], Html(DASHBOARD))
}

pub(crate) fn mqtt_configured() -> bool {
    let host_ok = env::var("MQTT_HOST")
        .map(|x| !x.trim().is_empty())
        .unwrap_or(false);
    let username = env::var("MQTT_USERNAME").unwrap_or_default();
    let password = env::var("MQTT_PASSWORD").unwrap_or_default();
    let tenant = env::var("MQTT_TENANT_ID").unwrap_or_default();
    let tenant = tenant.trim();
    let tenant_ok = !tenant.is_empty()
        && tenant.len() <= 64
        && tenant.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    // Kredensial boleh kosong berdua untuk broker lokal tanpa autentikasi,
    // tetapi subscriber kontrak harus memiliki tenant yang dibatasi secara eksplisit.
    host_ok
        && tenant_ok
        && ((username.trim().is_empty() && password.trim().is_empty())
            || (!username.trim().is_empty() && !password.trim().is_empty()))
}

fn mqtt_tls_enabled() -> bool {
    env::var("MQTT_TLS")
        .map(|value| {
            !matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "false" | "0" | "no" | "off"
            )
        })
        .unwrap_or(true)
}

async fn run_mqtt(state: AppState) {
    let host = env::var("MQTT_HOST").expect("checked MQTT_HOST");
    let use_tls = mqtt_tls_enabled();
    let port = env::var("MQTT_PORT")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(if use_tls { 8883 } else { 1883 });
    let username = env::var("MQTT_USERNAME").unwrap_or_default();
    let password = env::var("MQTT_PASSWORD").unwrap_or_default();
    let tenant = env::var("MQTT_TENANT_ID").unwrap_or_default().trim().to_ascii_lowercase();
    let client_id = env::var("MQTT_CLIENT_ID").unwrap_or_else(|_| "flowlab-platform-rust".to_string());

    let topic_filters = if !tenant.is_empty()
        && tenant.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        vec![
            format!("iot5/{tenant}/+/telemetry/inference"),
            format!("iot5/{tenant}/+/telemetry/raw"),
            format!("iot5/{tenant}/+/telemetry/health"),
            format!("iot5/{tenant}/+/event/alarm"),
            format!("iot5/{tenant}/+/state/online"),
            format!("iot5/{tenant}/+/ota/status"),
            format!("iot5/{tenant}/+/ota/ack"),
        ]
    } else {
        warn!("MQTT_TENANT_ID kosong/tidak valid; subscriber berjalan tanpa filter topik sampai konfigurasi diperbaiki");
        Vec::new()
    };

    let mut mqtt = MqttOptions::new(client_id, host, port);
    if !username.trim().is_empty() && !password.trim().is_empty() {
        mqtt.set_credentials(username, password);
    }
    mqtt.set_keep_alive(Duration::from_secs(30));
    if use_tls {
        mqtt.set_transport(Transport::tls_with_default_config());
    }
    let (client, mut eventloop) = AsyncClient::new(mqtt, 64);
    *state.mqtt_client.write().await = Some(client.clone());
    info!(
        "Platform MQTT subscriber disiapkan untuk tenant {} dan {} filter kontrak ({})",
        if tenant.is_empty() { "(belum diatur)" } else { &tenant },
        topic_filters.len(),
        if use_tls { "TLS" } else { "tanpa TLS" }
    );

    loop {
        match eventloop.poll().await {
            Ok(Event::Incoming(Packet::ConnAck(_))) => {
                state.mqtt_connected.store(true, Ordering::Relaxed);
                info!("terhubung ke broker MQTT (TLS: {use_tls})");
                for filter in &topic_filters {
                    if let Err(e) = client.subscribe(filter.clone(), QoS::AtLeastOnce).await {
                        warn!("subscribe gagal untuk filter kontrak {filter}: {e}");
                    }
                }
            }
            Ok(Event::Incoming(Packet::Publish(publish))) => {
                let topic = publish.topic.as_str();
                let is_ota_event = topic.ends_with("/ota/status") || topic.ends_with("/ota/ack");
                if is_ota_event {
                    match serde_json::from_slice::<Value>(&publish.payload) {
                        Ok(payload) => {
                            if let Err(e) = ota::chunked::observe_ota_message(&state, topic, &payload).await {
                                error!("gagal menyimpan status/ACK OTA: {e}");
                            }
                        }
                        Err(e) => warn!("payload status/ACK OTA bukan JSON valid: {e}"),
                    }
                } else {
                    match platform::ingest_mqtt_message(&state, topic, &publish.payload).await {
                        Ok(true) if topic.ends_with("/telemetry/inference") || topic.ends_with("/telemetry/raw") => {
                            if let Ok(payload) = serde_json::from_slice::<Value>(&publish.payload) {
                                if let Err(e) = ota::observe_telemetry(&state, &payload).await {
                                    warn!("gagal memperbarui status OTA dari telemetry tervalidasi: {e}");
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e) => error!("ingestion gagal untuk topic {topic}: {e}"),
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                state.mqtt_connected.store(false, Ordering::Relaxed);
                warn!("MQTT koneksi terputus/gagal: {e}; mencoba kembali");
                sleep(Duration::from_secs(3)).await;
            }
        }
    }
}

async fn run_cosmos_sync(state: AppState) {
    let cosmos = match state.cosmos.clone() {
        Some(config) => config,
        None => return,
    };

    loop {
        let pending = sqlx::query("SELECT id, document_json FROM cosmos_outbox ORDER BY created_at LIMIT 25")
            .fetch_all(&state.db)
            .await;
        let rows = match pending {
            Ok(rows) => rows,
            Err(e) => {
                state.cosmos_connected.store(false, Ordering::Relaxed);
                error!("gagal membaca antrean Cosmos DB: {e}");
                sleep(Duration::from_secs(5)).await;
                continue;
            }
        };

        for row in rows {
            let outbox_id: String = match row.try_get("id") {
                Ok(value) => value,
                Err(e) => {
                    error!("gagal membaca id outbox: {e}");
                    continue;
                }
            };
            let document_text: String = match row.try_get("document_json") {
                Ok(value) => value,
                Err(e) => {
                    error!("gagal membaca dokumen outbox: {e}");
                    continue;
                }
            };
            let document: Value = match serde_json::from_str(&document_text) {
                Ok(value) => value,
                Err(e) => {
                    error!("JSON outbox {outbox_id} tidak valid: {e}");
                    continue;
                }
            };

            match cosmos.upsert_document(&document).await {
                Ok(()) => {
                    if let Err(e) = sqlx::query("DELETE FROM cosmos_outbox WHERE id = ?")
                        .bind(&outbox_id)
                        .execute(&state.db)
                        .await
                    {
                        error!("Cosmos berhasil menerima {outbox_id}, tetapi outbox gagal dihapus: {e}");
                    }
                    state.cosmos_connected.store(true, Ordering::Relaxed);
                    info!("dokumen tersinkron ke Cosmos DB: {outbox_id}");
                }
                Err(e) => {
                    state.cosmos_connected.store(false, Ordering::Relaxed);
                    error!("sinkronisasi Cosmos gagal untuk {outbox_id}: {e}");
                    break;
                }
            }
        }
        sleep(Duration::from_secs(5)).await;
    }
}

pub(crate) fn string_at(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| value.get(*key).and_then(Value::as_str).map(ToOwned::to_owned))
}