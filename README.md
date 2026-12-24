# FlowLab — Gas Sensor Array under Flow Modulation

Backend Rust dan dashboard web untuk observabilitas perangkat IoT AromaLab/ESP32-S3. Aplikasi menampilkan status perangkat, hasil inferensi, tren, kesehatan ingestion, alarm, dan pemantauan distribusi firmware.

## Struktur proyek

```text
IoT_15C/
├── Cargo.toml                 # Paket dan dependensi Rust
├── Cargo.lock                 # Versi dependensi terkunci
├── index.html                 # Dashboard web dan kontrol laporan
├── src/
│   ├── main.rs                # Server/API dan pengelola aplikasi
│   ├── auth.rs                # Dukungan autentikasi
│   ├── platform.rs            # Validasi dan ingestion telemetry
│   ├── ota.rs                 # API/pengelolaan OTA
│   └── ota/
│       └── chunked.rs         # Pengiriman firmware bertahap
├── sim_ota_chunks.py          # Alat uji simulator OTA; bukan updater ESP32
├── sample-payload.json        # Contoh payload—periksa provenance sebelum digunakan
├── requirements.txt           # Dependensi alat bantu Python
└── .gitignore
```

## Alur data

Backend menerima pesan MQTT, memvalidasi kontrak payload, dan mempertahankan kategori seperti `telemetry/inference`, `telemetry/raw`, health, alarm, status perangkat, serta status/ACK OTA secara terpisah. Dashboard menyajikan rekaman yang tersedia melalui API; hasil inferensi tidak boleh dianggap sebagai pengganti pembacaan raw sensor.

Pesan sintetis atau replay harus mempertahankan provenance `synthetic`/mode terkait. Nilai sintetis, hasil model, dan status simulator tidak boleh ditulis sebagai pengukuran fisik.

## Fitur

- Registri dan status perangkat.
- Riwayat serta tren hasil inferensi berdasarkan perangkat dan rentang waktu.
- Pemisahan hasil inferensi dari telemetry raw.
- Kesehatan ingestion dan alarm.
- Distribusi OTA bertarget dengan manifest, chunk, dan pemantauan ACK/status.
- Laporan melalui dialog cetak browser; tinjau layout dan sumber data sebelum menyimpan PDF final.

## Status yang dilaporkan

- **OTA fisik:** operator mengonfirmasi update fisik berhasil. Catatan ini berlaku untuk hasil yang dilaporkan operator; jangan menggeneralisasi ke perangkat lain tanpa bukti statusnya.
- **Cosmos DB:** uji upsert yang dilaporkan menggunakan probe inferensi sintetis berhasil (`cosmos_configured=true`, `cosmos_connected=true`, `cosmos_pending=0`). Itu membuktikan uji tulis probe, bukan telemetry sensor fisik.
- **Raw telemetry:** pada snapshot dashboard yang dibahas, belum ada record `telemetry/raw` valid yang ditampilkan. Penyebabnya belum dipastikan; periksa publish topic, skema payload, validasi backend, rentang waktu, serta persistensi sebelum membuat kesimpulan.
- **PDF:** revisi laporan bergaya dashboard dengan analisis lebih rinci perlu diverifikasi pada dashboard sebelum dinyatakan final.

Metrik dapat berubah mengikuti rentang waktu, filter, dan pesan yang masuk. Cantumkan timestamp/filter saat mengutip hasil.

## Menjalankan lokal

1. Pasang Rust toolchain dan dependensi Python jika alat bantu Python digunakan.
2. Siapkan konfigurasi lokal dari template environment bila tersedia. Jangan commit `.env` nyata.
3. Dari root repository jalankan:

   ```sh
   cargo run
   ```

4. Buka alamat lokal yang ditampilkan server.

## Pengamanan dan verifikasi

- Jangan commit `.env`, token, password broker/cloud, private key, file database operasional, hasil build, atau firmware `.bin`.
- Periksa seluruh file staged sebelum commit. `sample-payload.json` harus tetap berupa contoh aman dan diberi label sintetis bila memang sintetis.
- Jalankan `cargo check` atau build pada lingkungan yang sesuai dan tulis hanya hasil yang benar-benar diuji.
- Batasi setiap kampanye OTA ke target perangkat eksplisit; jangan broadcast ke grup.
- Pisahkan status simulator, data synthetic/replay, non-synthetic flag, dan bukti perangkat fisik dalam dokumentasi.
