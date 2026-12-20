# FlowLab — Gas Sensor Array under Flow Modulation

Dashboard dan backend Rust untuk demonstrasi platform IoT Kelas 5C. Proyek ini menghubungkan perangkat atau simulator melalui MQTT, memvalidasi pesan telemetry, lalu menampilkan status perangkat, hasil inferensi, tren data, alarm, kesehatan ingestion, serta progres OTA.

> **Penting:** beberapa bukti dan payload yang dicatat saat ini adalah sintetis (`synthetic: true`) atau replay. Nilai gas, latensi, status perangkat, alarm, dan progres simulator bukan hasil pengukuran sensor fisik. Jangan menyajikannya sebagai hasil eksperimen hardware.

## Fitur

- Registri perangkat dan status online, luring, atau hilang kontak.
- Ingestion MQTT dengan validasi kontrak pesan dan penanganan pesan duplikat atau ditolak.
- Dashboard hasil inferensi dan tren telemetry berdasarkan perangkat dan rentang waktu.
- Alarm aktif dan riwayat kejadian.
- Panel kesehatan ingestion yang memisahkan statistik live dan sintetis.
- Alur OTA berbasis manifest dan chunk yang dibatasi untuk simulator saat mode sintetis diaktifkan.

## Alur data

Backend berlangganan ke ruang topik tenant yang dikonfigurasi. Payload harus berupa JSON UTF-8 dan menyertakan field kontrak, seperti `schema_version`, `device_id`, `msg_id`, `ts`, `ts_sync`, `uptime_ms`, `fw_version`, `mode`, dan `synthetic`. Pesan dengan format tidak valid dapat ditolak atau dicatat ke dead-letter; pesan berulang dihitung sebagai duplikat.

Topik yang digunakan:

```text
iot5/{tenant}/{device_id}/telemetry/inference
iot5/{tenant}/{device_id}/telemetry/raw
iot5/{tenant}/{device_id}/telemetry/health
iot5/{tenant}/{device_id}/event/alarm
iot5/{tenant}/{device_id}/state/online
iot5/{tenant}/{device_id}/ota/status
iot5/{tenant}/{device_id}/ota/ack
```

Sesuaikan tenant, nama field, dan topik dengan kontrak proyek sebelum menghubungkan perangkat. Jangan mengirim kredensial broker di payload atau menyimpannya di repository.

## Menjalankan secara lokal

1. Pasang Rust toolchain dan dependensi yang dibutuhkan proyek.
2. Siapkan konfigurasi broker serta tenant di file environment lokal. Jangan commit file `.env`; gunakan `.env.example` sebagai templat jika tersedia.
3. Dari folder utama proyek jalankan:

   ```powershell
   cargo run
   ```

4. Buka dashboard lokal di `http://localhost:8080`.

Backend harus dapat mencapai broker MQTT yang dikonfigurasi. Di HiveMQ Cloud, bedakan port WebSocket aman untuk klien browser dari port TLS MQTT yang digunakan backend; gunakan endpoint dan protokol yang sesuai konfigurasi.

## Pengamanan OTA simulator

Alur OTA sintetis dimaksudkan hanya untuk simulator. Pengiriman harus tetap dibatasi oleh konfigurasi mode sintetis dan ID target simulator. Berkas `synthetic-demo.bin` hanyalah data dummy untuk menguji pemrosesan chunk—bukan firmware ESP32 dan **tidak boleh di-flash**. Status `CONFIRMED` dari simulator tidak membuktikan OTA berhasil pada perangkat fisik.

Jangan commit `.env`, token, password broker/cloud, database lokal, hasil build, maupun firmware lokal. Periksa `.gitignore` dan daftar file staged sebelum setiap commit.

## Kemajuan dokumentasi D.1–D.7

Kemajuan berikut merangkum pemeriksaan dan bukti yang dibahas selama pengembangan. Screenshot atau respons API perlu disimpan sebagai lampiran laporan secara terpisah; mencantumkannya di sini tidak otomatis mengunggahnya ke repository.


| Bagian | Kemajuan yang teramati | Batasan/keterangan |
|---|---|---|
| **D.1 — Dashboard utama** | Dashboard utama menampilkan ringkasan kondisi platform Cloud IoT, meliputi jumlah perangkat terdaftar, status inferensi, hasil inferensi terbaru, grafik tren, kesehatan ingestion, riwayat inferensi, alarm, dan distribusi firmware OTA. | Nilai inferensi seperti `gas_demo: 42 ppm` merupakan data sintetis/replay, bukan hasil pengukuran sensor fisik. |
| **D.2 — Konfigurasi permission HiveMQ** | Access Management menunjukkan permission Publish dan Subscribe dengan filter topic `iot5/kelompok_16/#` yang digunakan untuk pengujian WebSocket dan koneksi platform. Credential terlihat terhubung dengan permission tersebut. | Password tidak ditampilkan. Bukti ini menunjukkan konfigurasi hak akses broker, bukan bukti pengiriman data dari perangkat fisik. |
| **D.3 — Pengiriman payload MQTT** | Pesan uji diterbitkan melalui HiveMQ WebSocket ke topic sesuai kontrak platform. Payload menggunakan penanda `synthetic: true` dan `mode: replay`. | Pengujian menunjukkan pengiriman pesan pada broker, bukan hasil pengukuran sensor fisik. |
| **D.4 — Registri perangkat dan firmware** | Dashboard menampilkan tiga perangkat terdaftar. Perangkat `kel16_ac` terlihat online dengan firmware `0.0.0-sim`, sedangkan dua perangkat demo lainnya terdeteksi hilang kontak. | Status dan informasi firmware berasal dari payload telemetry. Tangkapan belum menunjukkan status offline dengan pemberitahuan. |
| **D.5 — Tren hasil inferensi** | Dashboard menampilkan grafik tren hasil inferensi berdasarkan perangkat dan rentang waktu, dilengkapi riwayat hasil inferensi. | Data API menggunakan `mode: replay` dan `synthetic: true`. Nilai seperti `gas_demo: 42` atau `47 ppm` merupakan data sintetis, bukan hasil pengukuran sensor aktual. |
| **D.6 — Progres OTA simulator** | Panel OTA simulator menunjukkan progres pengiriman firmware hingga status `CONFIRMED` dengan progres 4/4 chunk. | Hasil berasal dari simulator OTA dan bukan bukti bahwa firmware telah dipasang atau diuji pada ESP32 fisik. |
| **D.7 — Kesehatan ingestion dan alarm** | Snapshot API menunjukkan 10 pesan sintetis diterima, 2 duplikat, 0 ditolak, serta satu alarm sintetis aktif berjenis `ambang_demo` dengan tingkat peringatan. | Counter live tetap nol karena data pengujian menggunakan `synthetic: true`. Angka tersebut merupakan hasil demonstrasi, bukan statistik pengukuran operasional. |



Jumlah counter bersifat sementara. Untuk laporan, cocokkan angka dengan API/dashboard pada waktu pengambilan screenshot, dan sertakan timestamp serta caption yang menjelaskan bahwa data bersifat sintetis.

## Pemeriksaan sebelum deployment atau laporan

- Pastikan `.env` dan kredensial tidak ikut dalam commit.
- Jalankan pemeriksaan/build Rust pada mesin pengembang sebelum deployment; dokumentasikan hasil aktual, jangan mengasumsikan tes lulus.
- Uji penolakan payload, duplikat, alarm, dan tampilan simulator secara terpisah.
- Bedakan data sintetis/replay dari telemetry fisik pada dashboard, screenshot, dan laporan.

## Dataset referensi

Antarmuka menggunakan konteks dataset **Gas Sensor Array under Flow Modulation**, UCI Machine Learning Repository, donatur **Sandro Lezzi**, DOI **10.24432/C5BG7G**, lisensi **CC BY 4.0**. Cantumkan atribusi tersebut pada materi yang menggunakan dataset.
