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

## Kemajuan dokumentasi C.1–C.6

Kemajuan berikut merangkum pemeriksaan dan bukti yang dibahas selama pengembangan. Screenshot atau respons API perlu disimpan sebagai lampiran laporan secara terpisah; mencantumkannya di sini tidak otomatis mengunggahnya ke repository.

| Bagian | Kemajuan yang teramati | Batasan/keterangan |
|---|---|---|
| **C.1 — Koneksi broker** | Log backend menunjukkan subscriber tenant `kelompok_16` disiapkan dengan filter kontrak dan berhasil tersambung ke broker melalui TLS. | Ini membuktikan koneksi backend ke broker, bukan bahwa perangkat fisik telah mengirim data. |
| **C.2 — Pesan MQTT uji** | Pesan dummy dikirim melalui HiveMQ WebSocket dan tercatat sebagai pesan sintetis di dashboard/API. | Gunakan label sintetis/replay; jangan klaim sebagai telemetry sensor nyata. |
| **C.3 — Registri perangkat** | Dashboard/API pernah menunjukkan tiga perangkat terdaftar; `kel16_ac` online dengan versi `0.0.0-sim`, sedangkan dua device demo kemudian terdeteksi hilang kontak. | Firmware dan status yang tampak berasal dari telemetry/state sintetis. Tangkapan yang dibahas belum memperlihatkan status luring dengan pemberitahuan untuk ketiga kondisi sekaligus. |
| **C.4 — Tren inferensi** | Beberapa record inferensi sintetis untuk `kel16_ac` terlihat pada API dan dashboard, termasuk nilai contoh `gas_demo` dalam ppm. | Nilai dan latensi adalah contoh/replay, bukan hasil pengukuran. |
| **C.5 — OTA simulator** | Berkas dummy `synthetic-demo.bin` 4 KB telah disiapkan untuk simulator. | Eksekusi kampanye sampai status akhir dan bukti screenshot simulator belum dikonfirmasi dalam dokumentasi ini. Tidak ada klaim OTA hardware. |
| **C.6 — Ingestion dan alarm** | Salah satu snapshot API menunjukkan 10 pesan sintetis diterima, 2 duplikat, 0 ditolak, serta satu alarm sintetis aktif. Kartu dashboard kemudian menampilkan 12 pesan sintetis. | Angka berasal dari jendela bergerak 60 menit dan dapat berubah. Counter live tetap 0 karena data diberi penanda sintetis. |

Jumlah counter bersifat sementara. Untuk laporan, cocokkan angka dengan API/dashboard pada waktu pengambilan screenshot, dan sertakan timestamp serta caption yang menjelaskan bahwa data bersifat sintetis.

## Pemeriksaan sebelum deployment atau laporan

- Pastikan `.env` dan kredensial tidak ikut dalam commit.
- Jalankan pemeriksaan/build Rust pada mesin pengembang sebelum deployment; dokumentasikan hasil aktual, jangan mengasumsikan tes lulus.
- Uji penolakan payload, duplikat, alarm, dan tampilan simulator secara terpisah.
- Bedakan data sintetis/replay dari telemetry fisik pada dashboard, screenshot, dan laporan.

## Dataset referensi

Antarmuka menggunakan konteks dataset **Gas Sensor Array under Flow Modulation**, UCI Machine Learning Repository, donatur **Sandro Lezzi**, DOI **10.24432/C5BG7G**, lisensi **CC BY 4.0**. Cantumkan atribusi tersebut pada materi yang menggunakan dataset.
