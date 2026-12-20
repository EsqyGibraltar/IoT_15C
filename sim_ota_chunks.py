#!/usr/bin/env python3
"""Simulator OTA MQTT manifest/chunk. Tidak mem-flash atau mengubah ESP32.

Konfigurasi broker dibaca dari .env. Semua pesan simulator diberi
synthetic=true. Hasil simulasi disimpan lokal di simulated_ota_devices/.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import paho.mqtt.client as mqtt
except ImportError:
    sys.exit(
        "Paho MQTT belum terpasang. Jalankan: "
        "python -m pip install -r requirements.txt"
    )

MAX_IMAGE = 2 * 1024 * 1024
ID_RE = re.compile(r"^[a-z0-9_-]{1,64}$")


def load_env(path=Path(".env")):
    if not path.is_file():
        return

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()

        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]

        os.environ.setdefault(key, value)


def now():
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


class OtaSimulator:
    def __init__(
        self,
        client,
        tenant,
        device,
        initial_version,
        outdir,
        fail_self_test,
    ):
        self.client = client
        self.tenant = tenant
        self.device = device
        self.version = initial_version
        self.initial_version = initial_version
        self.outdir = Path(outdir) / device
        self.outdir.mkdir(parents=True, exist_ok=True)
        self.fail_self_test = fail_self_test
        self.started = time.monotonic()
        self.base = f"iot5/{tenant}/{device}/ota"
        self.manifest = None
        self.chunks = {}
        self._load_state()

    def _load_state(self):
        path = self.outdir / "state.json"
        if path.exists():
            try:
                state = json.loads(path.read_text(encoding="utf-8"))
                self.version = str(
                    state.get("firmware_version", self.version)
                )
            except (OSError, ValueError):
                pass

    def common(self, label):
        return {
            "schema_version": "1.0",
            "device_id": self.device,
            "msg_id": f"{self.device}-{label}-{time.time_ns()}",
            "ts": now(),
            "ts_sync": True,
            "uptime_ms": int((time.monotonic() - self.started) * 1000),
            "fw_version": self.version,
            "mode": "replay",
            "synthetic": True,
        }

    def publish(self, suffix, data):
        info = self.client.publish(
            f"{self.base}/{suffix}",
            json.dumps(data),
            qos=1,
            retain=False,
        )
        if info.rc != mqtt.MQTT_ERR_SUCCESS:
            print(f"Publish gagal: {suffix}, rc={info.rc}")

    def status(self, state, previous=None, reason=None):
        manifest = self.manifest or {}
        self.publish(
            "status",
            {
                **self.common("status"),
                "campaign_id": manifest.get("campaign_id", "none"),
                "state": state,
                "state_sebelumnya": previous,
                "alasan": reason,
                "chunk_diterima": len(self.chunks),
                "chunk_total": manifest.get("chunk_count", 0),
                "fw_version_berjalan": self.version,
                "fw_version_sasaran": manifest.get("fw_version"),
                "slot_aktif": "SIM",
                "slot_sasaran": "SIM",
            },
        )
        message = (
            f"OTA simulator: {state} "
            f"({len(self.chunks)}/{manifest.get('chunk_count', 0)})"
        )
        if reason:
            message += f" — {reason}"
        print(message)

    def ack(self, campaign, seq, accepted, hash_ok):
        self.publish(
            "ack",
            {
                **self.common(f"ack-{seq}"),
                "campaign_id": campaign,
                "seq": seq,
                "diterima": accepted,
                "chunk_hash_cocok": hash_ok,
            },
        )

    def on_connect(
        self,
        client,
        userdata,
        flags,
        reason_code,
        properties=None,
    ):
        # Paho MQTT 2.x passes a ReasonCode object; older Paho 1.x passes int.
        if hasattr(reason_code, "is_failure"):
            failed = reason_code.is_failure
        else:
            failed = reason_code != 0

        if failed:
            print(f"MQTT gagal tersambung: {reason_code}")
            return

        client.subscribe(
            [
                (f"{self.base}/offer", 1),
                (f"{self.base}/chunk", 1),
            ]
        )
        print(
            f"Menunggu OTA simulasi untuk {self.device} "
            f"pada tenant {self.tenant}."
        )
        print(f"Subscribe: {self.base}/offer dan {self.base}/chunk")
        print("Tidak ada firmware yang akan di-flash ke hardware.")

    def on_message(self, client, userdata, msg):
        try:
            payload = json.loads(msg.payload.decode("utf-8"))
            if not isinstance(payload, dict):
                return
            if payload.get("device_id") != self.device:
                return

            if msg.topic == f"{self.base}/offer":
                self.offer(payload)
            elif msg.topic == f"{self.base}/chunk":
                self.chunk(payload)

        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            KeyError,
            TypeError,
            ValueError,
        ) as error:
            print(f"Pesan invalid diabaikan: {error}")

    def offer(self, payload):
        required = (
            "schema_version",
            "campaign_id",
            "fw_version",
            "fw_sha256",
            "fw_size_byte",
            "chunk_size_byte",
            "chunk_count",
        )

        if (
            any(key not in payload for key in required)
            or payload["schema_version"] != "1.0"
        ):
            self.manifest = payload
            self.status("FAILED", "IDLE", "manifes_tidak_sah")
            return

        try:
            size = int(payload["fw_size_byte"])
            chunk_size = int(payload["chunk_size_byte"])
            count = int(payload["chunk_count"])
        except (TypeError, ValueError):
            self.manifest = payload
            self.status("FAILED", "IDLE", "parameter_manifes_tidak_sah")
            return

        sha = str(payload["fw_sha256"]).lower()

        if (
            size <= 0
            or size > MAX_IMAGE
            or chunk_size <= 0
            or count <= 0
            or count != (size + chunk_size - 1) // chunk_size
            or not re.fullmatch(r"[0-9a-f]{64}", sha)
        ):
            self.manifest = payload
            self.status("FAILED", "IDLE", "parameter_manifes_tidak_sah")
            return

        if not ID_RE.fullmatch(str(payload["campaign_id"])):
            self.manifest = payload
            self.status("FAILED", "IDLE", "campaign_id_tidak_sah")
            return

        self.manifest = payload
        self.chunks = {}
        self.status("OFFERED", "IDLE")
        self.status("DOWNLOADING", "OFFERED")

    def chunk(self, payload):
        manifest = self.manifest

        if (
            not manifest
            or payload.get("campaign_id") != manifest.get("campaign_id")
        ):
            print("Chunk diabaikan: manifest/kampanye belum cocok.")
            return

        try:
            seq = int(payload["seq"])
            total = int(payload["total"])
            data = base64.b64decode(payload["data"], validate=True)
        except (KeyError, TypeError, ValueError):
            print("Chunk invalid diabaikan.")
            return

        if total != int(manifest["chunk_count"]) or not 0 <= seq < total:
            self.ack(manifest["campaign_id"], max(seq, 0), False, False)
            return

        hash_ok = (
            hashlib.sha256(data).hexdigest()
            == str(payload.get("chunk_sha256", "")).lower()
        )

        if not hash_ok or (
            seq in self.chunks and self.chunks[seq] != data
        ):
            self.ack(manifest["campaign_id"], seq, False, False)
            self.status(
                "FAILED",
                "DOWNLOADING",
                "hash_chunk_tidak_cocok_atau_duplikat_berbeda",
            )
            return

        self.chunks[seq] = data
        self.ack(manifest["campaign_id"], seq, True, True)
        print(f"Chunk diterima {seq + 1}/{total}")

        if len(self.chunks) == total:
            self.finish()

    def finish(self):
        manifest = self.manifest
        self.status("VERIFYING", "DOWNLOADING")

        image = b"".join(
            self.chunks[index]
            for index in range(int(manifest["chunk_count"]))
        )

        if (
            len(image) != int(manifest["fw_size_byte"])
            or hashlib.sha256(image).hexdigest()
            != str(manifest["fw_sha256"]).lower()
        ):
            self.status(
                "FAILED",
                "VERIFYING",
                "ukuran_atau_hash_total_tidak_cocok",
            )
            return

        self.status("READY_TO_BOOT", "VERIFYING")
        self.status("REBOOTING", "READY_TO_BOOT")
        self.status("SELF_TEST", "REBOOTING")

        if self.fail_self_test:
            self.status("ROLLED_BACK", "SELF_TEST", "self_test_gagal")
            print("Simulasi rollback; versi lama tetap dipakai.")
            return

        version = re.sub(
            r"[^A-Za-z0-9_.-]",
            "_",
            str(manifest["fw_version"]),
        )
        campaign = str(manifest["campaign_id"])
        target = self.outdir / f"{version}-{campaign}.bin"
        temp = target.with_suffix(target.suffix + ".tmp")

        temp.write_bytes(image)
        temp.replace(target)

        old_version = self.version
        self.version = str(manifest["fw_version"])

        state = {
            "simulator_only": True,
            "firmware_version": self.version,
            "firmware_file": target.name,
            "updated_at": now(),
        }
        (self.outdir / "state.json").write_text(
            json.dumps(state, indent=2),
            encoding="utf-8",
        )

        self.status("CONFIRMED", "SELF_TEST")
        print(
            f"Simulasi berhasil {old_version} -> {self.version}; "
            f"file tersimpan di {target.resolve()} (bukan di-flash)."
        )


def main():
    load_env()

    parser = argparse.ArgumentParser(
        description="Simulator OTA manifest/chunk; tidak mem-flash ESP32"
    )
    parser.add_argument("--host", default=os.getenv("MQTT_HOST", ""))
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--username", default=os.getenv("MQTT_USERNAME", ""))
    parser.add_argument("--password", default=os.getenv("MQTT_PASSWORD", ""))
    parser.add_argument("--tenant", default=os.getenv("MQTT_TENANT_ID", ""))
    parser.add_argument(
        "--device-id",
        default=os.getenv("OTA_SIM_DEVICE_ID", ""),
    )
    parser.add_argument("--version", default="0.0.0-sim")
    parser.add_argument(
        "--output-dir",
        default="simulated_ota_devices",
    )
    parser.add_argument("--fail-self-test", action="store_true")
    args = parser.parse_args()

    tls = (
        os.getenv("MQTT_TLS", "true").strip().lower()
        not in ("false", "0", "no", "off")
    )

    if args.port is None:
        default_port = "8883" if tls else "1883"
        args.port = int(os.getenv("MQTT_PORT", default_port))

    if not args.host:
        parser.error("MQTT_HOST belum diisi")

    if not ID_RE.fullmatch(args.tenant):
        parser.error(
            "tenant harus ID huruf kecil/angka/hyphen/underscore; "
            "pakai kode resmi kelompok"
        )

    if not ID_RE.fullmatch(args.device_id):
        parser.error(
            "device-id harus ID huruf kecil/angka/hyphen/underscore "
            "khusus simulator"
        )

    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"ota-sim-{args.device_id}-{os.getpid()}",
    )

    if args.username:
        client.username_pw_set(args.username, args.password)

    if tls:
        client.tls_set(cert_reqs=ssl.CERT_REQUIRED)
        client.tls_insecure_set(False)

    simulator = OtaSimulator(
        client,
        args.tenant,
        args.device_id,
        args.version,
        args.output_dir,
        args.fail_self_test,
    )

    client.on_connect = simulator.on_connect
    client.on_message = simulator.on_message

    print(
        "Simulator aktif. Tekan Ctrl+C untuk berhenti; "
        "kredensial MQTT tidak dicetak."
    )

    try:
        client.connect(args.host, args.port, keepalive=30)
        client.loop_forever()
    except KeyboardInterrupt:
        print("Simulator dihentikan.")
    except OSError as error:
        print(f"Koneksi MQTT gagal: {error}", file=sys.stderr)
        return 1
    finally:
        try:
            client.disconnect()
        except Exception:
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())