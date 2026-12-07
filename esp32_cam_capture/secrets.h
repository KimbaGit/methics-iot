// secrets.h untuk esp32_cam_capture (ESP32-CAM)
// JANGAN commit berkas ini ke git.
#pragma once

#define WIFI_SSID      "QWERTY1"        // harus Wi-Fi 2.4 GHz, sama dengan ESP32 layar
#define WIFI_PASSWORD  "sawadikapyasalam"

// Token KHUSUS kamera. Daftarkan perangkat ESP32-CAM-A1 dengan token ini di
// koleksi devices / .env backend (minimal 32 karakter).
#define DEVICE_TOKEN   "HPYTy93zrOCwWjE2QakbxX0vi7gBnVuels8dFNZG"

// Kunci akses preview kamera. HARUS sama persis dengan di secrets.h ESP32 layar.
#define PREVIEW_KEY    "kS3Mem5Ug6Xzpxb7IkdQ5tzImocuWQ0T"

// Opsional (produksi): sertifikat root CA server dalam format PEM.
// #define SERVER_ROOT_CA "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
