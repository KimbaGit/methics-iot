// secrets.h untuk esp32_tft_preview (ESP32 layar TFT)
// JANGAN commit berkas ini ke git.
#pragma once

#define WIFI_SSID      "QWERTY1"        // harus Wi-Fi 2.4 GHz
#define WIFI_PASSWORD  "sawadikapyasalam"

// Token perangkat layar (sama dengan DEVICE_TOKEN ESP32-QR-A1 di .env backend).
#define DEVICE_TOKEN   "HPYTy93zrOCwWjE2QakbxX0vi7gBnVuels8dFNZG"

// Kunci akses preview kamera. HARUS sama persis dengan di secrets.h ESP32-CAM.
#define PREVIEW_KEY    "kS3Mem5Ug6Xzpxb7IkdQ5tzImocuWQ0T"

// Opsional: isi bila layar mentok di "Mencari kamera..." (mDNS tidak jalan).
// IP kamera tercetak di Serial Monitor ESP32-CAM.
// #define CAM_IP "192.168.x.x"

// Opsional (produksi): sertifikat root CA server dalam format PEM.
// #define SERVER_ROOT_CA "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
