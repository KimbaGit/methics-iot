/*
  ESP32-CAM (AI-Thinker) — absensi wajah otomatis, kirim ke methics-face (SC)
  + sumber preview untuk layar TFT.

  Alur scan (panduan-iot-scan.md / scan-flow.md):
    1. Pemicu (FACE_BOX_ENABLED): wajah stabil di kotak, atau orang berdiri
       SCAN_DELAY_MS di depan layar.
    2. CAM meminta jarak HC-SR04 ke DevKit (GET /dist), lalu mengambil burst
       4 foto VGA. SCAN_LIVENESS_V2=0 memakai tanpa flash; V2 memakai 0101.
    3. POST https://api.algorithmics.web.id/scans (multipart) dengan header
       X-Device-Id, X-Device-Timestamp, X-Device-Signature (HMAC-SHA256
       DEVICE_SECRET). Tanpa Authorization.
    4. Balasan: accepted + scan_id -> polling GET /api/v1/scans/{scan_id} ke
       web service (SE) tiap 1 dtk, maks 20 dtk. retake -> tampilkan message,
       ambil ulang (maks SCAN_MAX_ATTEMPTS).
    5. Hasil diteruskan ke layar lewat header stream X-Res, X-Seq, X-Name,
       X-Nim, X-Msg, X-Qr.

  Rahasia perangkat (DEVICE_SECRET, 64 heksadesimal) hanya disimpan di NVS. Isi lewat
  Serial Monitor (115200, kirim dengan Newline):
      SECRET <64 hex>
      DEVICEID ESP32-CAM-A1
      SHOW        (tampilkan ID, status secret, jam)
      SELFTEST    (uji tanda tangan dengan data uji dari panduan)

  Endpoint lokal (butuh ?k=PREVIEW_KEY):
    GET /stream  stream MJPEG (dipakai ESP32 layar)
    GET /jpg     satu frame JPEG (untuk uji di browser)
    GET /scan    halaman 4 foto burst terakhir yang dikirim ke server (+ info exposure)
    GET /scan?i=1..4      satu foto burst terakhir (JPEG VGA, persis yang dikirim)
    GET /vga?flash=0|1    ambil satu foto VGA baru dengan setelan capture (saat tidak streaming)

  secrets.h: WIFI_SSID, WIFI_PASSWORD, DEVICE_TOKEN (untuk web service),
  PREVIEW_KEY, dan SERVER_ROOT_CA untuk koneksi HTTPS.

  Board: "AI Thinker ESP32-CAM", PSRAM: Enabled.
*/
#include "esp_camera.h"
#include <WiFi.h>
#include <ESPmDNS.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <Preferences.h>
#include <time.h>
#include "mbedtls/md.h"

#if __has_include("secrets.h")
#include "secrets.h"
#else
#error "Buat secrets.h berisi WIFI_SSID, WIFI_PASSWORD, DEVICE_TOKEN, PREVIEW_KEY."
#endif

#ifndef PREVIEW_KEY
#error "Tambahkan #define PREVIEW_KEY \"...\" di secrets.h (sama dengan di ESP32 layar)."
#endif

// ---- Server & identitas ----
#define FACE_BASE_URL     "https://api.algorithmics.web.id"         // methics-face (SC)
#define FACE_URL          FACE_BASE_URL "/scans"
#define BASE_URL          "https://dash.algorithmics.web.id"        // web service (SE)
#define RESULT_PATH       "/api/v1/scans/"                          // + scan_id (polling hasil, SE)
#define DEVICE_ID         "ESP32-CAM-A1"   // bawaan; bisa ditimpa lewat serial "DEVICEID ..."
#define MDNS_NAME         "esp32cam"       // -> esp32cam.local
#define HTTP_TIMEOUT_MS   8000
#define PING_INTERVAL_MS  60000UL
#define NTP_SERVER_1      "pool.ntp.org"
#define NTP_SERVER_2      "time.google.com"

// ---- Scan otomatis ----
// 0 = pemicu waktu (orang berdiri SCAN_DELAY_MS di depan layar): jalan sekarang, tanpa endpoint face-box.
// 1 = pemicu wajah stabil (butuh endpoint POST /api/v1/devices/face-box di server).
#define FACE_BOX_ENABLED  0
#define SCAN_STABLE_MS    1500UL           // (mode 1) wajah harus terlihat terus-menerus selama ini
#define SCAN_DELAY_MS     3000UL           // (mode 0) lama berdiri sebelum memotret
// Kotak panduan statis di layar (koordinat preview 240x240; samakan dengan sketch layar).
#define GUIDE_X           50
#define GUIDE_Y           35
#define GUIDE_W           140
#define GUIDE_H           170
#define SCAN_FRAMES       4                // server mewajibkan tepat 4 foto
#define SCAN_RETRY_MS     3000UL           // jeda setelah hasil gagal sebelum mencoba lagi
#define RETAKE_RETRY_MS   2500UL           // jeda setelah "retake" (panduan: ±2 dtk)
#define SCAN_MAX_ATTEMPTS 3                // percobaan gagal per kehadiran orang
#define RESULT_HOLD_MS    4500UL           // lama hasil diteruskan ke layar
#define SCAN_HTTP_TIMEOUT 10000            // ms, timeout /scans (panduan: 10 dtk)
#define POLL_INTERVAL_MS  1000UL           // polling hasil ke SE
#define POLL_MAX_MS       20000UL
#define POLL_QR_MAX_MS    65000UL          // QR berlaku 60 dtk di Go, beri toleransi jaringan
#define MAX_FRAME_BYTES   (300 * 1024)     // batas server per foto

// Methics-face saat ini memverifikasi format lama. Aktifkan nilai 1 hanya
// setelah SC mengonfirmasi server mendukung distance_cm/flash dalam HMAC.
#ifndef SCAN_LIVENESS_V2
#define SCAN_LIVENESS_V2 1
#endif

// ---- Burst foto & liveness ----
#define FLASH_DUTY        110              // 0..255 (≈43%); samakan tiap scan, naikkan/turunkan saat kalibrasi
#define FLASH_SETTLE_MS   60               // jeda setelah flash berubah sebelum membuang frame basi
#define BURST_LOCK_AE     1                // 1 = kunci exposure/gain selama burst (wajib untuk cek flash)
#define BURST_LOCK_WB     0                // 0 = AWB tetap jalan. Di OV3660 set_whitebal(0) mematikan AWB -> foto hijau
#define LOG_EXPOSURE      1                // 1 = cetak register exposure OV3660 sebelum/sesudah dikunci

// ---- Kualitas gambar ----
// Bila FRAMESIZE_240X240 tidak dikenali (core lama), pakai FRAMESIZE_HQVGA
// dan ubah PREVIEW_H di sketch layar menjadi 176.
#define PREVIEW_FRAMESIZE FRAMESIZE_240X240
#define PREVIEW_QUALITY   6                // 4 (terbaik) .. 63; makin kecil makin tajam
#define CAPTURE_QUALITY   10               // naikkan angkanya bila server menjawab 413 (foto > 300 KB)

// ---- Penyetelan warna ----
#define CAM_COLOR_TUNING   1               // 0 = pakai pengaturan bawaan sensor (uji bila warna aneh)
#define CAM_SATURATION     2               // OV2640: -2 .. 2; turunkan bila terlalu pekat
#define CAM_SATURATION_3660 0              // OV3660 bawaannya sudah pekat; -2 .. 2
#define CAM_VFLIP          0               // 1 = balik atas-bawah (OV3660 sering terbalik)
#define CAM_HMIRROR        0               // 1 = cermin kiri-kanan
#define CAM_AE_LEVEL       1               // target kecerahan -2 .. 2; naikkan bila gambar gelap
#define CAM_GAIN_CEILING   GAINCEILING_8X  // 2X, 4X, 8X, 16X, 32X; makin tinggi makin terang tetapi makin berderau
#define CAM_WB_MODE        0               // 0 auto, 1 sunny, 2 cloudy, 3 office, 4 home

// ---- Lampu flash (LED putih di GPIO 4, sangat terang) ----
#define FLASH_PIN         4
#define FLASH_LEDC_CHANNEL 2               // kamera memakai channel/timer 0; flash harus beda
#define FLASH_MODE        2                // 0 = mati, 1 = menyala selama preview, 2 = menyala hanya saat memotret

// ---- Diagnostik ----
#define ENABLE_SERVER     1                // 0 = hanya preview (tanpa komunikasi ke server); untuk isolasi masalah
#define DEBUG_HEAP        1                // 1 = cetak sisa memori tiap 5 detik
#define DEBUG_SCAN        1                // 1 = cetak string_to_sign, tanda tangan dan isi balasan server
#define KEEP_LAST_BURST   1                // 1 = simpan salinan burst terakhir di PSRAM untuk GET /scan

// ---- Deteksi wajah lewat server (hanya dipakai bila FACE_BOX_ENABLED 1) ----
#define FACE_PATH         "/api/v1/devices/face-box"
#define FACE_INTERVAL_MS  400UL            // jeda antar-permintaan deteksi
#define FACE_STALE_MS     1500UL           // kotak dihapus bila tidak diperbarui selama ini
#define DET_MAX           45056            // ukuran maksimum frame yang dikirim

// ---- Pin kamera AI-Thinker ----
#define PWDN_GPIO_NUM     32
#define RESET_GPIO_NUM    -1
#define XCLK_GPIO_NUM      0
#define SIOD_GPIO_NUM     26
#define SIOC_GPIO_NUM     27
#define Y9_GPIO_NUM       35
#define Y8_GPIO_NUM       34
#define Y7_GPIO_NUM       39
#define Y6_GPIO_NUM       36
#define Y5_GPIO_NUM       21
#define Y4_GPIO_NUM       19
#define Y3_GPIO_NUM       18
#define Y2_GPIO_NUM        5
#define VSYNC_GPIO_NUM    25
#define HREF_GPIO_NUM     23
#define PCLK_GPIO_NUM     22

// Kode hasil yang dikirim ke layar (header X-Res)
enum { RES_NONE = 0, RES_CHECKING = 1, RES_HADIR = 2, RES_UNKNOWN = 3, RES_NOFACE = 4,
       RES_REVIEW = 5, RES_TWIN = 6, RES_ERROR = 7, RES_RETAKE = 8, RES_INFO = 9,
       RES_LATE = 10 };
enum { SC_IDLE = 0, SC_CAPTURING = 1, SC_SENDING = 2 };

static WiFiClientSecure net;               // hanya dipakai netTask
WiFiServer server(80);
Preferences prefs;
bool mdnsOk = false;
String devId = DEVICE_ID;
String devSecret="a53bdf75eb2a832e2e5bf127347c655d441727927925db4759ab9082a6ffabfc";
IPAddress tftIp;                           // alamat DevKit (peminta stream), untuk GET /dist

// Status scan (dibagi antara thread kamera dan netTask)
volatile int scState = SC_IDLE;
volatile bool scDoCapture = false;         // stream -> mengambil frame pada iterasi berikutnya
bool scLocked = false;                     // sudah berhasil: tunggu orang pergi
int scAttempts = 0;
unsigned long scNextTry = 0, streamStart = 0, faceSince = 0;
bool facePresent = false;
uint8_t* scBuf[SCAN_FRAMES];
volatile size_t scLen[SCAN_FRAMES];
char scFlash[SCAN_FRAMES + 1];             // "0101"
char scCapturedAt[25];
char scDistance[12];                       // "28.4" atau "" bila gagal
volatile int scCount = 0;
char scExp[48] = "";                       // register exposure saat burst (OV3660)

// Salinan burst terakhir untuk dilihat di browser (GET /scan)
uint8_t* lastBuf[SCAN_FRAMES];
size_t lastLen[SCAN_FRAMES];
int lastCount = 0;
int lastSeq = 0;
char lastFlash[SCAN_FRAMES + 1] = "";
char lastAt[25] = "";
char lastDist[12] = "";
char lastExp[48] = "";

// Hasil terakhir
volatile int resCode = RES_NONE;
volatile int resSeq = 0;
volatile unsigned long resStamp = 0;
char resName[32] = "", resNim[16] = "", resMsg[64] = "", resQr[160] = "";

// Deteksi wajah (kamera menyalin frame preview, netTask mengirim ke server)
uint8_t* detBuf = nullptr;
volatile size_t detLen = 0;
volatile bool detWant = false;             // netTask -> stream: tolong salin satu frame
volatile bool detReady = false;            // stream -> netTask: frame siap dikirim
volatile bool streaming = false;
volatile int faceX = 0, faceY = 0, faceW = 0, faceH = 0;   // koordinat 240x240; W=0 -> tidak ada
volatile unsigned long faceStamp = 0;

// ---------------------------------------------------------------------------
// Flash (PWM agar kecerahan tetap dan tidak terbakar)
// ---------------------------------------------------------------------------
void flashSet(bool on) {
  ledcWrite(FLASH_PIN, on ? FLASH_DUTY : 0);
}

// ---------------------------------------------------------------------------
// Kamera
// ---------------------------------------------------------------------------
void applyColorTuning(sensor_t* s) {
  // Di OV2640, efek khusus, kecerahan, kontras, dan saturasi berbagi blok
  // register yang sama. Efek dinolkan lebih dulu; hanya saturasi yang dipakai.
  s->set_special_effect(s, 0);
#if CAM_COLOR_TUNING
  s->set_whitebal(s, 1);
  s->set_awb_gain(s, 1);
  s->set_wb_mode(s, CAM_WB_MODE);
  s->set_exposure_ctrl(s, 1);
  s->set_aec2(s, 1);
  s->set_ae_level(s, CAM_AE_LEVEL);
  s->set_gain_ctrl(s, 1);
  s->set_gainceiling(s, CAM_GAIN_CEILING);
  s->set_saturation(s, s->id.PID == OV3660_PID ? CAM_SATURATION_3660 : CAM_SATURATION);
  s->set_lenc(s, 1);
  s->set_bpc(s, 1);
  s->set_wpc(s, 1);
  s->set_raw_gma(s, 1);
  s->set_dcw(s, 1);
#endif
}

void setPreviewMode() {
  sensor_t* s = esp_camera_sensor_get();
  s->set_framesize(s, PREVIEW_FRAMESIZE);
  s->set_quality(s, PREVIEW_QUALITY);
  applyColorTuning(s);
}

void setCaptureMode() {
  sensor_t* s = esp_camera_sensor_get();
  s->set_framesize(s, FRAMESIZE_VGA);      // 640x480 untuk absensi
  s->set_quality(s, CAPTURE_QUALITY);
  applyColorTuning(s);
}

bool cameraInit() {
  camera_config_t c = {};
  c.ledc_channel = LEDC_CHANNEL_0;
  c.ledc_timer = LEDC_TIMER_0;
  c.pin_d0 = Y2_GPIO_NUM;
  c.pin_d1 = Y3_GPIO_NUM;
  c.pin_d2 = Y4_GPIO_NUM;
  c.pin_d3 = Y5_GPIO_NUM;
  c.pin_d4 = Y6_GPIO_NUM;
  c.pin_d5 = Y7_GPIO_NUM;
  c.pin_d6 = Y8_GPIO_NUM;
  c.pin_d7 = Y9_GPIO_NUM;
  c.pin_xclk = XCLK_GPIO_NUM;
  c.pin_pclk = PCLK_GPIO_NUM;
  c.pin_vsync = VSYNC_GPIO_NUM;
  c.pin_href = HREF_GPIO_NUM;
  c.pin_sccb_sda = SIOD_GPIO_NUM;
  c.pin_sccb_scl = SIOC_GPIO_NUM;
  c.pin_pwdn = PWDN_GPIO_NUM;
  c.pin_reset = RESET_GPIO_NUM;
  c.xclk_freq_hz = 20000000;
  c.pixel_format = PIXFORMAT_JPEG;
  // Init dengan resolusi TERBESAR yang dipakai (VGA): ukuran buffer frame
  // ditentukan saat init. Setelah itu boleh diturunkan untuk preview.
  c.frame_size = FRAMESIZE_VGA;
  c.jpeg_quality = 12;
  if (psramFound()) {
    c.fb_count = 2;
    c.fb_location = CAMERA_FB_IN_PSRAM;
    c.grab_mode = CAMERA_GRAB_LATEST;
  } else {
    c.fb_count = 1;
    c.fb_location = CAMERA_FB_IN_DRAM;
    c.grab_mode = CAMERA_GRAB_WHEN_EMPTY;
  }
  esp_err_t err = esp_camera_init(&c);
  if (err != ESP_OK) {
    Serial.printf("[CAM] init gagal 0x%x\n", err);
    return false;
  }
  sensor_t* s0 = esp_camera_sensor_get();
  Serial.printf("[CAM] sensor PID=0x%x (%s)\n", s0->id.PID,
                s0->id.PID == OV3660_PID ? "OV3660" : (s0->id.PID == OV2640_PID ? "OV2640" : "lain"));
  s0->set_vflip(s0, CAM_VFLIP);
  s0->set_hmirror(s0, CAM_HMIRROR);
  setPreviewMode();
  return true;
}

// ---------------------------------------------------------------------------
// Utilitas: JSON sederhana, ASCII, waktu, kriptografi
// ---------------------------------------------------------------------------
static int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Ambil nilai string setelah "key": di JSON sederhana; kosong bila tidak ada.
String jsonStr(const String& s, const char* key) {
  String k = String("\"") + key + "\"";
  int i = s.indexOf(k);
  if (i < 0) return "";
  i = s.indexOf(':', i + k.length());
  if (i < 0) return "";
  i++;
  int n = s.length();
  while (i < n && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) i++;
  if (i >= n || s[i] != '"') return "";
  i++;
  String out;
  while (i < n) {
    char c = s[i];
    if (c == '\\' && i + 1 < n) {
      char e = s[i + 1];
      if (e == 'u' && i + 5 < n) {          // \uXXXX; Go menulis & sebagai &
        int v = 0;
        for (int j = 0; j < 4; j++) v = (v << 4) | (hexVal(s[i + 2 + j]) & 0xF);
        out += (v > 0 && v < 128) ? (char)v : '?';
        i += 6;
        continue;
      }
      out += (e == 'n' || e == 't') ? ' ' : e;
      i += 2;
      continue;
    }
    if (c == '"') break;
    out += c;
    i++;
  }
  return out;
}

// Salin ke buffer sebagai ASCII (karakter lain -> '?'); aman untuk header HTTP.
void copyAscii(char* dst, size_t max, const String& src) {
  size_t n = 0;
  for (size_t i = 0; i < src.length() && n < max - 1; i++) {
    unsigned char c = (unsigned char)src[i];
    if (c < 32) continue;
    dst[n++] = (c < 127) ? (char)c : '?';
  }
  dst[n] = 0;
}

bool timeSynced() { return time(nullptr) >= 1700000000; }

void rfc3339Now(char* out, size_t size) {
  time_t now = time(nullptr);
  struct tm t;
  gmtime_r(&now, &t);
  strftime(out, size, "%Y-%m-%dT%H:%M:%SZ", &t);
}

void toHex(const uint8_t* in, size_t len, char* out) {
  static const char* hex = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2] = hex[in[i] >> 4];
    out[i * 2 + 1] = hex[in[i] & 0x0F];
  }
  out[len * 2] = '\0';
}

// Kunci HMAC = string secret apa adanya (64 karakter ASCII), BUKAN hasil decode hex.
void hmacSha256Hex(const String& key, const String& message, char out[65]) {
  uint8_t digest[32];
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                  (const uint8_t*)key.c_str(), key.length(),
                  (const uint8_t*)message.c_str(), message.length(), digest);
  toHex(digest, 32, out);
}

// SHA-256 atas n buffer digabung berurutan (frames_sha256).
void sha256Multi(const uint8_t* const* bufs, const size_t* lens, int n, char out[65]) {
  uint8_t digest[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
  mbedtls_md_starts(&ctx);
  for (int i = 0; i < n; i++) mbedtls_md_update(&ctx, bufs[i], lens[i]);
  mbedtls_md_finish(&ctx, digest);
  mbedtls_md_free(&ctx);
  toHex(digest, 32, out);
}

// Format V1: timestamp\ndevice_id\ncaptured_at\nframes_sha256
// Format V2 menambahkan distance_cm dan flash sebelum frames_sha256.
String stringToSign(const String& ts, const String& id, const char* capturedAt,
                    const char* distance, const char* flash, const char* framesHash) {
#if SCAN_LIVENESS_V2
  return ts + "\n" + id + "\n" + capturedAt + "\n" + distance + "\n" + flash + "\n" + framesHash;
#else
  (void)distance;
  (void)flash;
  return ts + "\n" + id + "\n" + capturedAt + "\n" + framesHash;
#endif
}

// Uji dengan data uji dari panduan: hasil harus sama persis.
bool selfTest() {
  const char* frames[4] = {"frame-1", "frame-2", "frame-3", "frame-4"};
  const uint8_t* bufs[4];
  size_t lens[4];
  for (int i = 0; i < 4; i++) { bufs[i] = (const uint8_t*)frames[i]; lens[i] = strlen(frames[i]); }
  char fh[65], sig[65];
  sha256Multi(bufs, lens, 4, fh);
  String sts = stringToSign("1796457662", "ESP32-CAM-A1", "2026-12-05T08:01:02Z", "28.4", "0101", fh);
  hmacSha256Hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", sts, sig);
  bool okH = strcmp(fh, "86ed9b6c6a5d1fcf3265ad237e8ea4af9f35c5c6b05df8f1ce6eeda8271d6dfb") == 0;
#if SCAN_LIVENESS_V2
  bool okS = strcmp(sig, "4bca46357e35834e629ec16782a2c5203aa2657393e32fe2198ab9c8519a73f1") == 0;
#else
  bool okS = strcmp(sig, "b4e4684dc5e7ae4ae0373c08e4249bbc4a63ca9a1570096687c3006f4e4d80d3") == 0;
#endif
  Serial.printf("[SELFTEST] frames_sha256 %s, signature %s\n", okH ? "OK" : "SALAH", okS ? "OK" : "SALAH");
  if (!okH || !okS) Serial.printf("[SELFTEST] dapat hash=%s sig=%s\n", fh, sig);
  return okH && okS;
}

// ---------------------------------------------------------------------------
// Pengaturan lewat serial: SECRET / DEVICEID / SHOW / SELFTEST
// ---------------------------------------------------------------------------
bool validSecret(const String& s) {
  if (s.length() != 64) return false;
  for (size_t i = 0; i < 64; i++) {
    char c = s[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  return true;
}

bool validDeviceId(const String& s) {
  if (s.length() < 1 || s.length() > 40) return false;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (!(isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-')) return false;
  }
  return true;
}

void loadIdentity() {
  prefs.begin("methics", true);
  String id = prefs.getString("dev_id", "");
  String sec = prefs.getString("dev_secret", "");
  prefs.end();
  if (validDeviceId(id)) devId = id;
  devSecret = validSecret(sec) ? sec : "";
}

void handleSerialSetup(String line) {
  line.trim();
  if (line.startsWith("SECRET ")) {
    String v = line.substring(7);
    v.trim();
    if (!validSecret(v)) {
      Serial.println("[SETUP] SECRET harus 64 karakter heksadesimal huruf kecil");
      return;
    }
    prefs.begin("methics", false);
    prefs.putString("dev_secret", v);
    prefs.end();
    devSecret = v;
    Serial.println("[SETUP] secret disimpan di NVS");
  } else if (line.startsWith("DEVICEID ")) {
    String v = line.substring(9);
    v.trim();
    if (!validDeviceId(v)) {
      Serial.println("[SETUP] DEVICEID: 1-40 karakter A-Z a-z 0-9 . _ -");
      return;
    }
    prefs.begin("methics", false);
    prefs.putString("dev_id", v);
    prefs.end();
    devId = v;
    Serial.printf("[SETUP] device id = %s\n", v.c_str());
  } else if (line == "SHOW") {
    char ts[25];
    rfc3339Now(ts, sizeof(ts));
    Serial.printf("[SETUP] device_id=%s secret=%s jam=%s%s\n", devId.c_str(),
                  devSecret.length() == 64 ? "tersimpan (64 hex)" : "BELUM ADA", ts,
                  timeSynced() ? "" : " (belum sinkron)");
  } else if (line == "SELFTEST") {
    selfTest();
  } else if (line.length()) {
    Serial.println("[SETUP] perintah: SECRET <64 hex> | DEVICEID <id> | SHOW | SELFTEST");
  }
}

void serialSetup() {
  static String buf;
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      if (buf.length()) handleSerialSetup(buf);
      buf = "";
    } else if (buf.length() < 140) {
      buf += c;
    }
  }
}

void setResult(int code, const char* name, const char* nim, const char* msg, const char* qr = "") {
  strlcpy(resName, name, sizeof(resName));
  strlcpy(resNim, nim, sizeof(resNim));
  strlcpy(resMsg, msg, sizeof(resMsg));
  strlcpy(resQr, qr, sizeof(resQr));
  resCode = code;
  resStamp = millis();
  resSeq = resSeq + 1;
}

void freeScanBuffers() {
  for (int i = 0; i < SCAN_FRAMES; i++) {
    if (scBuf[i]) free(scBuf[i]);
    scBuf[i] = nullptr;
  }
  scCount = 0;
}

// ---------------------------------------------------------------------------
// Jarak dari DevKit (HC-SR04). DevKit mengukur 5x dan membalas median.
// ---------------------------------------------------------------------------
void fetchDistance() {
  scDistance[0] = 0;
  if ((uint32_t)tftIp == 0) return;
  WiFiClient c;
  if (!c.connect(tftIp, 80, 400)) {
    Serial.println("[DIST] gagal konek ke DevKit");
    return;
  }
  c.printf("GET /dist?k=%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", PREVIEW_KEY, tftIp.toString().c_str());
  char line[48];
  bool inBody = false;
  unsigned long t = millis();
  size_t n = 0;
  char body[16];
  body[0] = 0;
  bool first = true, ok = false;
  while (millis() - t < 800 && (c.connected() || c.available())) {
    if (!c.available()) { delay(1); continue; }
    int ch = c.read();
    if (!inBody) {
      if (ch == '\n') {
        line[n < sizeof(line) ? n : sizeof(line) - 1] = 0;
        if (first) { ok = strstr(line, " 200") != nullptr; first = false; }
        if (n == 0) inBody = true;
        n = 0;
      } else if (ch != '\r' && n < sizeof(line) - 1) {
        line[n++] = (char)ch;
      }
    } else if (n < sizeof(body) - 1) {
      body[n++] = (char)ch;
      body[n] = 0;
    }
  }
  c.stop();
  if (!ok) return;
  float d = atof(body);
  if (d >= 5.0f && d <= 100.0f) snprintf(scDistance, sizeof(scDistance), "%.1f", d);
  Serial.printf("[DIST] jarak = \"%s\"\n", scDistance);
}

// ---------------------------------------------------------------------------
// Pengambilan burst 0101 untuk scan (thread kamera)
// ---------------------------------------------------------------------------
void logExposure(const char* tag) {
#if LOG_EXPOSURE
  sensor_t* s = esp_camera_sensor_get();
  if (s->id.PID == OV3660_PID && s->get_reg) {
    Serial.printf("[EXP] %s: aec=%02x%02x%02x gain=%02x%02x\n", tag,
                  s->get_reg(s, 0x3500, 0xff), s->get_reg(s, 0x3501, 0xff), s->get_reg(s, 0x3502, 0xff),
                  s->get_reg(s, 0x350a, 0xff), s->get_reg(s, 0x350b, 0xff));
  }
#endif
}

void discardFrames(int n) {
  for (int i = 0; i < n; i++) {
    camera_fb_t* f = esp_camera_fb_get();
    if (f) esp_camera_fb_return(f);
  }
}

// Simpan salinan burst (persis byte yang dikirim ke server) agar bisa dilihat di /scan.
void keepLastBurst() {
#if KEEP_LAST_BURST
  if (!psramFound()) return;               // tanpa PSRAM jangan habiskan DRAM
  for (int i = 0; i < SCAN_FRAMES; i++) {
    if (lastBuf[i]) free(lastBuf[i]);
    lastBuf[i] = nullptr;
    lastLen[i] = 0;
  }
  lastCount = 0;
  for (int i = 0; i < scCount; i++) {
    uint8_t* p = (uint8_t*)ps_malloc(scLen[i]);
    if (!p) break;
    memcpy(p, scBuf[i], scLen[i]);
    lastBuf[i] = p;
    lastLen[i] = scLen[i];
    lastCount = i + 1;
  }
  strlcpy(lastFlash, scFlash, sizeof(lastFlash));
  strlcpy(lastAt, scCapturedAt, sizeof(lastAt));
  strlcpy(lastDist, scDistance, sizeof(lastDist));
  strlcpy(lastExp, scExp, sizeof(lastExp));
  lastSeq++;
  Serial.printf("[SCAN] %d foto disimpan, lihat di http://%s/scan?k=<PREVIEW_KEY>\n", lastCount,
                WiFi.localIP().toString().c_str());
#endif
}

void captureScanFrames() {
  freeScanBuffers();
  flashSet(false);
  setCaptureMode();
  delay(150);
  discardFrames(5);                        // beri waktu auto exposure stabil dengan flash MATI
  sensor_t* s = esp_camera_sensor_get();
  logExposure("auto");
#if BURST_LOCK_AE
  s->set_exposure_ctrl(s, 0);              // kunci exposure, gain, white balance selama burst
  s->set_gain_ctrl(s, 0);
#if BURST_LOCK_WB
  s->set_whitebal(s, 0);
#endif
  logExposure("terkunci");
#endif
  scExp[0] = 0;
  if (s->id.PID == OV3660_PID && s->get_reg) {
    uint32_t aec = ((uint32_t)(s->get_reg(s, 0x3500, 0xff) & 0x0f) << 16) |
                   ((uint32_t)s->get_reg(s, 0x3501, 0xff) << 8) | (uint32_t)s->get_reg(s, 0x3502, 0xff);
    uint32_t gain = ((uint32_t)(s->get_reg(s, 0x350a, 0xff) & 0x03) << 8) | (uint32_t)s->get_reg(s, 0x350b, 0xff);
    snprintf(scExp, sizeof(scExp), "exposure %lu baris, gain %lu", (unsigned long)(aec >> 4), (unsigned long)gain);
  }
  fetchDistance();                         // ambil median tepat sebelum burst foto
  unsigned long t0 = millis();
  int kept = 0;
  for (int i = 0; i < SCAN_FRAMES; i++) {
#if SCAN_LIVENESS_V2
    bool fl = (i % 2) == 1;                // 0101: tanpa, dengan, tanpa, dengan
#else
    bool fl = false;                       // format methics-face saat ini belum memakai metadata liveness
#endif
    flashSet(fl);
    delay(FLASH_SETTLE_MS);
    discardFrames(1);                      // frame pertama setelah toggle bisa terekspos sebelum perubahan
    camera_fb_t* fb = esp_camera_fb_get();
    if (fb && fb->len <= MAX_FRAME_BYTES) {
      uint8_t* copy = (uint8_t*)(psramFound() ? ps_malloc(fb->len) : malloc(fb->len));
      if (copy) {
        memcpy(copy, fb->buf, fb->len);
        scBuf[kept] = copy;
        scLen[kept] = fb->len;
        scFlash[kept] = fl ? '1' : '0';
        if (kept == 0) rfc3339Now(scCapturedAt, sizeof(scCapturedAt));
        kept++;
      } else {
        Serial.println("[SCAN] memori tidak cukup untuk menyalin frame");
      }
    } else if (fb) {
      Serial.printf("[SCAN] frame %d terlalu besar (%u byte), naikkan CAPTURE_QUALITY\n", i + 1, (unsigned)fb->len);
    }
    if (fb) esp_camera_fb_return(fb);
  }
  scFlash[kept] = 0;
  scCount = kept;
  flashSet(false);
#if BURST_LOCK_AE
  s->set_exposure_ctrl(s, 1);
  s->set_gain_ctrl(s, 1);
#if BURST_LOCK_WB
  s->set_whitebal(s, 1);
#endif
#endif
  setPreviewMode();
  Serial.printf("[SCAN] burst %d/%d foto dalam %lu ms, flash=%s, jarak=\"%s\"\n", kept, SCAN_FRAMES,
                millis() - t0, scFlash, scDistance);
  if (kept != SCAN_FRAMES) {
    setResult(RES_ERROR, "", "", "Kamera gagal");
    freeScanBuffers();
    scNextTry = millis() + RESULT_HOLD_MS + SCAN_RETRY_MS;
    scState = SC_IDLE;
  } else {
    keepLastBurst();
    scState = SC_SENDING;                  // netTask mengirim
  }
}

// ---------------------------------------------------------------------------
// Server HTTP lokal (WiFiServer mentah, satu klien pada satu waktu)
// ---------------------------------------------------------------------------
// Baca satu baris dengan batas waktu sendiri (tidak bergantung satuan setTimeout).
bool readLine(WiFiClient& c, char* buf, size_t max, unsigned long ms) {
  size_t n = 0;
  unsigned long t = millis();
  while (millis() - t < ms) {
    if (c.available()) {
      int ch = c.read();
      if (ch < 0) continue;
      if (ch == '\n') {
        buf[n] = 0;
        return true;
      }
      if (ch != '\r' && n < max - 1) buf[n++] = (char)ch;
    } else if (!c.connected()) {
      break;
    } else {
      delay(1);
    }
  }
  buf[n] = 0;
  return false;
}

void sendText(WiFiClient& c, int code, const char* msg) {
  c.printf("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %u\r\n"
           "Connection: close\r\n\r\n%s",
           code, msg, (unsigned)strlen(msg), msg);
}

void serveJpg(WiFiClient& client) {
  camera_fb_t* fb = esp_camera_fb_get();
  if (!fb) {
    sendText(client, 503, "no frame");
    return;
  }
  size_t len = fb->len;
  char hdr[160];
  int n = snprintf(hdr, sizeof(hdr),
                   "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: %u\r\n"
                   "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
                   (unsigned)len);
  client.write((const uint8_t*)hdr, n);
  client.write(fb->buf, len);
  esp_camera_fb_return(fb);
}

// Nilai angka dari query (?key=.. atau &key=..); def bila tidak ada.
int queryInt(const String& req, const char* key, int def) {
  String k = String(key) + "=";
  int p = req.indexOf(String("?") + k);
  if (p < 0) p = req.indexOf(String("&") + k);
  if (p < 0) return def;
  return req.substring(p + 1 + k.length()).toInt();
}

void sendJpeg(WiFiClient& c, const uint8_t* buf, size_t len, const char* filename) {
  char hdr[220];
  int n = snprintf(hdr, sizeof(hdr),
                   "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: %u\r\n"
                   "Content-Disposition: inline; filename=\"%s\"\r\n"
                   "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
                   (unsigned)len, filename);
  c.write((const uint8_t*)hdr, n);
  size_t off = 0;
  while (off < len && c.connected()) {     // kirim per potongan agar buffer TCP tidak penuh
    size_t w = c.write(buf + off, len - off > 4096 ? 4096 : len - off);
    if (w == 0) break;
    off += w;
  }
}

// GET /scan -> halaman 4 foto; GET /scan?i=N -> foto ke-N burst terakhir.
void serveScan(WiFiClient& c, const String& req) {
  int i = queryInt(req, "i", 0);
  if (i > 0) {
    if (i > lastCount || !lastBuf[i - 1]) {
      sendText(c, 404, "belum ada foto");
      return;
    }
    char name[40];
    snprintf(name, sizeof(name), "scan-%d-frame%d-flash%c.jpg", lastSeq, i, lastFlash[i - 1]);
    sendJpeg(c, lastBuf[i - 1], lastLen[i - 1], name);
    return;
  }
  String h = "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
             "<title>Burst terakhir</title><body style='font-family:sans-serif;background:#111;color:#eee;margin:12px'>"
             "<h3>Burst terakhir (#" + String(lastSeq) + ")</h3>";
  if (lastCount == 0) {
    h += "<p>Belum ada burst. Berdiri di depan layar sampai scan berjalan, lalu muat ulang halaman ini.</p>";
  } else {
    h += "<p>captured_at " + String(lastAt) + " &middot; flash " + lastFlash + " &middot; jarak " +
         (lastDist[0] ? String(lastDist) + " cm" : String("-")) + (lastExp[0] ? " &middot; " + String(lastExp) : String("")) +
         "</p><p>Klik foto untuk ukuran asli (640x480). Simpan dengan klik kanan.</p>";
    for (int n = 1; n <= lastCount; n++) {
      String u = "/scan?k=" + String(PREVIEW_KEY) + "&i=" + n + "&s=" + lastSeq;
      h += "<figure style='display:inline-block;margin:4px'><a href='" + u + "'><img src='" + u +
           "' width=320></a><figcaption>frame " + n + ", flash " + lastFlash[n - 1] + ", " +
           String((unsigned)(lastLen[n - 1] / 1024)) + " KB</figcaption></figure>";
    }
  }
  h += "</body>";
  c.printf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %u\r\n"
           "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
           (unsigned)h.length());
  c.print(h);
}

// GET /vga?flash=0|1 -> satu foto VGA baru dengan setelan capture (AE otomatis).
void serveVga(WiFiClient& c, const String& req) {
  bool fl = queryInt(req, "flash", 0) == 1;
  setCaptureMode();
  flashSet(fl);
  delay(150);
  discardFrames(5);                        // beri waktu exposure menyesuaikan
  camera_fb_t* fb = esp_camera_fb_get();
  if (fb) {
    sendJpeg(c, fb->buf, fb->len, fl ? "vga-flash1.jpg" : "vga-flash0.jpg");
    esp_camera_fb_return(fb);
  } else {
    sendText(c, 503, "no frame");
  }
  flashSet(false);
  setPreviewMode();
}

void handleHttp(WiFiClient& client, bool busy = false);

// Stream MJPEG: satu koneksi, frame dikirim terus-menerus.
void serveStream(WiFiClient& client) {
  client.setNoDelay(true);
  tftIp = client.remoteIP();               // DevKit; dipakai untuk GET /dist
  client.print("HTTP/1.1 200 OK\r\n"
               "Content-Type: multipart/x-mixed-replace; boundary=frame\r\n"
               "Cache-Control: no-store\r\n"
               "Connection: close\r\n\r\n");
  unsigned long frames = 0;
  streaming = true;
  scLocked = false;                        // orang baru berdiri di depan layar
  scAttempts = 0;
  scNextTry = 0;
  streamStart = millis();
  facePresent = false;
  if (FLASH_MODE == 1) flashSet(true);
  unsigned long lastSide = 0;
  while (client.connected() && WiFi.status() == WL_CONNECTED) {
    if (millis() - lastSide >= 200) {      // permintaan lain (mis. /scan dari browser) selama stream
      lastSide = millis();
      WiFiClient side = server.available();
      if (side) {
        handleHttp(side, true);
        side.stop();
      }
    }
    if (scDoCapture) {
      scDoCapture = false;
      captureScanFrames();
    }
    camera_fb_t* fb = esp_camera_fb_get();
    if (!fb) {
      static unsigned long lastNull = 0;
      if (millis() - lastNull > 2000) {
        lastNull = millis();
        Serial.println("[CAM] esp_camera_fb_get() gagal (frame null)");
      }
      delay(10);
      continue;
    }
    size_t len = fb->len;
    unsigned long nowMs = millis();
#if FACE_BOX_ENABLED
    if (detWant && !detReady && detBuf && len <= DET_MAX) {
      memcpy(detBuf, fb->buf, len);
      detLen = len;
      detWant = false;
      detReady = true;
    }
#endif
    bool faceNow = faceW > 0 && nowMs - faceStamp < FACE_STALE_MS;
    int fcx = faceX + faceW / 2, fcy = faceY + faceH / 2;
    bool aligned = faceNow && fcx >= GUIDE_X && fcx <= GUIDE_X + GUIDE_W &&
                   fcy >= GUIDE_Y && fcy <= GUIDE_Y + GUIDE_H && faceW * 2 >= GUIDE_W;
    if (aligned) {
      if (!facePresent) {
        facePresent = true;
        faceSince = nowMs;
      }
    } else {
      facePresent = false;
    }

    // Pemicu scan otomatis (butuh jam NTP: captured_at dan tanda tangan memakainya)
#if FACE_BOX_ENABLED
    bool ready = facePresent && nowMs - faceSince >= SCAN_STABLE_MS;
#else
    bool ready = nowMs - streamStart >= SCAN_DELAY_MS;
#endif
    if (ENABLE_SERVER && scState == SC_IDLE && !scLocked && nowMs >= scNextTry && ready &&
        timeSynced() && devSecret.length() == 64) {
      scAttempts++;
      scState = SC_CAPTURING;
      scDoCapture = true;                  // frame ini membawa status "memverifikasi"; pengambilan di iterasi berikutnya
      Serial.printf("[SCAN] pemicu, percobaan %d\n", scAttempts);
    }

    // Kemajuan "tahan posisi" 0..100 untuk kotak panduan di layar
#if FACE_BOX_ENABLED
    int hold = facePresent ? (int)((nowMs - faceSince) * 100UL / SCAN_STABLE_MS) : 0;
#else
    int hold = (int)((nowMs - streamStart) * 100UL / SCAN_DELAY_MS);
#endif
    if (hold > 100) hold = 100;
    if (scState != SC_IDLE || scLocked) hold = 0;
    char faceHdr[72];
    if (faceNow) {
      snprintf(faceHdr, sizeof(faceHdr), "X-Face: %d,%d,%d,%d\r\nX-Hold: %d\r\n", (int)faceX, (int)faceY, (int)faceW, (int)faceH, hold);
    } else {
      snprintf(faceHdr, sizeof(faceHdr), "X-Face: 0,0,0,0\r\nX-Hold: %d\r\n", hold);
    }
    int code = RES_NONE;
    if (scState != SC_IDLE) code = RES_CHECKING;
    else if (resStamp && nowMs - resStamp < RESULT_HOLD_MS) code = resCode;
    char resHdr[420];
    if (code >= RES_HADIR) {
      snprintf(resHdr, sizeof(resHdr), "X-Res: %d\r\nX-Seq: %d\r\nX-Name: %s\r\nX-Nim: %s\r\nX-Msg: %s\r\nX-Qr: %s\r\n",
               code, (int)resSeq, resName, resNim, resMsg, resQr);
    } else {
      snprintf(resHdr, sizeof(resHdr), "X-Res: %d\r\nX-Seq: %d\r\n", code, (int)resSeq);
    }
    char hdr[620];
    int n = snprintf(hdr, sizeof(hdr),
                     "--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %u\r\n%s%s\r\n",
                     (unsigned)len, faceHdr, resHdr);
    bool ok = client.write((const uint8_t*)hdr, n) == (size_t)n;
    if (ok) ok = client.write(fb->buf, len) == len;
    if (ok) client.print("\r\n");
    esp_camera_fb_return(fb);
    if (!ok) break;
    frames++;
  }
  streaming = false;
  detWant = false;
  if (scDoCapture) {                       // stream putus sebelum pengambilan dimulai
    scDoCapture = false;
    scState = SC_IDLE;
  }
  flashSet(false);
  Serial.printf("[HTTP] stream selesai, %lu frame\n", frames);
}

void handleHttp(WiFiClient& client, bool busy) {
  char line[200];
  if (!readLine(client, line, sizeof(line), 1000)) {
    Serial.println("[HTTP] tidak ada permintaan (timeout)");
    return;
  }
  char hdr[160];
  for (int i = 0; i < 24; i++) {           // buang header sampai baris kosong
    if (!readLine(client, hdr, sizeof(hdr), 1000)) break;
    if (hdr[0] == 0) break;
  }
  String req(line);
  int q = req.indexOf('?');
  Serial.printf("[HTTP] %s\n", (q > 0 ? req.substring(0, q) : req).c_str());   // tanpa kunci
  if (req.indexOf(String("k=") + PREVIEW_KEY) < 0) {
    Serial.println("[HTTP] kunci salah");
    sendText(client, 403, "forbidden");
    return;
  }
  if (req.startsWith("GET /scan")) {
    serveScan(client, req);
  } else if (busy && (req.startsWith("GET /stream") || req.startsWith("GET /jpg") || req.startsWith("GET /vga"))) {
    sendText(client, 409, "kamera sedang streaming ke layar; /scan tetap bisa dibuka");
  } else if (req.startsWith("GET /stream")) {
    serveStream(client);
  } else if (req.startsWith("GET /jpg")) {
    serveJpg(client);
  } else if (req.startsWith("GET /vga")) {
    serveVga(client, req);
  } else {
    sendText(client, 404, "not found");
  }
}

// ---------------------------------------------------------------------------
// Jaringan ke server (berjalan di netTask)
// ---------------------------------------------------------------------------
void addAuth(HTTPClient& http) {
  http.addHeader("Authorization", String("Bearer ") + DEVICE_TOKEN);
  http.addHeader("X-Device-Id", devId);
}

void addPollAuth(HTTPClient& http, const String& path) {
  addAuth(http);
  char timestamp[25];
  rfc3339Now(timestamp, sizeof(timestamp));
  String message = String(timestamp) + "\nGET\n" + path + "\n" + devId;
  char signature[65];
  hmacSha256Hex(DEVICE_TOKEN, message, signature);
  http.addHeader("X-Device-Timestamp", timestamp);
  http.addHeader("X-Device-Signature", signature);
}

bool sendPing() {
  HTTPClient http;
  http.setReuse(true);
  http.setTimeout(HTTP_TIMEOUT_MS);
  http.begin(net, String(BASE_URL) + "/api/v1/devices/ping");
  http.addHeader("Content-Type", "application/x-www-form-urlencoded");
  addAuth(http);
  int code = http.POST(String("device_id=") + devId);
  Serial.printf("[PING] HTTP %d\n", code);
  http.end();
  return code >= 200 && code < 300;
}

static void addDeviceSig(HTTPClient& http, const String& ts, const String& sig) {
  http.addHeader("X-Device-Id", devId);
  http.addHeader("X-Device-Timestamp", ts);
  http.addHeader("X-Device-Signature", sig);
}


bool sendPingToFace() {
  time_t now = time(nullptr);
  if (now < 1700000000) {                 // NTP belum sinkron (jam masih 1970)
    Serial.println("[PING] NTP belum sinkron");
    return false;
  }
  if (devSecret.length() != 64) {
    Serial.println("[PING] DEVICE_SECRET belum diisi (kirim: SECRET <64 hex>)");
    return false;
  }
  String ts  = String((uint32_t)now);
  String msg = ts + "\n" + devId + "\nping";
  char sig[65];
  hmacSha256Hex(devSecret, msg, sig);

  HTTPClient http;
  http.setReuse(true);
  http.setTimeout(HTTP_TIMEOUT_MS);
  http.begin(net, String(FACE_BASE_URL) + "/devices/ping");
  addDeviceSig(http, ts, sig);
  int code = http.POST((uint8_t*)nullptr, 0);   // tanpa body
  String body = http.getString();
  Serial.printf("[PING] HTTP %d %s\n", code, body.c_str());
  http.end();
  return code >= 200 && code < 300;
}

// Ambil angka setelah "key": di JSON sederhana; -1 bila tidak ada.
int jsonInt(const String& s, const char* key) {
  String k = String("\"") + key + "\"";
  int i = s.indexOf(k);
  if (i < 0) return -1;
  i = s.indexOf(':', i);
  return i < 0 ? -1 : s.substring(i + 1).toInt();
}

// Kirim frame preview ke server. Balasan: 204 = tidak ada wajah, atau 200 dengan
// {"iw":240,"ih":240,"x":..,"y":..,"w":..,"h":..} untuk wajah terbesar.
void postFace() {
  HTTPClient http;
  http.setReuse(true);
  http.setTimeout(HTTP_TIMEOUT_MS);
  http.begin(net, String(BASE_URL) + FACE_PATH);
  http.addHeader("Content-Type", "image/jpeg");
  addAuth(http);
  int code = http.POST(detBuf, detLen);
  if (code == 200) {
    String body = http.getString();
    int iw = jsonInt(body, "iw"), ih = jsonInt(body, "ih");
    int x = jsonInt(body, "x"), y = jsonInt(body, "y");
    int w = jsonInt(body, "w"), h = jsonInt(body, "h");
    if (iw > 0 && ih > 0 && w > 0 && h > 0 && x >= 0 && y >= 0) {
      faceX = x * 240 / iw;
      faceY = y * 240 / ih;
      faceW = w * 240 / iw;
      faceH = h * 240 / ih;
      faceStamp = millis();
    }
  } else if (code == 204) {
    faceW = 0;
  } else {
    Serial.printf("[FACE] HTTP %d\n", code);
  }
  http.end();
}

// Polling hasil akhir ke web service (SE) memakai scan_id. true = hasil final didapat
// (atau dihentikan karena error); out "lock" menandai scan tidak perlu diulang.
// Go memverifikasi Bearer DEVICE_TOKEN dan HMAC timestamp/method/path/device_id.
void pollResult(const String& scanId, bool& lock) {
  HTTPClient http;
  http.setReuse(true);
  http.setTimeout(HTTP_TIMEOUT_MS);
  String path = String(RESULT_PATH) + scanId;
  String url = String(BASE_URL) + path;
  unsigned long t0 = millis();
  unsigned long qrStarted = 0;
  bool qrShown = false;
  lock = true;
  while (qrShown ? millis() - qrStarted < POLL_QR_MAX_MS : millis() - t0 < POLL_MAX_MS) {
    http.begin(net, url);
    addPollAuth(http, path);
    int code = http.GET();
    String body = code > 0 ? http.getString() : "";
    http.end();
#if DEBUG_SCAN
    Serial.printf("[RESULT] HTTP %d %s\n", code, body.substring(0, 160).c_str());
#endif
    if (code == 200) {
      String state = jsonStr(body, "state");
      char name[32], nim[16], msg[64], qr[160];
      copyAscii(name, sizeof(name), jsonStr(body, "name"));
      copyAscii(nim, sizeof(nim), jsonStr(body, "nim"));
      copyAscii(msg, sizeof(msg), jsonStr(body, "message"));
      copyAscii(qr, sizeof(qr), jsonStr(body, "qr"));
      if (state == "pending" || state.length() == 0) {
        // belum ada hasil, lanjut polling
      } else if (state == "hadir") {
        setResult(RES_HADIR, name, nim, msg);
        return;
      } else if (state == "perlu_qr") {
        if (!qrShown) {
          if (!qr[0]) {
            setResult(RES_ERROR, "", "", "QR tidak tersedia");
            return;
          }
          setResult(RES_TWIN, "", "", "Verifikasi tambahan", qr);
          qrStarted = millis();
          qrShown = true;
        }
      } else if (state == "terlambat") {
        setResult(RES_LATE, name, nim, msg);
        return;
      } else if (state == "qr_kedaluwarsa") {
        setResult(RES_INFO, "", "", msg[0] ? msg : "QR kedaluwarsa");
        lock = false;
        return;
      } else if (state == "tidak_dikenali") {
        setResult(RES_UNKNOWN, "", "", "Wajah tidak terdaftar");
        lock = false;
        return;
      } else {                              // sudah_absen, bukan_jadwal, bukan_peserta_kelas, ...
        setResult(RES_INFO, name, nim, msg[0] ? msg : state.c_str());
        return;
      }
    } else if (code == 401 || code == 403) {
      setResult(RES_ERROR, "", "", "Web service menolak perangkat");
      return;
    }                                       // 404 / error jaringan: anggap belum ada, coba lagi
    vTaskDelay(POLL_INTERVAL_MS / portTICK_PERIOD_MS);
  }
  if (qrShown) setResult(RES_INFO, "", "", "QR belum diverifikasi");
  else setResult(RES_ERROR, "", "", "Hasil belum tersedia");
}

// Kirim scan ke methics-face: multipart + tanda tangan HMAC per perangkat.
void postScan() {
  bool failed = true;
  unsigned long retryMs = SCAN_RETRY_MS;
  if (!timeSynced()) {
    Serial.println("[SCAN] jam belum sinkron (NTP)");
    setResult(RES_ERROR, "", "", "Jam belum sinkron");
  } else if (devSecret.length() != 64) {
    Serial.println("[SCAN] DEVICE_SECRET belum diisi (kirim: SECRET <64 hex>)");
    setResult(RES_ERROR, "", "", "Secret belum diisi");
  } else {
    char framesHash[65];
    const uint8_t* bufs[SCAN_FRAMES];
    size_t lens[SCAN_FRAMES];
    for (int i = 0; i < scCount; i++) { bufs[i] = scBuf[i]; lens[i] = scLen[i]; }
    sha256Multi(bufs, lens, scCount, framesHash);

    const char* B = "----methicsCamBoundary7d9f";
    String head;
    auto field = [&](const char* name, const char* value) {
      head += String("--") + B + "\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n";
    };
    field("captured_at", scCapturedAt);      // field teks dulu, baru image
#if SCAN_LIVENESS_V2
    field("distance_cm", scDistance);
    field("flash", scFlash);
#endif
    String partHead[SCAN_FRAMES];
    String tail = String("--") + B + "--\r\n";
    size_t total = head.length() + tail.length();
    for (int i = 0; i < scCount; i++) {
      partHead[i] = String("--") + B + "\r\nContent-Disposition: form-data; name=\"image\"; filename=\"frame-" +
                    (i + 1) + ".jpg\"\r\nContent-Type: image/jpeg\r\n\r\n";
      total += partHead[i].length() + scLen[i] + 2;
    }
    uint8_t* body = (uint8_t*)(psramFound() ? ps_malloc(total) : malloc(total));
    if (!body) {
      Serial.println("[SCAN] memori tidak cukup untuk body");
      setResult(RES_ERROR, "", "", "Memori tidak cukup");
    } else {
      size_t off = 0;
      memcpy(body + off, head.c_str(), head.length());
      off += head.length();
      for (int i = 0; i < scCount; i++) {
        memcpy(body + off, partHead[i].c_str(), partHead[i].length());
        off += partHead[i].length();
        memcpy(body + off, scBuf[i], scLen[i]);
        off += scLen[i];
        memcpy(body + off, "\r\n", 2);
        off += 2;
      }
      memcpy(body + off, tail.c_str(), tail.length());

      int code = -1;
      String resp;
      for (int attempt = 0; attempt < 2; attempt++) {
        // Timestamp dan tanda tangan dibuat baru tiap kiriman (tanda tangan sama hanya diterima sekali).
        String ts = String((unsigned long)time(nullptr));
        String sts = stringToSign(ts, devId, scCapturedAt, scDistance, scFlash, framesHash);
        char signature[65];
        hmacSha256Hex(devSecret, sts, signature);
#if DEBUG_SCAN
        String dbg = sts;
        dbg.replace("\n", "|");
        Serial.printf("[SCAN] string_to_sign=%s\n[SCAN] signature=%s body=%u byte\n", dbg.c_str(), signature, (unsigned)total);
#endif
        net.stop();
        HTTPClient http;
        http.setReuse(false);
        http.setTimeout(SCAN_HTTP_TIMEOUT);
        http.begin(net, FACE_URL);
        http.addHeader("X-Device-Id", devId);
        http.addHeader("X-Device-Timestamp", ts);
        http.addHeader("X-Device-Signature", signature);
        http.addHeader("Content-Type", String("multipart/form-data; boundary=") + B);
        code = http.POST(body, total);
        resp = code > 0 ? http.getString() : "";
        http.end();
        Serial.printf("[SCAN] HTTP %d %s\n", code, code > 0 ? "" : HTTPClient::errorToString(code).c_str());
#if DEBUG_SCAN
        if (resp.length()) Serial.printf("[SCAN] balasan: %s\n", resp.substring(0, 300).c_str());
#endif
        if (code > 0 && !(code == 401 && jsonStr(resp, "detail") == "replayed_request")) break;
        net.stop();                          // koneksi gagal / replay: kirim ulang dengan timestamp baru
        vTaskDelay(300 / portTICK_PERIOD_MS);
      }
      free(body);

      String detail = jsonStr(resp, "detail");
      if (code == 200) {
        String status = jsonStr(resp, "status");
        if (status == "accepted") {
          String scanId = jsonStr(resp, "scan_id");
          Serial.printf("[SCAN] accepted scan_id=%s frames_used=%d\n", scanId.c_str(), jsonInt(resp, "frames_used"));
          bool lock = true;
          freeScanBuffers();                 // foto tidak diperlukan lagi selama polling
          pollResult(scanId, lock);
          failed = !lock;
        } else if (status == "retake") {
          char msg[64];
          copyAscii(msg, sizeof(msg), jsonStr(resp, "message"));
          Serial.printf("[SCAN] retake alasan=%s\n", jsonStr(resp, "reason").c_str());
          setResult(RES_RETAKE, "", "", msg[0] ? msg : "Ambil ulang foto");
          retryMs = RETAKE_RETRY_MS;
        } else {
          setResult(RES_ERROR, "", "", "Balasan tidak dikenal");
        }
      } else if (code == 401 && detail == "timestamp_out_of_range") {
        setResult(RES_ERROR, "", "", "Jam perangkat tidak sinkron");
      } else if (code == 401) {
        setResult(RES_ERROR, "", "", "Tanda tangan ditolak");
      } else if (code == 403) {
        setResult(RES_ERROR, "", "", detail == "device_disabled" ? "Perangkat dinonaktifkan" : "Perangkat belum terdaftar");
      } else if (code == 413) {
        setResult(RES_ERROR, "", "", "Foto terlalu besar");
      } else if (code == 400) {
        setResult(RES_ERROR, "", "", "Format request salah");
      } else if (code == 503) {
        setResult(RES_ERROR, "", "", "Layanan wajah tidak aktif");
      } else {
        setResult(RES_ERROR, "", "", "Server tidak terjangkau");
      }
    }
  }
  freeScanBuffers();
  if (failed) {
    if (scAttempts >= SCAN_MAX_ATTEMPTS) scLocked = true;
    scNextTry = millis() + retryMs;
    if (resCode != RES_RETAKE) scNextTry += RESULT_HOLD_MS;
  } else {
    scLocked = true;                       // jangan scan ulang orang yang sama
  }
  scState = SC_IDLE;
}

void netTask(void*) {
  unsigned long lastPing = 0, lastFace = 0;
  bool pinged = false, ntpStarted = false;
  for (;;) {
    if (WiFi.status() == WL_CONNECTED) {
      unsigned long now = millis();
      if (!ntpStarted) {
        configTime(0, 0, NTP_SERVER_1, NTP_SERVER_2);   // UTC; server memakai RFC3339 UTC
        ntpStarted = true;
      }
      if (scState == SC_SENDING) {
        postScan();
      } else if (detReady) {
        postFace();
        detReady = false;
        lastFace = millis();
      }
#if FACE_BOX_ENABLED
      if (streaming && scState == SC_IDLE && !detWant && !detReady && now - lastFace >= FACE_INTERVAL_MS) {
        detWant = true;
      }
#endif
      if (!pinged || now - lastPing >= PING_INTERVAL_MS) {
        sendPing();
        sendPingToFace();
        lastPing = now;
        pinged = true;
      }
    }
    vTaskDelay(20 / portTICK_PERIOD_MS);
  }
}

// ---------------------------------------------------------------------------
void wifiEnsure() {
  static unsigned long lastTry = 0;
  if (WiFi.status() == WL_CONNECTED) return;
  if (lastTry && millis() - lastTry < 10000) return;
  lastTry = millis();
  Serial.println("[WiFi] menyambung ulang...");
  WiFi.disconnect();
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
}

void setup() {
  Serial.begin(115200);
  loadIdentity();

  if (!cameraInit()) {
    delay(3000);
    ESP.restart();
  }
  // Flash dengan PWM pada channel/timer yang berbeda dari kamera (0/0).
  ledcAttachChannel(FLASH_PIN, 5000, 8, FLASH_LEDC_CHANNEL);
  flashSet(false);

#ifdef SERVER_ROOT_CA
  net.setCACert(SERVER_ROOT_CA);
#else
  Serial.println("[TLS] SERVER_ROOT_CA belum diatur; koneksi HTTPS akan gagal secara aman");
#endif

  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);                    // latensi lebih rendah untuk preview
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  unsigned long t = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t < 15000) delay(250);
  if (WiFi.status() == WL_CONNECTED) {
    Serial.printf("[WiFi] tersambung, IP kamera: %s\n", WiFi.localIP().toString().c_str());
  } else {
    Serial.println("[WiFi] belum tersambung");
  }

  Serial.printf("[ID] device_id=%s secret=%s\n", devId.c_str(),
                devSecret.length() == 64 ? "ada" : "BELUM ADA (kirim: SECRET <64 hex>)");
  selfTest();

  detBuf = (uint8_t*)(psramFound() ? ps_malloc(DET_MAX) : malloc(DET_MAX));
  if (!detBuf) Serial.println("[MEM] gagal alokasi buffer deteksi");
  server.begin();

#if ENABLE_SERVER
  xTaskCreatePinnedToCore(netTask, "net", 16384, NULL, 1, NULL, 0);
#else
  Serial.println("[CFG] ENABLE_SERVER=0: hanya preview");
#endif
}

void loop() {
  serialSetup();
#if DEBUG_HEAP
  static unsigned long lastMem = 0;
  if (millis() - lastMem > 5000) {
    lastMem = millis();
    Serial.printf("[MEM] heap=%u (min %u) psram=%u rssi=%d\n", (unsigned)ESP.getFreeHeap(),
                  (unsigned)ESP.getMinFreeHeap(), (unsigned)ESP.getFreePsram(), WiFi.RSSI());
  }
#endif
  wifiEnsure();
  if (WiFi.status() != WL_CONNECTED) {
    delay(200);
    return;
  }
  if (!mdnsOk) {
    mdnsOk = MDNS.begin(MDNS_NAME);
    if (mdnsOk) MDNS.addService("http", "tcp", 80);
  }
  WiFiClient client = server.available();
  if (client) {
    handleHttp(client);
    client.stop();
  }
  delay(2);
}
