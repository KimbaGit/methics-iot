/*
  Layar preview kamera — ESP32 + TFT 2.8" ILI9341 (TFT_eSPI) + HC-SR04 + buzzer

  Cara kerja:
    - Standby: backlight mati. Bila ada orang dalam DETECT_CM, backlight
      menyala, buzzer berbunyi, dan layar menampilkan gambar langsung dari
      ESP32-CAM. Layar mati lagi ON_TIME_MS setelah deteksi terakhir.
    - Gambar diterima sebagai stream MJPEG: satu koneksi
      GET http://<ip-cam>/stream?k=PREVIEW_KEY, frame JPEG datang
      terus-menerus, di-decode dengan TJpg_Decoder lalu digambar ke TFT.
    - Alamat kamera dicari lewat mDNS (esp32cam.local). Bila mDNS tidak jalan
      di jaringanmu, isi CAM_IP di secrets.h.
    - Selama Wi-Fi belum tersambung layar menulis "Menyambung Wi-Fi".
    - Heartbeat POST /api/v1/devices/ping tiap PING_INTERVAL_MS.
    - Hasil absensi dikirim kamera lewat header stream (X-Res, X-Seq, X-Name,
      X-Nim, X-Msg) dan ditampilkan di bawah preview:
        HADIR (hijau, nama + NIM, 1 bip panjang), tidak terdaftar (oranye, 3 bip),
        wajah tidak terbaca (kuning, 2 bip), perlu ditinjau (biru), error (merah).
      Mahasiswa kembar -> layar penuh menampilkan kode QR (30 dtk per window,
      sama dengan esp32_qr_display) untuk dipindai dengan HP.

  secrets.h (folder yang sama): WIFI_SSID, WIFI_PASSWORD, DEVICE_TOKEN,
  PREVIEW_KEY, SERVER_ROOT_CA, dan opsional CAM_IP.

  Library tambahan: "TJpg_Decoder" (Bodmer).
  Saran: di User_Setup.h TFT_eSPI set SPI_FREQUENCY 40000000 agar gambar lancar.
*/
#include <SPI.h>
#include <TFT_eSPI.h>
#include <TJpg_Decoder.h>
#include <WiFi.h>
#include <ESPmDNS.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <time.h>
#include "mbedtls/md.h"
#include "qrcode.h"                        // bawaan core ESP32 (esp_qrcode)

#if __has_include("secrets.h")
#include "secrets.h"
#else
#error "Buat secrets.h berisi WIFI_SSID, WIFI_PASSWORD, DEVICE_TOKEN, PREVIEW_KEY."
#endif

#ifndef PREVIEW_KEY
#error "Tambahkan #define PREVIEW_KEY \"...\" di secrets.h (sama dengan di ESP32-CAM)."
#endif

// ---- Server & identitas ----
#define BASE_URL         "https://dash.algorithmics.web.id"   // tanpa garis miring di akhir
#define DEVICE_ID        "ESP32-QR-A1"
#define HTTP_TIMEOUT_MS  6000
#define PING_INTERVAL_MS 60000UL
#define NTP_SERVER_1     "pool.ntp.org"
#define NTP_SERVER_2     "time.google.com"
#define QR_WINDOW_SEC    30               // sama dengan api.QRWindow
#define QR_SHOW_SEC      60               // lama layar QR (kembar) ditampilkan
#define RESULT_SHOW_MS   4500UL           // lama banner hasil ditampilkan

// ---- Kamera ----
#define CAM_HOST         "esp32cam"       // -> esp32cam.local
#define PREVIEW_Y        0
#define PREVIEW_H        240              // 240 untuk FRAMESIZE_240X240; 176 untuk HQVGA
#define JPG_MAX          45056
#define MAX_FAILS        5

// ---- Layar ----
#define ROT 2                             // 0/2 = portrait 240 x 320
#define TFT_INVERT_MODE  1                // -1 biarkan, 0 = INVOFF, 1 = INVON (SELURUH layar)
#define PREVIEW_INVERT    0               // 1 = balik warna gambar kamera saja (software)
#define PREVIEW_ENHANCE    1              // 1 = perbaiki warna gambar di sisi layar (gamma, kontras, saturasi)
#define PREVIEW_GAMMA      0.85f          // < 1 lebih terang; coba 0.45 .. 0.8
#define PREVIEW_CONTRAST   1.0f           // 1.0 = tanpa perubahan
#define PREVIEW_R_GAIN     1.00f          // penguat kanal merah; naikkan bila kulit tampak kebiruan/pucat
#define PREVIEW_G_GAIN     1.00f
#define PREVIEW_B_GAIN     1.00f          // turunkan bila gambar terlalu biru
#define PREVIEW_SATURATION 1.0f           // 1.0 = tanpa perubahan; 0 = hitam-putih
#define FACE_BOX_COLOR     TFT_GREEN      // warna kotak panduan saat "tahan posisi"
#define GUIDE_X            50             // kotak panduan statis (koordinat preview 240x240)
#define GUIDE_Y            35             // samakan dengan sketch ESP32-CAM
#define GUIDE_W            140
#define GUIDE_H            170
#define SHOW_COLOR_TEST    0              // 1 = tampilkan strip uji warna di bawah gambar (matikan bila sudah benar)
#define TITLE_Y          262
#define STATUS_Y         300

// ---- Sensor ultrasonic ----
#define TRIG_PIN 26
#define ECHO_PIN 27
#define DETECT_CM           30
#define ON_TIME_MS      20000UL
#define MEASURE_INTERVAL   100UL
#define CONFIRM_HITS         2

// ---- Buzzer ----
#define BUZZER_PIN       22
#define BUZZER_ON_LEVEL  HIGH
#define BEEP_COUNT   2
#define BEEP_ON_MS   120
#define BEEP_OFF_MS  100
#define DEBUG_SERIAL 1

#ifndef TFT_BL
#define TFT_BL 32
#endif
#ifndef TFT_BACKLIGHT_ON
#define TFT_BACKLIGHT_ON HIGH
#endif

TFT_eSPI tft = TFT_eSPI();
bool screenOn = false;
unsigned long lastDetect = 0;
unsigned long lastMeasure = 0;
uint8_t hits = 0;

uint8_t beepsLeft = 0;
bool beepOn = false;
unsigned long beepTimer = 0;

volatile uint32_t camIpRaw = 0;           // 0 = alamat kamera belum diketahui
uint8_t* jpgBuf = nullptr;
const char* shownStatus = nullptr;
int failCount = 0;

WiFiClient stream;
bool streamOpen = false;
unsigned long lastOpenTry = 0;

// ---------------------------------------------------------------------------
// Buzzer
// ---------------------------------------------------------------------------
void buzzerInit() {
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, !BUZZER_ON_LEVEL);
}

void buzzerWrite(bool on) {
  digitalWrite(BUZZER_PIN, on ? BUZZER_ON_LEVEL : !BUZZER_ON_LEVEL);
}

unsigned long beepOnMs = BEEP_ON_MS, beepOffMs = BEEP_OFF_MS;

void startBeep(unsigned long now, uint8_t count = BEEP_COUNT,
               unsigned long onMs = BEEP_ON_MS, unsigned long offMs = BEEP_OFF_MS) {
  beepsLeft = count;
  beepOnMs = onMs;
  beepOffMs = offMs;
  beepOn = false;
  beepTimer = now - offMs;
}

void updateBeep(unsigned long now) {
  if (beepsLeft == 0 && !beepOn) return;
  if (!beepOn) {
    if (now - beepTimer >= beepOffMs) {
      buzzerWrite(true);
      beepOn = true;
      beepTimer = now;
    }
  } else if (now - beepTimer >= beepOnMs) {
    buzzerWrite(false);
    beepOn = false;
    beepTimer = now;
    if (beepsLeft > 0) beepsLeft--;
  }
}

// ---------------------------------------------------------------------------
// Layar
// ---------------------------------------------------------------------------
void setBacklight(bool on) {
  digitalWrite(TFT_BL, on ? TFT_BACKLIGHT_ON : !TFT_BACKLIGHT_ON);
  screenOn = on;
}

#if PREVIEW_ENHANCE
uint8_t lut8[256];
const int R_Q = (int)(PREVIEW_R_GAIN * 256.0f);
const int G_Q = (int)(PREVIEW_G_GAIN * 256.0f);
const int B_Q = (int)(PREVIEW_B_GAIN * 256.0f);
const int SAT_Q = (int)(PREVIEW_SATURATION * 256.0f);

static inline int clamp8(int v) { return v < 0 ? 0 : (v > 255 ? 255 : v); }

void buildLut() {
  for (int i = 0; i < 256; i++) {
    float v = powf(i / 255.0f, PREVIEW_GAMMA);
    v = (v - 0.5f) * PREVIEW_CONTRAST + 0.5f;
    if (v < 0) v = 0;
    if (v > 1) v = 1;
    lut8[i] = (uint8_t)(v * 255.0f + 0.5f);
  }
}
#endif

// Dipanggil TJpg_Decoder untuk tiap blok hasil decode.
bool tftOutput(int16_t x, int16_t y, uint16_t w, uint16_t h, uint16_t* bitmap) {
  if (y >= tft.height()) return false;
#if PREVIEW_INVERT
  for (uint32_t i = 0; i < (uint32_t)w * h; i++) bitmap[i] = ~bitmap[i];
#endif
#if PREVIEW_ENHANCE
  for (uint32_t i = 0; i < (uint32_t)w * h; i++) {
    uint16_t px = bitmap[i];
    int r = (px >> 11) & 0x1F; r = (r << 3) | (r >> 2);
    int g = (px >> 5) & 0x3F;  g = (g << 2) | (g >> 4);
    int b = px & 0x1F;         b = (b << 3) | (b >> 2);
    r = clamp8((r * R_Q) >> 8);
    g = clamp8((g * G_Q) >> 8);
    b = clamp8((b * B_Q) >> 8);
    int y = (77 * r + 150 * g + 29 * b) >> 8;
    r = lut8[clamp8(y + (((r - y) * SAT_Q) >> 8))];
    g = lut8[clamp8(y + (((g - y) * SAT_Q) >> 8))];
    b = lut8[clamp8(y + (((b - y) * SAT_Q) >> 8))];
    bitmap[i] = ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3);
  }
#endif
  tft.pushImage(x, y, w, h, bitmap);
  return true;
}

#if SHOW_COLOR_TEST
// Baris atas digambar dengan fillRect, baris bawah dengan pushImage (jalur yang
// sama dengan gambar kamera). Urutan yang benar: merah, hijau, biru, putih, kuning.
void drawColorTest() {
  static uint16_t patch[48 * 18];
  const uint16_t cols[5] = {TFT_RED, TFT_GREEN, TFT_BLUE, TFT_WHITE, TFT_YELLOW};
  for (int i = 0; i < 5; i++) {
    tft.fillRect(i * 48, 244, 48, 18, cols[i]);
    for (int k = 0; k < 48 * 18; k++) patch[k] = cols[i];
    tft.pushImage(i * 48, 264, 48, 18, patch);
  }
}
#endif

void drawLayout() {
  tft.fillScreen(TFT_BLACK);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.setTextDatum(MC_DATUM);
#if SHOW_COLOR_TEST
  drawColorTest();
#else
  tft.drawString("Absensi Wajah", tft.width() / 2, TITLE_Y, 4);
#endif
  shownStatus = nullptr;
}

// Teks status di bawah judul; hanya digambar ulang bila berubah.
void setStatus(const char* s) {
  if (shownStatus && strcmp(shownStatus, s) == 0) return;
  shownStatus = s;
  int top = STATUS_Y - 15;
  tft.fillRect(0, top, tft.width(), tft.height() - top, TFT_BLACK);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.setTextDatum(MC_DATUM);
  tft.drawString(s, tft.width() / 2, STATUS_Y, 2);
}

// ---------------------------------------------------------------------------
// Hasil absensi & QR (kembar)
// ---------------------------------------------------------------------------
enum { RES_NONE = 0, RES_CHECKING = 1, RES_HADIR = 2, RES_UNKNOWN = 3, RES_NOFACE = 4,
       RES_REVIEW = 5, RES_TWIN = 6, RES_ERROR = 7, RES_RETAKE = 8, RES_INFO = 9,
       RES_LATE = 10 };

int hdrRes = 0, hdrSeq = 0, hdrHold = 0;
int lastHold = -1;                // dari header stream
char hdrName[32] = "", hdrNim[16] = "", hdrMsg[64] = "";
char hdrQr[160] = "";                    // isi QR dari web service (bila ada)
char qrText[160] = "";
bool qrExternal = false;
int lastSeq = -1;
bool resultActive = false;
unsigned long resultUntil = 0;
uint16_t resultColor = TFT_GREEN;
volatile bool timeOk = false;
bool qrMode = false;
unsigned long qrUntil = 0;
long long shownWindow = -1;
int shownBarSec = -1;

void drawFooter() {                        // area judul/status di bawah preview
  int top = PREVIEW_Y + PREVIEW_H;
  tft.fillRect(0, top, tft.width(), tft.height() - top, TFT_BLACK);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);
  tft.setTextDatum(MC_DATUM);
#if SHOW_COLOR_TEST
  drawColorTest();
#else
  tft.drawString("Absensi Wajah", tft.width() / 2, TITLE_Y, 4);
#endif
  shownStatus = nullptr;
}

void qrCodeFor(long long window, char out[17]) {
  static const char* hex = "0123456789abcdef";
  char message[96];
  int len = snprintf(message, sizeof(message), "qr\n%s\n%lld", DEVICE_ID, window);
  uint8_t digest[32];
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                  (const uint8_t*)DEVICE_TOKEN, strlen(DEVICE_TOKEN),
                  (const uint8_t*)message, len, digest);
  for (int i = 0; i < 8; i++) {
    out[i * 2] = hex[digest[i] >> 4];
    out[i * 2 + 1] = hex[digest[i] & 0x0F];
  }
  out[16] = '\0';
}

int qrAreaSize() { return min(tft.width(), tft.height()) ; }

void qrDisplay(esp_qrcode_handle_t qr) {
  int size = esp_qrcode_get_size(qr);
  const int quiet = 4;
  int total = size + quiet * 2;
  int area = qrAreaSize();
  int scale = area / total;
  if (scale < 1) scale = 1;
  int px = total * scale;
  int x0 = (tft.width() - px) / 2;
  int y0 = (area - px) / 2;
  tft.fillRect(0, 0, tft.width(), area, TFT_WHITE);
  for (int y = 0; y < size; y++)
    for (int x = 0; x < size; x++)
      if (esp_qrcode_get_module(qr, x, y))
        tft.fillRect(x0 + (x + quiet) * scale, y0 + (y + quiet) * scale, scale, scale, TFT_BLACK);
}

void drawQrCaption() {
  int top = qrAreaSize();
  tft.fillRect(0, top, tft.width(), tft.height() - top, TFT_WHITE);
  tft.setTextColor(TFT_BLACK, TFT_WHITE);
  tft.setTextDatum(TC_DATUM);
  tft.drawString("Verifikasi tambahan", tft.width() / 2, top + 6, 2);
  tft.drawString("Pindai QR dengan HP", tft.width() / 2, top + 28, 4);
}

void drawQrBar(int secLeft) {
  int y = tft.height() - 12, w = tft.width() - 20;
  tft.fillRect(10, y, w, 6, TFT_LIGHTGREY);
  tft.fillRect(10, y, w * secLeft / QR_WINDOW_SEC, 6, TFT_DARKGREEN);
}

void updateQR() {
  if (qrExternal) {                        // QR statis dari web service (scan-flow: perlu_qr)
    if (shownWindow != -3) {
      tft.fillScreen(TFT_WHITE);
      esp_qrcode_config_t cfg = ESP_QRCODE_CONFIG_DEFAULT();
      cfg.display_func = qrDisplay;
      cfg.max_qrcode_version = 10;
      cfg.qrcode_ecc_level = ESP_QRCODE_ECC_LOW;
      esp_qrcode_generate(&cfg, qrText);
      drawQrCaption();
      shownWindow = -3;
    }
    return;
  }
  if (!timeOk) {
    if (shownWindow != -2) {
      tft.fillScreen(TFT_WHITE);
      tft.setTextColor(TFT_BLACK, TFT_WHITE);
      tft.setTextDatum(MC_DATUM);
      tft.drawString("Menyiapkan QR...", tft.width() / 2, tft.height() / 2, 4);
      shownWindow = -2;
    }
    return;
  }
  time_t now = time(nullptr);
  long long window = (long long)now / QR_WINDOW_SEC;
  if (window != shownWindow) {
    char code[17];
    qrCodeFor(window, code);
    char url[192];
    snprintf(url, sizeof(url), "%s/absen?d=%s&w=%lld&c=%s", BASE_URL, DEVICE_ID, window, code);
    if (shownWindow == -2 || shownWindow == -1) tft.fillScreen(TFT_WHITE);
    esp_qrcode_config_t cfg = ESP_QRCODE_CONFIG_DEFAULT();
    cfg.display_func = qrDisplay;
    cfg.max_qrcode_version = 10;
    cfg.qrcode_ecc_level = ESP_QRCODE_ECC_LOW;
    esp_qrcode_generate(&cfg, url);
    drawQrCaption();
    shownWindow = window;
    shownBarSec = -1;
  }
  int secLeft = QR_WINDOW_SEC - (int)(now % QR_WINDOW_SEC);
  if (secLeft != shownBarSec) {
    drawQrBar(secLeft);
    shownBarSec = secLeft;
  }
}

void startQr() {
  qrMode = true;
  qrExternal = hdrQr[0] != 0;              // QR dari web service; bila kosong pakai QR lokal
  strlcpy(qrText, hdrQr, sizeof(qrText));
  resultActive = false;
  qrUntil = millis() + QR_SHOW_SEC * 1000UL;
  shownWindow = -1;
  tft.fillScreen(TFT_WHITE);
  startBeep(millis(), 2, 150, 120);
}

void showResult(int code) {
  if (code == RES_TWIN) { startQr(); return; }
  qrMode = false;
  qrExternal = false;
  uint16_t bg, fg = TFT_WHITE;
  const char* title;
  const char* line2 = hdrMsg;
  uint8_t n = 1; unsigned long onMs = 120, offMs = 100;
  switch (code) {
    case RES_HADIR:   bg = TFT_DARKGREEN; resultColor = TFT_GREEN;  title = "HADIR";           n = 1; onMs = 500; break;
    case RES_LATE:    bg = TFT_ORANGE;    resultColor = TFT_ORANGE; title = "TERLAMBAT";       fg = TFT_BLACK; n = 2; break;
    case RES_UNKNOWN: bg = TFT_ORANGE;    resultColor = TFT_ORANGE; title = "TIDAK DIKENALI";  fg = TFT_BLACK; n = 3; break;
    case RES_NOFACE:  bg = TFT_YELLOW;    resultColor = TFT_YELLOW; title = "WAJAH TIDAK TERBACA"; fg = TFT_BLACK; line2 = "Hadap kamera, coba lagi"; n = 2; break;
    case RES_REVIEW:  bg = TFT_NAVY;      resultColor = TFT_CYAN;   title = "DITINJAU PETUGAS"; n = 2; onMs = 250; break;
    case RES_RETAKE:  bg = TFT_YELLOW;    resultColor = TFT_YELLOW; title = "ULANGI FOTO";   fg = TFT_BLACK; n = 2; break;
    case RES_INFO:    bg = 0x4208;        resultColor = TFT_LIGHTGREY; title = "INFO";         n = 1; onMs = 250; break;
    default:          bg = TFT_MAROON;    resultColor = TFT_RED;    title = "GAGAL";           n = 1; onMs = 800; break;
  }
  int top = PREVIEW_Y + PREVIEW_H + 2;
  tft.fillRect(0, top, tft.width(), tft.height() - top, bg);
  tft.setTextColor(fg, bg);
  tft.setTextDatum(MC_DATUM);
  int cx = tft.width() / 2;
  tft.drawString(title, cx, top + 18, strlen(title) > 14 ? 2 : 4);
  if (code == RES_HADIR || code == RES_LATE) {
    tft.drawString(hdrName, cx, top + 44, strlen(hdrName) > 14 ? 2 : 4);
    tft.drawString(hdrNim, cx, top + 66, 2);
  } else {
    tft.drawString(line2, cx, top + 46, 2);
    if (code == RES_REVIEW && hdrName[0]) tft.drawString(hdrName, cx, top + 66, 2);
  }
  resultActive = true;
  resultUntil = millis() + RESULT_SHOW_MS;
  shownStatus = nullptr;
  startBeep(millis(), n, onMs, offMs);
}

void handleResultHeaders() {
  unsigned long now = millis();
  if (hdrRes >= RES_HADIR && hdrSeq != lastSeq) {
    lastSeq = hdrSeq;
    showResult(hdrRes);
  }
  if (resultActive && now > resultUntil) {
    resultActive = false;
    drawFooter();
  }
  if (qrMode && now > qrUntil) {
    qrMode = false;
    drawLayout();
  }
}

// ---------------------------------------------------------------------------
// Stream MJPEG dari kamera
// ---------------------------------------------------------------------------
void closeStream() {
  lastSeq = -1;
  if (streamOpen) {
    stream.stop();
    streamOpen = false;
  }
}

// ---------------------------------------------------------------------------
// Layanan jarak untuk ESP32-CAM (liveness): GET /dist?k=PREVIEW_KEY -> median 5 pembacaan HC-SR04 (cm)
// ---------------------------------------------------------------------------
float readDistanceCm();
WiFiServer distServer(80);

// Dipanggil saat menunggu data stream, supaya permintaan dari CAM tetap terlayani.
void serviceDist() {
  WiFiClient c = distServer.available();
  if (!c) return;
  char line[96];
  size_t n = 0;
  unsigned long t = millis();
  while (millis() - t < 200 && c.connected()) {
    if (c.available()) {
      int ch = c.read();
      if (ch == '\n') break;
      if (ch != '\r' && n < sizeof(line) - 1) line[n++] = (char)ch;
    } else {
      delay(1);
    }
  }
  line[n] = 0;
  if (!strstr(line, "GET /dist") || !strstr(line, "k=" PREVIEW_KEY)) {
    c.print("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    c.stop();
    return;
  }
  float v[5];
  int m = 0;
  for (int i = 0; i < 5; i++) {            // 5 pembacaan, jarak 25 ms
    float d = readDistanceCm();
    if (d >= 5.0f && d <= 100.0f) v[m++] = d;
    delay(25);
  }
  char body[12] = "";
  if (m >= 3) {                            // urutkan lalu ambil median
    for (int i = 1; i < m; i++) {
      float k = v[i]; int j = i - 1;
      while (j >= 0 && v[j] > k) { v[j + 1] = v[j]; j--; }
      v[j + 1] = k;
    }
    snprintf(body, sizeof(body), "%.1f", v[m / 2]);
  }
#if DEBUG_SERIAL
  Serial.printf("[DIST] %d pembacaan valid -> \"%s\"\n", m, body);
#endif
  c.printf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
           (unsigned)strlen(body), body);
  c.stop();
}

// Baca satu baris dari stream dengan batas waktu sendiri.
bool streamLine(char* buf, size_t max, unsigned long ms) {
  size_t n = 0;
  unsigned long t = millis();
  while (millis() - t < ms) {
    if (stream.available()) {
      int ch = stream.read();
      if (ch < 0) continue;
      if (ch == '\n') {
        buf[n] = 0;
        return true;
      }
      if (ch != '\r' && n < max - 1) buf[n++] = (char)ch;
    } else if (!stream.connected()) {
      break;
    } else {
      serviceDist();
      delay(1);
    }
  }
  buf[n] = 0;
  return false;
}

// Baca tepat len byte ke buf dengan batas waktu sendiri.
bool streamBytes(uint8_t* buf, int len, unsigned long ms) {
  int got = 0;
  unsigned long t = millis();
  while (got < len && millis() - t < ms) {
    int avail = stream.available();
    if (avail > 0) {
      int n = stream.read(buf + got, avail < (len - got) ? avail : (len - got));
      if (n > 0) {
        got += n;
        t = millis();
      }
    } else if (!stream.connected()) {
      break;
    } else {
      serviceDist();
      delay(1);
    }
  }
  return got == len;
}

bool openStream() {
  IPAddress ip(camIpRaw);
  stream.stop();
  if (!stream.connect(ip, 80, 2000)) {
    Serial.printf("[STREAM] gagal konek ke %s:80\n", ip.toString().c_str());
    return false;
  }
  stream.setNoDelay(true);
  stream.printf("GET /stream?k=%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
                PREVIEW_KEY, ip.toString().c_str());
  char line[96];
  bool got = streamLine(line, sizeof(line), 4000);
  if (!got || !strstr(line, " 200")) {
    Serial.printf("[STREAM] ditolak (ada balasan=%d, connected=%d): \"%s\"\n",
                  got, stream.connected(), line);
    stream.stop();
    return false;
  }
  for (int i = 0; i < 16; i++) {           // lewati header sampai baris kosong
    if (!streamLine(line, sizeof(line), 2000)) break;
    if (line[0] == 0) {
      Serial.println("[STREAM] tersambung");
      return true;
    }
  }
  stream.stop();
  return false;
}

// Membaca satu frame ke jpgBuf. Mengembalikan panjang JPEG, atau -1 bila gagal.
int faceX = 0, faceY = 0, faceW = 0, faceH = 0;   // dari header X-Face; W=0 -> tidak ada

static const char* hv(const char* l, int off) {
  l += off;
  while (*l == ' ') l++;
  return l;
}

int readFrame() {
  faceW = 0;
  hdrRes = 0;
  hdrHold = 0;
  hdrName[0] = hdrNim[0] = hdrMsg[0] = hdrQr[0] = 0;
  char line[200];
  int len = -1;
  for (int i = 0; i < 18; i++) {
    if (!streamLine(line, sizeof(line), 3000)) return -1;
    if (line[0] == 0) {
      if (len > 0) break;                  // akhir header bagian
      continue;                            // sisa CRLF dari frame sebelumnya
    }
    if (strncmp(line, "Content-Length:", 15) == 0) len = atoi(line + 15);
    else if (strncmp(line, "X-Res:", 6) == 0) hdrRes = atoi(line + 6);
    else if (strncmp(line, "X-Hold:", 7) == 0) hdrHold = atoi(line + 7);
    else if (strncmp(line, "X-Seq:", 6) == 0) hdrSeq = atoi(line + 6);
    else if (strncmp(line, "X-Name:", 7) == 0) strlcpy(hdrName, hv(line, 7), sizeof(hdrName));
    else if (strncmp(line, "X-Nim:", 6) == 0) strlcpy(hdrNim, hv(line, 6), sizeof(hdrNim));
    else if (strncmp(line, "X-Qr:", 5) == 0) strlcpy(hdrQr, hv(line, 5), sizeof(hdrQr));
    else if (strncmp(line, "X-Msg:", 6) == 0) strlcpy(hdrMsg, hv(line, 6), sizeof(hdrMsg));
    else if (strncmp(line, "X-Face:", 7) == 0) {
      int a, b, c, d;
      if (sscanf(line + 7, " %d,%d,%d,%d", &a, &b, &c, &d) == 4 && c > 0 && d > 0) {
        faceX = a; faceY = b; faceW = c; faceH = d;
      }
    }
  }
  if (len <= 0 || len > JPG_MAX) {
    Serial.printf("[STREAM] ukuran frame tidak valid: %d\n", len);
    return -1;
  }
  if (!streamBytes(jpgBuf, len, 3000)) return -1;
  return len;
}

void updatePreview() {
  if (!screenOn) {
    closeStream();
    return;
  }
  if (WiFi.status() != WL_CONNECTED) {
    closeStream();
    setStatus("Menyambung Wi-Fi");
    return;
  }
  if (camIpRaw == 0) {
    closeStream();
    setStatus("Mencari kamera...");
    return;
  }

  unsigned long now = millis();
  if (!streamOpen) {
    if (now - lastOpenTry < 1000) return;
    lastOpenTry = now;
    setStatus("Menghubungkan kamera...");
    if (openStream()) {
      streamOpen = true;
      failCount = 0;
    } else if (++failCount >= MAX_FAILS) {
      failCount = 0;
      camIpRaw = 0;                        // cari ulang alamat kamera
      setStatus("Kamera tidak merespons");
    }
    return;
  }

  int len = readFrame();
  if (len > 0) {
    handleResultHeaders();
    if (qrMode) {
      updateQR();                          // frame dibuang, koneksi tetap hidup
    } else {
      tft.startWrite();
      TJpgDec.drawJpg(0, PREVIEW_Y, jpgBuf, len);
      if (!resultActive) {                 // kotak panduan statis: putih, hijau saat ditahan
        uint16_t gc = (hdrHold > 0 && hdrRes != RES_CHECKING) ? FACE_BOX_COLOR : TFT_WHITE;
        tft.drawRoundRect(GUIDE_X, PREVIEW_Y + GUIDE_Y, GUIDE_W, GUIDE_H, 12, gc);
        tft.drawRoundRect(GUIDE_X + 1, PREVIEW_Y + GUIDE_Y + 1, GUIDE_W - 2, GUIDE_H - 2, 11, gc);
      }
      if (resultActive) {
        for (int i = 0; i < 4; i++)
          tft.drawRect(i, PREVIEW_Y + i, tft.width() - 2 * i, PREVIEW_H - 2 * i, resultColor);
      }
      tft.endWrite();
      if (!resultActive) {
        if (hdrRes == RES_CHECKING) setStatus("Memverifikasi...");
        else if (hdrHold > 0) setStatus("Tahan posisi...");
        else setStatus("Posisikan wajah di kotak");
        int hv2 = (hdrRes == RES_CHECKING) ? 0 : hdrHold;
        if (hv2 != lastHold) {             // bilah kemajuan tipis tepat di bawah preview
          lastHold = hv2;
          int by = PREVIEW_Y + PREVIEW_H + 1;
          tft.fillRect(20, by, 200, 4, TFT_BLACK);
          tft.fillRect(20, by, 200 * hv2 / 100, 4, FACE_BOX_COLOR);
        }
      } else {
        lastHold = -1;
      }
    }
    failCount = 0;
  } else {
#if DEBUG_SERIAL
    Serial.println("[STREAM] frame gagal, tutup & sambung ulang");
#endif
    closeStream();
  }
}

// ---------------------------------------------------------------------------
// Jaringan (task terpisah di core 0)
// ---------------------------------------------------------------------------
bool wifiEnsure(unsigned long timeoutMs) {
  if (WiFi.status() == WL_CONNECTED) return true;
  WiFi.disconnect();
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  unsigned long t = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t < timeoutMs) delay(250);
  return WiFi.status() == WL_CONNECTED;
}

void resolveCam() {
#ifdef CAM_IP
  IPAddress ip;
  if (ip.fromString(CAM_IP)) camIpRaw = (uint32_t)ip;
#else
  IPAddress ip = MDNS.queryHost(CAM_HOST, 2000);
  if ((uint32_t)ip != 0) {
    camIpRaw = (uint32_t)ip;
    Serial.printf("[CAM] ditemukan di %s\n", ip.toString().c_str());
  } else {
    Serial.println("[CAM] belum ditemukan lewat mDNS");
  }
#endif
}

bool sendPing() {
  String url = String(BASE_URL) + "/api/v1/devices/ping";
  HTTPClient http;
  WiFiClient plain;
  WiFiClientSecure secure;
  if (url.startsWith("https")) {
#ifdef SERVER_ROOT_CA
    secure.setCACert(SERVER_ROOT_CA);
#else
    Serial.println("[TLS] SERVER_ROOT_CA belum diatur; heartbeat HTTPS akan gagal secara aman");
#endif
    http.begin(secure, url);
  } else {
    http.begin(plain, url);
  }
  http.setTimeout(HTTP_TIMEOUT_MS);
  http.addHeader("Content-Type", "application/x-www-form-urlencoded");
  http.addHeader("Authorization", String("Bearer ") + DEVICE_TOKEN);
  http.addHeader("X-Device-Id", DEVICE_ID);
  int code = http.POST(String("device_id=") + DEVICE_ID);
  Serial.printf("[PING] HTTP %d\n", code);
  http.end();
  return code >= 200 && code < 300;
}

void netTask(void*) {
  unsigned long lastPing = 0;
  bool pinged = false;
  bool mdnsOk = false;
  for (;;) {
    if (wifiEnsure(10000)) {
      if (!mdnsOk) mdnsOk = MDNS.begin("esp32tft");
      if (camIpRaw == 0) resolveCam();
      if (!timeOk) {
        static bool ntpStarted = false;
        if (!ntpStarted) { configTime(0, 0, NTP_SERVER_1, NTP_SERVER_2); ntpStarted = true; }
        if (time(nullptr) >= 1700000000) { timeOk = true; Serial.println("[NTP] tersinkron"); }
      }
      unsigned long now = millis();
      if (!pinged || now - lastPing >= PING_INTERVAL_MS) {
        sendPing();
        lastPing = now;
        pinged = true;
      }
    } else {
      Serial.println("[WiFi] gagal tersambung");
    }
    vTaskDelay(1000 / portTICK_PERIOD_MS);
  }
}

// ---------------------------------------------------------------------------
// Sensor
// ---------------------------------------------------------------------------
float readDistanceCm() {
  digitalWrite(TRIG_PIN, LOW);
  delayMicroseconds(2);
  digitalWrite(TRIG_PIN, HIGH);
  delayMicroseconds(10);
  digitalWrite(TRIG_PIN, LOW);
  unsigned long duration = pulseIn(ECHO_PIN, HIGH, 30000UL);
  if (duration == 0) return -1;
  return duration * 0.0343f / 2.0f;
}

// ---------------------------------------------------------------------------
void setup() {
  Serial.begin(115200);
  pinMode(TRIG_PIN, OUTPUT);
  pinMode(ECHO_PIN, INPUT);
  digitalWrite(TRIG_PIN, LOW);
  buzzerInit();
  pinMode(TFT_BL, OUTPUT);
  tft.init();
  tft.setRotation(ROT);
#if TFT_INVERT_MODE >= 0
  tft.invertDisplay(TFT_INVERT_MODE);
#endif
  tft.setSwapBytes(true);                  // wajib untuk TJpg_Decoder
  tft.fillScreen(TFT_BLACK);
  setBacklight(false);

  jpgBuf = (uint8_t*)malloc(JPG_MAX);
  if (!jpgBuf) Serial.println("[MEM] gagal alokasi buffer JPEG");
  TJpgDec.setJpgScale(1);
  TJpgDec.setCallback(tftOutput);
#if PREVIEW_ENHANCE
  buildLut();
#endif

  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);                    // latensi lebih rendah untuk preview
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  distServer.begin();
  xTaskCreatePinnedToCore(netTask, "net", 8192, NULL, 1, NULL, 0);
}

void loop() {
  unsigned long now = millis();
  if (now - lastMeasure >= MEASURE_INTERVAL) {
    lastMeasure = now;
    float dist = readDistanceCm();
    if (dist > 0 && dist <= DETECT_CM) {
      if (hits < 255) hits++;
    } else {
      hits = 0;
    }
    if (hits >= CONFIRM_HITS) {
      lastDetect = now;
      if (!screenOn) {
        drawLayout();                      // gambar dulu, baru nyalakan backlight
        setBacklight(true);
        startBeep(now);
        failCount = 0;
        resultActive = false;
        qrMode = false;
#if DEBUG_SERIAL
        Serial.printf("Objek %.1f cm -> layar ON + buzzer\n", dist);
#endif
      }
    }
  }
  if (qrMode) lastDetect = now;            // layar QR tidak boleh padam di tengah jalan
  updateBeep(now);
  if (jpgBuf) updatePreview();
  if (screenOn && (now - lastDetect >= ON_TIME_MS)) {
    setBacklight(false);
    closeStream();
#if DEBUG_SERIAL
    Serial.println("Timeout -> layar OFF");
#endif
  }
}
