#include <WiFi.h>
#include "esp_wifi.h"
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include "mbedtls/md.h"

// ---------------- PIN CONFIG (change to match your wiring) ----------------
#define PIN_SDA     8
#define PIN_SCL     9
#define PIN_LED_RED     4
#define PIN_LED_YELLOW  6
#define PIN_LED_WHITE   5
#define PIN_BUZZER      7
#define PIN_BTN1        14   // simulated WARNING
#define PIN_BTN2        16   // simulated ANOMALY

// ---------------- OLED ----------------
#define SCREEN_W 128
#define SCREEN_H 64
#define OLED_ADDR 0x3C
Adafruit_SSD1306 display(SCREEN_W, SCREEN_H, &Wire, -1);

// ---------------- SCAN / RULE CONFIG ----------------
#define WIFI_CHANNEL        4        // your authorised test network's channel
#define WINDOW_MS           1000
#define ALERT_HOLD_MS       1000     // time before returning to NORMAL

// Thresholds per 1-second window (tune using your own normal data)
#define DEAUTH_WARN         4
#define DEAUTH_ANOM         20
#define PROBE_WARN          50
#define PROBE_ANOM          150
#define AUTH_ANOM           30
#define UNIQUE_BSSID_ANOM   40

// Evil-twin check: SSID of YOUR test AP and its real BSSID
#define ENABLE_ROGUE_CHECK  1
const char*   TARGET_SSID    = "MyTestAP";
const uint8_t TARGET_BSSID[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};

// ---------------- STATE ----------------
enum Level { LVL_NORMAL = 0, LVL_WARNING = 1, LVL_ANOMALY = 2 };

portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
volatile uint32_t cDeauth = 0, cDisassoc = 0, cBeacon = 0, cProbe = 0,
                  cAuth = 0, cAssoc = 0, cRogue = 0, cTotal = 0;
volatile int32_t  rssiSum = 0;

#define MAX_BSSID 64
uint8_t seenBssid[MAX_BSSID][6];
volatile uint8_t seenCount = 0;

Level   alertLevel = LVL_NORMAL;
uint32_t alertUntil = 0;
String  alertReason = "";
String  alertSrc = "";
bool    displayDirty = true;

uint32_t windowStart = 0;
uint32_t recordSeq = 0;
char     prevHash[65] = "0000000000000000000000000000000000000000000000000000000000000000";

// Debounce
struct Btn { uint8_t pin; bool last; uint32_t t; };
Btn b1 = {PIN_BTN1, HIGH, 0}, b2 = {PIN_BTN2, HIGH, 0};

// ---------------- SNIFFER CALLBACK ----------------
typedef struct {
  uint16_t frame_ctrl;
  uint16_t duration;
  uint8_t  addr1[6];
  uint8_t  addr2[6];
  uint8_t  addr3[6];
  uint16_t seq_ctrl;
} wifi_hdr_t;

void IRAM_ATTR snifferCb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  const wifi_hdr_t* hdr = (const wifi_hdr_t*)pkt->payload;
  uint8_t subtype = (hdr->frame_ctrl >> 4) & 0x0F;
  uint16_t len = pkt->rx_ctrl.sig_len;

  portENTER_CRITICAL(&mux);
  cTotal++;
  rssiSum += pkt->rx_ctrl.rssi;
  switch (subtype) {
    case 0x0: cAssoc++;    break;  // association request
    case 0x4: cProbe++;    break;  // probe request
    case 0xA: cDisassoc++; break;
    case 0xB: cAuth++;     break;
    case 0xC: cDeauth++;   break;
    case 0x8: {                    // beacon
      cBeacon++;
      // unique BSSID tracking
      bool found = false;
      for (uint8_t i = 0; i < seenCount; i++) {
        if (memcmp(seenBssid[i], hdr->addr3, 6) == 0) { found = true; break; }
      }
      if (!found && seenCount < MAX_BSSID) {
        memcpy(seenBssid[seenCount++], hdr->addr3, 6);
      }
#if ENABLE_ROGUE_CHECK
      // SSID tag starts after 24-byte header + 12 bytes fixed params
      if (len > 38) {
        const uint8_t* p = pkt->payload + 36;
        if (p[0] == 0 && p[1] == strlen(TARGET_SSID) && (36 + 2 + p[1]) <= len) {
          if (memcmp(p + 2, TARGET_SSID, p[1]) == 0 &&
              memcmp(hdr->addr3, TARGET_BSSID, 6) != 0) {
            cRogue++;
          }
        }
      }
#endif
      break;
    }
  }
  portEXIT_CRITICAL(&mux);
}

// ---------------- OUTPUTS ----------------
void setOutputs(Level lvl) {
  digitalWrite(PIN_LED_WHITE,  lvl == LVL_NORMAL  ? HIGH : LOW);
  digitalWrite(PIN_LED_YELLOW, lvl == LVL_WARNING ? HIGH : LOW);
  digitalWrite(PIN_LED_RED,    lvl == LVL_ANOMALY ? HIGH : LOW);
  digitalWrite(PIN_BUZZER,     lvl == LVL_ANOMALY ? HIGH : LOW);
}

void drawDisplay(uint32_t pktRate, uint32_t deauth) {
  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);
  display.setCursor(0, 0);
  display.print("WiFi Forensics  CH");
  display.print(WIFI_CHANNEL);
  display.drawLine(0, 10, 127, 10, SSD1306_WHITE);

  display.setTextSize(2);
  display.setCursor(0, 16);
  if (alertLevel == LVL_NORMAL)       display.print("NORMAL");
  else if (alertLevel == LVL_WARNING) display.print("WARNING!");
  else                                display.print("ANOMALY!");

  display.setTextSize(1);
  display.setCursor(0, 40);
  if (alertLevel == LVL_NORMAL) {
    display.print("Scanning...");
    display.setCursor(0, 52);
    display.printf("pkts/s:%lu deauth:%lu", (unsigned long)pktRate, (unsigned long)deauth);
  } else {
    display.print(alertReason);
    display.setCursor(0, 52);
    display.print("src: "); display.print(alertSrc);
  }
  display.display();
}

void raiseAlert(Level lvl, const String& reason, const String& src) {
  // keep the higher level if one is already active
  if (alertLevel != LVL_NORMAL && lvl < alertLevel) return;
  alertLevel = lvl;
  alertReason = reason;
  alertSrc = src;
  alertUntil = millis() + ALERT_HOLD_MS;
  setOutputs(lvl);
  displayDirty = true;
}

// ---------------- INTEGRITY: SHA-256 HASH CHAIN ----------------
void sha256Hex(const String& in, char* outHex) {
  uint8_t out[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
  mbedtls_md_starts(&ctx);
  mbedtls_md_update(&ctx, (const uint8_t*)in.c_str(), in.length());
  mbedtls_md_finish(&ctx, out);
  mbedtls_md_free(&ctx);
  for (int i = 0; i < 32; i++) sprintf(outHex + i * 2, "%02x", out[i]);
  outHex[64] = 0;
}

const char* levelName(Level l) {
  return l == LVL_NORMAL ? "NORMAL" : (l == LVL_WARNING ? "WARNING" : "ANOMALY");
}

void logRecord(const char* label, const char* src, uint32_t total, uint32_t deauth,
               uint32_t disassoc, uint32_t beacon, uint32_t probe, uint32_t auth,
               uint32_t assoc, uint32_t uniq, uint32_t rogue, int avgRssi) {
  String body = "{\"seq\":" + String(recordSeq) +
                ",\"ms\":" + String(millis()) +
                ",\"ch\":" + String(WIFI_CHANNEL) +
                ",\"total\":" + String(total) +
                ",\"deauth\":" + String(deauth) +
                ",\"disassoc\":" + String(disassoc) +
                ",\"beacon\":" + String(beacon) +
                ",\"probe\":" + String(probe) +
                ",\"auth\":" + String(auth) +
                ",\"assoc\":" + String(assoc) +
                ",\"uniq_bssid\":" + String(uniq) +
                ",\"rogue\":" + String(rogue) +
                ",\"rssi\":" + String(avgRssi) +
                ",\"label\":\"" + label + "\"" +
                ",\"src\":\"" + src + "\"" +
                ",\"prev\":\"" + String(prevHash) + "\"";
  char h[65];
  sha256Hex(body, h);               // hash covers content + previous hash
  Serial.print(body);
  Serial.print(",\"hash\":\""); Serial.print(h); Serial.println("\"}");
  strcpy(prevHash, h);
  recordSeq++;
}

// ---------------- BUTTONS ----------------
bool pressed(Btn& b) {
  bool now = digitalRead(b.pin);
  bool fired = false;
  if (now != b.last && millis() - b.t > 50) {
    b.t = millis();
    if (now == LOW) fired = true;   // falling edge = press
    b.last = now;
  }
  return fired;
}

// ---------------- SETUP ----------------
void setup() {
  Serial.begin(115200);
  pinMode(PIN_LED_RED, OUTPUT);
  pinMode(PIN_LED_YELLOW, OUTPUT);
  pinMode(PIN_LED_WHITE, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  pinMode(PIN_BTN1, INPUT_PULLUP);
  pinMode(PIN_BTN2, INPUT_PULLUP);
  setOutputs(LVL_NORMAL);

  Wire.begin(PIN_SDA, PIN_SCL);
  if (!display.begin(SSD1306_SWITCHCAPVCC, OLED_ADDR)) {
    Serial.println("OLED init failed - check wiring/address");
  }
  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);
  display.setTextSize(1);
  display.setCursor(0, 0);
  display.println("Starting sniffer...");
  display.display();

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  esp_wifi_set_promiscuous(false);
  wifi_promiscuous_filter_t filt = { .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT };
  esp_wifi_set_promiscuous_filter(&filt);
  esp_wifi_set_promiscuous_rx_cb(&snifferCb);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(WIFI_CHANNEL, WIFI_SECOND_CHAN_NONE);

  windowStart = millis();
  Serial.println("# ESP32-S3 Wireless Intrusion Classifier started");
}

// ---------------- LOOP ----------------
uint32_t lastPktRate = 0, lastDeauth = 0;

void loop() {
  // 1) Buttons -> simulated indicators (also logged as labelled evidence)
  if (pressed(b1)) {
    raiseAlert(LVL_WARNING, "Simulated warning", "BTN1");
    logRecord("SIM_WARNING", "BTN1", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }
  if (pressed(b2)) {
    raiseAlert(LVL_ANOMALY, "Simulated anomaly", "BTN2");
    logRecord("SIM_ANOMALY", "BTN2", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }

  // 2) Return to NORMAL after the hold time
  if (alertLevel != LVL_NORMAL && (int32_t)(millis() - alertUntil) >= 0) {
    alertLevel = LVL_NORMAL;
    alertReason = ""; alertSrc = "";
    setOutputs(LVL_NORMAL);
    displayDirty = true;
  }

  // 3) End of scan window: snapshot counters, apply rules
  if (millis() - windowStart >= WINDOW_MS) {
    windowStart = millis();

    uint32_t total, deauth, disassoc, beacon, probe, auth, assoc, rogue, uniq;
    int32_t rs;
    portENTER_CRITICAL(&mux);
    total = cTotal; deauth = cDeauth; disassoc = cDisassoc; beacon = cBeacon;
    probe = cProbe; auth = cAuth; assoc = cAssoc; rogue = cRogue;
    uniq = seenCount; rs = rssiSum;
    cTotal = cDeauth = cDisassoc = cBeacon = cProbe = cAuth = cAssoc = cRogue = 0;
    rssiSum = 0; seenCount = 0;
    portEXIT_CRITICAL(&mux);

    int avgRssi = total ? (int)(rs / (int32_t)total) : 0;
    lastPktRate = total; lastDeauth = deauth;

    Level lvl = LVL_NORMAL;
    String reason = "";
    uint32_t deauthLike = deauth + disassoc;

    if (rogue > 0)                        { lvl = LVL_ANOMALY; reason = "Evil twin AP"; }
    else if (deauthLike >= DEAUTH_ANOM)   { lvl = LVL_ANOMALY; reason = "Deauth flood"; }
    else if (auth >= AUTH_ANOM)           { lvl = LVL_ANOMALY; reason = "Auth flood"; }
    else if (uniq >= UNIQUE_BSSID_ANOM)   { lvl = LVL_ANOMALY; reason = "Beacon flood"; }
    else if (probe >= PROBE_ANOM)         { lvl = LVL_ANOMALY; reason = "Probe flood"; }
    else if (deauthLike >= DEAUTH_WARN)   { lvl = LVL_WARNING; reason = "Deauth rate high"; }
    else if (probe >= PROBE_WARN)         { lvl = LVL_WARNING; reason = "Probe rate high"; }

    const char* label = levelName(lvl);
    if (lvl != LVL_NORMAL) raiseAlert(lvl, reason, "RULE");

    logRecord(lvl == LVL_NORMAL ? "NORMAL" : reason.c_str(), "RULE", total, deauth,
              disassoc, beacon, probe, auth, assoc, uniq, rogue, avgRssi);
    displayDirty = true;
  }

  // 4) Refresh display when something changed
  if (displayDirty) {
    drawDisplay(lastPktRate, lastDeauth);
    displayDirty = false;
  }
}