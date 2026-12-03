/*
  ====================================================================
   AĞ HARİTASI v2 — ESP8266 ağ topolojisi & güvenlik tarayıcısı
   NetMap v2 — ESP8266 network topology & security scanner
  ====================================================================
   Donanım : Tek bir ESP8266 (NodeMCU / Wemos / ESP-12F). Ek parça yok.
   Kurulum : Telefon/PC ile "AgHaritasi" Wi-Fi ağına bağlanın (şifre:
             harita1234). Panel otomatik açılır (captive portal).

   Tarama aşamaları
     1. Wi-Fi     : şifreleme, WPS, TKIP, Evil Twin, mesh/genişletici,
                    kanal yoğunluğu, ISP / genel IP, DNS sunucuları
     2. ARP       : alt ağdaki tüm canlı cihazlar (IP + MAC)
     3. SSDP      : UPnP cihazları, modemde UPnP-IGD açık mı
     4. Portlar   : hızlı (30) veya derin (49) TCP port kontrolü
     5. Banner    : HTTP Server/başlık, SSH/FTP/Telnet sürüm bilgisi
     6. Derin     : (isteğe bağlı) varsayılan şifre, anonim FTP,
                    şifresiz RTSP kamera yayını
     7. UPnP      : üretici / model bilgisi (description.xml)
     8. NetBIOS   : Windows bilgisayar adları
     9. mDNS      : TV, yazıcı, Apple, Chromecast, HomeKit...
    10. Analiz    : yeni cihaz tespiti (önceki taramalara göre)

   Cihaz türü tahmini, topoloji çizimi ve güvenlik puanı tarayıcıda
   (panel) yapılır; ESP yalnızca ham veriyi toplar.

   ⚠️  YALNIZCA SİZE AİT VEYA YAZILI İZİN ALDIĞINIZ AĞLARDA KULLANIN.
   ⚠️  ONLY USE ON NETWORKS YOU OWN OR ARE AUTHORIZED TO TEST.

   Arduino IDE: Kart "Generic ESP8266 Module" veya "NodeMCU 1.0",
                Flash Size 4MB. Ek kütüphane gerekmez.
  ====================================================================
*/

#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <ESP8266mDNS.h>
#include <DNSServer.h>
#include <WiFiUdp.h>
#include <EEPROM.h>
#include <lwip/etharp.h>
#include <lwip/netif.h>
#include "panel_gz.h"   // PANEL_GZ[], PANEL_GZ_LEN  (tools/build_panel.py ile üretilir)
#include "oui_data.h"   // OUI_BIN[], OUI_BIN_LEN    (MAC üretici veritabanı)

#define FW_VERSION "2.0.0"

// ============================ AYARLAR ============================
const char* AP_SSID  = "AgHaritasi";
const char* AP_PASS  = "harita1234";   // >= 8 karakter. "" = açık ağ (önerilmez)
const char* HOSTNAME = "agharitasi";   // http://agharitasi.local
const int   LED_PIN  = 2;              // dahili LED (LOW = yanar)

const int      ARP_BATCH    = 6;
const uint32_t ARP_WAIT_MS  = 250;
const int      ARP_PASSES   = 2;
const uint16_t PORT_TIMEOUT = 220;
const uint16_t MDNS_WAIT_MS = 900;
const bool     ISP_LOOKUP   = true;    // ip-api.com ile genel IP / ISP bilgisi
// =================================================================

// --------------------- Port listesi ---------------------
struct PortDef { uint16_t port; bool quick; };
const PortDef PORTS[] = {
  {21, true}, {22, true}, {23, true}, {53, true}, {80, true}, {81, false}, {111, false}, {135, true},
  {139, true}, {443, true}, {445, true}, {515, false}, {548, false}, {554, true}, {631, true}, {1080, false},
  {1883, true}, {1900, false}, {2323, true}, {3306, false}, {3389, true}, {5000, true}, {5001, true}, {5432, false},
  {5555, true}, {5900, true}, {6379, false}, {6668, false}, {7000, true}, {7547, false}, {8000, false}, {8008, true},
  {8009, true}, {8080, true}, {8081, false}, {8123, true}, {8443, true}, {8883, false}, {8888, false}, {9000, false},
  {9100, true}, {9200, false}, {10000, false}, {27017, false}, {32400, true}, {34567, true}, {37777, true}, {49152, true},
  {62078, true}
};
const int PORT_COUNT = sizeof(PORTS) / sizeof(PORTS[0]);   // <= 64

const char* MDNS_SERVICES[] = {
  "googlecast", "airplay", "raop", "ipp", "printer", "hap", "spotify-connect",
  "smb", "workstation", "http", "companion-link", "sonos", "homekit", "esphomelib"
};
const int MDNS_COUNT = sizeof(MDNS_SERVICES) / sizeof(MDNS_SERVICES[0]);

// Derin taramada denenen varsayılan şifreler (yalnızca HTTP Basic Auth)
const char* DEFAULT_CREDS[][2] = {
  {"admin", "admin"}, {"admin", "password"}, {"admin", "1234"}, {"admin", ""}, {"root", "root"}, {"user", "user"}
};
const int CRED_COUNT = sizeof(DEFAULT_CREDS) / sizeof(DEFAULT_CREDS[0]);

// --------------------- Bulgu bayrakları ---------------------
enum : uint16_t {
  F_DEFCRED    = 1,    // HTTP varsayılan şifre çalıştı
  F_ANONFTP    = 2,    // anonim FTP girişi açık
  F_RTSP_OPEN  = 4,    // RTSP yayını şifresiz
  F_RTSP_AUTH  = 8,    // RTSP şifre istiyor (iyi)
  F_UPNP_IGD   = 16,   // UPnP İnternet Ağ Geçidi (modemde otomatik port açma)
  F_SSDP       = 32,   // SSDP/UPnP cevabı verdi
  F_WEB_BASIC  = 64,   // web paneli HTTP Basic Auth kullanıyor
  F_WEB_401    = 128   // web paneli şifre istiyor
};

ESP8266WebServer server(80);
DNSServer dns;
WiFiUDP udp;
WiFiEventHandler gotIpHandler, discHandler;
const IPAddress AP_IP(192, 168, 4, 1);

// --------------------- Cihaz listesi ---------------------
struct Host {
  uint32_t ip;            // ağ sıralı
  uint8_t  mac[6];
  uint64_t ports;         // PORTS[] bit maskesi
  uint16_t flags;
  uint16_t webPort;
  char name[32];
  char model[40];         // UPnP üretici/model veya web sayfası başlığı
  char server[32];        // HTTP Server başlığı
  char banner[40];        // SSH / FTP / Telnet karşılama satırı
  char svc[48];           // mDNS servisleri
  char cred[18];          // çalışan varsayılan şifre (derin tarama)
  bool nb, self, isNew;
};
const int MAX_HOSTS = 50;
Host hosts[MAX_HOSTS];
int hostCount = 0;

// --------------------- Wi-Fi / internet ---------------------
struct ApInfo { char ssid[33]; uint8_t bssid[6]; int8_t rssi; uint8_t ch; uint8_t enc; bool wps; bool hidden; bool tkip; };
const int MAX_APS = 30;
ApInfo aps[MAX_APS];
int apCount = 0;

struct NetInfo {
  int32_t rssi = 0; uint8_t ch = 0; int enc = -1; bool wps = false; bool tkip = false;
  uint8_t chCount[14] = {0}; int nets = 0;
  bool internet = false;
  char pubIp[16] = ""; char isp[40] = ""; char city[24] = ""; char country[24] = "";
} ni;

// --------------------- SSDP girdileri ---------------------
struct SsdpEnt { uint32_t ip; char loc[80]; };
const int MAX_SSDP = 16;
SsdpEnt ssdp[MAX_SSDP];
int ssdpCount = 0;

// --------------------- Olay kaydı ---------------------
enum : uint8_t { EV_BOOT = 1, EV_CONNECTED, EV_DISCONNECTED, EV_SCAN_START, EV_SCAN_DONE, EV_NEW_DEVICE, EV_SETTINGS };
struct Ev { uint32_t up; uint8_t k; char d[40]; };
const int EV_SIZE = 14;
Ev events[EV_SIZE];
int evHead = 0, evCount = 0;

// --------------------- Kalıcı ayarlar ---------------------
const int MAX_KNOWN = 60;
struct Cfg {
  uint8_t magic;
  char ssid[33];
  char pass[65];
  uint8_t deep;          // 1 = derin tarama
  uint8_t monitorMin;    // 0 = kapalı, aksi halde X dakikada bir otomatik tarama
  uint8_t knownCount;
  uint8_t known[MAX_KNOWN][6];
} cfg;
const uint8_t CFG_MAGIC = 0x6B;

// --------------------- Tarama durumu ---------------------
enum Phase { P_NOCFG, P_CONNECTING, P_WIFI, P_ARP, P_SSDP, P_PORTS, P_BANNER, P_DEEP, P_UPNP,
             P_NB_SEND, P_NB_WAIT, P_MDNS, P_ANALYZE, P_DONE };
Phase phase = P_NOCFG;
uint32_t netBase = 0, netLast = 0, arpNext = 0;
int arpPass = 0; bool arpWaiting = false; uint32_t arpBatchTime = 0;
int curHost = 0, curStep = 0;
bool ssdpSent = false; uint32_t phaseDeadline = 0;
int mdnsIdx = 0, upnpIdx = 0;
uint32_t scanStartMs = 0, scanEndMs = 0, scanNo = 0;
bool scanDeep = false;
volatile bool gotIpFlag = false, discFlag = false;
bool scanRequested = false;

// =================================================================
//                            YARDIMCILAR
// =================================================================
uint32_t toHostOrder(const IPAddress& a) { return ((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) | ((uint32_t)a[2] << 8) | a[3]; }
IPAddress fromHostOrder(uint32_t h) { return IPAddress((h >> 24) & 255, (h >> 16) & 255, (h >> 8) & 255, h & 255); }

String macStr(const uint8_t* m) {
  char b[18];
  snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(b);
}
bool macZero(const uint8_t* m) { for (int i = 0; i < 6; i++) if (m[i]) return false; return true; }

void jsonEsc(String& out, const char* s) {
  for (; *s; s++) {
    char c = *s;
    if (c == '"' || c == '\\') { out += '\\'; out += c; }
    else if ((uint8_t)c < 0x20) out += ' ';
    else out += c;
  }
}
void jsonStr(String& out, const char* key, const char* val, bool comma = true) {
  if (comma) out += ',';
  out += '"'; out += key; out += F("\":\""); jsonEsc(out, val); out += '"';
}

void copyClean(char* dst, size_t n, const String& src) {
  size_t j = 0;
  bool lastSpace = true;
  for (size_t i = 0; i < src.length() && j < n - 1; i++) {
    uint8_t c = src[i];
    if (c == '\r' || c == '\n' || c == '\t') c = ' ';
    if (c < 0x20 || c == 0x7F || c == 0xFF) continue;
    if (c == ' ' && lastSpace) continue;
    dst[j++] = c;
    lastSpace = (c == ' ');
  }
  while (j > 0 && dst[j - 1] == ' ') j--;
  dst[j] = 0;
}

const char* encStr(int e) {
  switch (e) {
    case ENC_TYPE_NONE: return "OPEN";
    case ENC_TYPE_WEP:  return "WEP";
    case ENC_TYPE_TKIP: return "WPA";
    case ENC_TYPE_CCMP: return "WPA2";
    case ENC_TYPE_AUTO: return "WPA/WPA2";
    default:            return "?";
  }
}

String b64(const String& in) {
  static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  String o;
  size_t i = 0, n = in.length();
  while (i < n) {
    uint32_t v = (uint8_t)in[i] << 16;
    if (i + 1 < n) v |= (uint8_t)in[i + 1] << 8;
    if (i + 2 < n) v |= (uint8_t)in[i + 2];
    o += T[(v >> 18) & 63];
    o += T[(v >> 12) & 63];
    o += (i + 1 < n) ? T[(v >> 6) & 63] : '=';
    o += (i + 2 < n) ? T[v & 63] : '=';
    i += 3;
  }
  return o;
}

void addEvent(uint8_t k, const String& d) {
  Ev& e = events[evHead];
  e.up = millis() / 1000;
  e.k = k;
  strncpy(e.d, d.c_str(), sizeof(e.d) - 1);
  e.d[sizeof(e.d) - 1] = 0;
  evHead = (evHead + 1) % EV_SIZE;
  if (evCount < EV_SIZE) evCount++;
  Serial.printf("[olay %u] %s\n", k, d.c_str());
}

Host* findHost(uint32_t ip) {
  for (int i = 0; i < hostCount; i++) if (hosts[i].ip == ip) return &hosts[i];
  return nullptr;
}
Host* addHost(uint32_t ip, const uint8_t* mac) {
  Host* h = findHost(ip);
  if (h) { if (mac && !macZero(mac)) memcpy(h->mac, mac, 6); return h; }
  if (hostCount >= MAX_HOSTS) return nullptr;
  h = &hosts[hostCount++];
  memset(h, 0, sizeof(Host));
  h->ip = ip;
  if (mac) memcpy(h->mac, mac, 6);
  return h;
}
bool inSubnet(uint32_t ipNet) {
  uint32_t h = toHostOrder(IPAddress(ipNet));
  return h > netBase && h < netLast;
}
void addSvc(Host* h, const char* s) {
  if (strstr(h->svc, s)) return;
  size_t len = strlen(h->svc);
  if (len + strlen(s) + 2 >= sizeof(h->svc)) return;
  if (len) strcat(h->svc, ",");
  strcat(h->svc, s);
}
void setField(char* dst, size_t n, const String& v, bool force = false) {
  if (!force && dst[0]) return;
  if (v.length() == 0) return;
  copyClean(dst, n, v);
}
bool hasPort(const Host& h, uint16_t p) {
  for (int k = 0; k < PORT_COUNT; k++) if (PORTS[k].port == p) return h.ports & (1ULL << k);
  return false;
}

struct netif* staNetif() {
  uint32_t me = (uint32_t)WiFi.localIP();
  for (struct netif* n = netif_list; n; n = n->next)
    if (ip4_addr_get_u32(netif_ip4_addr(n)) == me) return n;
  return nullptr;
}

// ---------- Ham TCP isteği (HTTP / RTSP) ----------
int rawRequest(IPAddress ip, uint16_t port, const String& req, String& resp, size_t maxLen, uint32_t totalMs = 1800) {
  resp = "";
  WiFiClient c;
  c.setTimeout(600);
  if (!c.connect(ip, port)) return -1;
  c.print(req);
  uint32_t deadline = millis() + totalMs;
  uint8_t buf[256];
  while ((int32_t)(deadline - millis()) > 0 && resp.length() < maxLen) {
    int a = c.available();
    if (a > 0) {
      int r = c.read(buf, min((int)sizeof(buf), a));
      for (int i = 0; i < r && resp.length() < maxLen; i++) resp += (char)buf[i];
    } else if (!c.connected()) {
      break;
    } else {
      delay(2);
    }
  }
  c.stop();
  return resp.length();
}
int statusCode(const String& r) {      // "HTTP/1.1 200 ..." / "RTSP/1.0 401 ..."
  int sp = r.indexOf(' ');
  if (sp < 0) return 0;
  return r.substring(sp + 1, sp + 4).toInt();
}
String headerVal(const String& r, const char* name) {   // büyük/küçük harf duyarsız
  int end = r.indexOf("\r\n\r\n");
  String head = end > 0 ? r.substring(0, end) : r;
  String low = head; low.toLowerCase();
  String key = String("\r\n") + name + ":";
  key.toLowerCase();
  int p = low.indexOf(key);
  if (p < 0) return "";
  int s = p + key.length();
  int e = head.indexOf("\r\n", s);
  String v = head.substring(s, e < 0 ? head.length() : e);
  v.trim();
  return v;
}
String tagVal(const String& body, const char* open, const char* close) {
  String low = body; low.toLowerCase();
  String o = open; o.toLowerCase();
  String cl = close; cl.toLowerCase();
  int p = low.indexOf(o);
  if (p < 0) return "";
  int gt = low.indexOf('>', p);
  if (gt < 0) return "";
  int e = low.indexOf(cl, gt);
  if (e < 0) return "";
  String v = body.substring(gt + 1, e);
  v.trim();
  return v;
}
String httpReq(IPAddress ip, uint16_t port, const String& path, const char* auth) {
  String r = String("GET ") + path + " HTTP/1.0\r\nHost: " + ip.toString() +
             "\r\nUser-Agent: AgHaritasi/" FW_VERSION "\r\nConnection: close\r\n";
  if (auth) r += String("Authorization: Basic ") + auth + "\r\n";
  r += "\r\n";
  return r;
}
String readBanner(IPAddress ip, uint16_t port, uint32_t waitMs = 1200) {
  WiFiClient c;
  c.setTimeout(600);
  if (!c.connect(ip, port)) return "";
  uint32_t dl = millis() + waitMs;
  String s;
  while ((int32_t)(dl - millis()) > 0 && s.length() < 90) {
    if (c.available()) {
      char ch = c.read();
      if (ch == '\n' && s.length() > 3) break;
      s += ch;
    } else delay(5);
  }
  c.stop();
  return s;
}

// =================================================================
//                         AYARLAR (EEPROM)
// =================================================================
void loadCfg() {
  EEPROM.get(0, cfg);
  if (cfg.magic != CFG_MAGIC) { memset(&cfg, 0, sizeof(cfg)); }
  cfg.ssid[32] = 0; cfg.pass[64] = 0;
  if (cfg.knownCount > MAX_KNOWN) cfg.knownCount = 0;
  if (cfg.deep > 1) cfg.deep = 0;
}
void saveCfg() { cfg.magic = CFG_MAGIC; EEPROM.put(0, cfg); EEPROM.commit(); }

bool isKnown(const uint8_t* m) {
  for (int i = 0; i < cfg.knownCount; i++) if (memcmp(cfg.known[i], m, 6) == 0) return true;
  return false;
}
void addKnown(const uint8_t* m) {
  if (cfg.knownCount >= MAX_KNOWN) {   // en eskiyi at
    memmove(cfg.known[0], cfg.known[1], (MAX_KNOWN - 1) * 6);
    cfg.knownCount = MAX_KNOWN - 1;
  }
  memcpy(cfg.known[cfg.knownCount++], m, 6);
}

// =================================================================
//                         TARAMA MOTORU
// =================================================================
void startScan() {
  if (WiFi.status() != WL_CONNECTED) return;
  hostCount = 0;
  ssdpCount = 0;
  apCount = 0;
  scanStartMs = millis();
  scanEndMs = 0;
  scanNo++;
  scanDeep = cfg.deep;
  uint8_t myMac[6];
  WiFi.macAddress(myMac);
  Host* me = addHost((uint32_t)WiFi.localIP(), myMac);
  if (me) { me->self = true; strcpy(me->name, "AgHaritasi"); }
  addEvent(EV_SCAN_START, scanDeep ? "derin" : "hizli");
  phase = P_WIFI;
}

void ispLookup() {
  String r;
  WiFiClient c;
  c.setTimeout(2500);
  if (!c.connect("ip-api.com", 80)) return;
  c.print(F("GET /json/?fields=status,query,isp,city,country HTTP/1.0\r\nHost: ip-api.com\r\nConnection: close\r\n\r\n"));
  uint32_t dl = millis() + 3000;
  while ((int32_t)(dl - millis()) > 0 && r.length() < 900) {
    while (c.available() && r.length() < 900) r += (char)c.read();
    if (!c.connected() && !c.available()) break;
    delay(5);
  }
  c.stop();
  auto field = [&](const char* k, char* dst, size_t n) {
    String key = String("\"") + k + "\":\"";
    int p = r.indexOf(key);
    if (p < 0) return;
    int s = p + key.length();
    int e = r.indexOf('"', s);
    if (e > s) copyClean(dst, n, r.substring(s, e));
  };
  field("query", ni.pubIp, sizeof(ni.pubIp));
  field("isp", ni.isp, sizeof(ni.isp));
  field("city", ni.city, sizeof(ni.city));
  field("country", ni.country, sizeof(ni.country));
}

void doWifiPhase() {
  ni = NetInfo();
  ni.rssi = WiFi.RSSI();
  ni.ch = WiFi.channel();
  int n = WiFi.scanNetworks(false, true);
  ni.nets = n > 0 ? n : 0;
  uint8_t myB[6];
  memcpy(myB, WiFi.BSSID(), 6);
  for (int i = 0; i < n; i++) {
    int c = WiFi.channel(i);
    if (c >= 1 && c <= 13) ni.chCount[c]++;
    bss_info* bi = (bss_info*)WiFi.getScanInfoByIndex(i);
    bool wps = bi ? bi->wps : false;
    bool tkip = bi ? (bi->pairwise_cipher == CIPHER_TKIP) : false;
    if (memcmp(WiFi.BSSID(i), myB, 6) == 0) { ni.enc = WiFi.encryptionType(i); ni.wps = wps; ni.tkip = tkip; }
    if (apCount < MAX_APS) {
      ApInfo& a = aps[apCount++];
      strncpy(a.ssid, WiFi.SSID(i).c_str(), 32); a.ssid[32] = 0;
      memcpy(a.bssid, WiFi.BSSID(i), 6);
      a.rssi = WiFi.RSSI(i); a.ch = c; a.enc = WiFi.encryptionType(i);
      a.wps = wps; a.tkip = tkip; a.hidden = WiFi.isHidden(i);
    }
  }
  WiFi.scanDelete();

  WiFiClient c;
  c.setTimeout(1500);
  ni.internet = c.connect(IPAddress(1, 1, 1, 1), 443);
  c.stop();
  if (ni.internet && ISP_LOOKUP) ispLookup();

  uint32_t ip = toHostOrder(WiFi.localIP());
  uint32_t mask = toHostOrder(WiFi.subnetMask());
  if (mask < 0xFFFFFF00UL) mask = 0xFFFFFF00UL;   // büyük ağlarda kendi /24'ümüz
  netBase = ip & mask;
  netLast = netBase | (~mask & 0xFFFFFFFFUL);
  arpNext = netBase + 1;
  arpPass = 0;
  arpWaiting = false;
  phase = P_ARP;
}

void harvestArp() {
  for (size_t i = 0; i < ARP_TABLE_SIZE; i++) {
    ip4_addr_t* ipp; struct netif* nf; struct eth_addr* eth;
    if (etharp_get_entry(i, &ipp, &nf, &eth) == 1) {
      uint32_t a = ip4_addr_get_u32(ipp);
      if (inSubnet(a)) addHost(a, eth->addr);
    }
  }
}

void doArpStep() {
  struct netif* nif = staNetif();
  if (!nif) { phase = P_SSDP; return; }
  if (!arpWaiting) {
    for (int k = 0; k < ARP_BATCH && arpNext < netLast; k++, arpNext++) {
      ip4_addr_t a;
      ip4_addr_set_u32(&a, (uint32_t)fromHostOrder(arpNext));
      etharp_request(nif, &a);
    }
    arpBatchTime = millis();
    arpWaiting = true;
  } else if (millis() - arpBatchTime >= ARP_WAIT_MS) {
    harvestArp();
    arpWaiting = false;
    if (arpNext >= netLast) {
      if (++arpPass < ARP_PASSES) arpNext = netBase + 1;
      else { ssdpSent = false; phase = P_SSDP; }
    }
  }
}

// ---------- SSDP (UPnP keşfi) ----------
void doSsdpStep() {
  if (!ssdpSent) {
    udp.begin(19001);
    const char* msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    for (int i = 0; i < 2; i++) {
      udp.beginPacketMulticast(IPAddress(239, 255, 255, 250), 1900, WiFi.localIP());
      udp.write((const uint8_t*)msg, strlen(msg));
      udp.endPacket();
      delay(50);
    }
    ssdpSent = true;
    phaseDeadline = millis() + 3500;
    return;
  }
  int len = udp.parsePacket();
  if (len > 0) {
    char buf[700];
    int r = udp.read(buf, sizeof(buf) - 1);
    if (r > 0) {
      buf[r] = 0;
      String pkt(buf);
      String st = headerVal("\r\n" + pkt, "st");
      String loc = headerVal("\r\n" + pkt, "location");
      uint32_t ip = (uint32_t)udp.remoteIP();
      if (inSubnet(ip)) {
        Host* h = addHost(ip, nullptr);
        if (h) {
          h->flags |= F_SSDP;
          if (st.indexOf("InternetGatewayDevice") >= 0 || st.indexOf("WANIPConnection") >= 0 || st.indexOf("WANPPPConnection") >= 0)
            h->flags |= F_UPNP_IGD;
          String sv = headerVal("\r\n" + pkt, "server");
          if (sv.length() && !h->server[0]) setField(h->server, sizeof(h->server), sv);
          if (loc.length() && loc.length() < sizeof(ssdp[0].loc)) {
            bool dup = false;
            for (int i = 0; i < ssdpCount; i++) if (ssdp[i].ip == ip) { dup = true; break; }
            if (!dup && ssdpCount < MAX_SSDP) {
              ssdp[ssdpCount].ip = ip;
              strcpy(ssdp[ssdpCount].loc, loc.c_str());
              ssdpCount++;
            }
          }
        }
      }
    }
  }
  if ((int32_t)(millis() - phaseDeadline) > 0) {
    udp.stop();
    curHost = 0; curStep = 0;
    phase = P_PORTS;
  }
}

// ---------- Port kontrolü (her loop'ta bir port) ----------
void doPortStep() {
  while (curHost < hostCount && hosts[curHost].self) { curHost++; curStep = 0; }
  if (curHost >= hostCount) { curHost = 0; curStep = 0; phase = P_BANNER; return; }
  while (curStep < PORT_COUNT && !scanDeep && !PORTS[curStep].quick) curStep++;
  if (curStep < PORT_COUNT) {
    Host& h = hosts[curHost];
    WiFiClient c;
    c.setTimeout(PORT_TIMEOUT);
    if (c.connect(IPAddress(h.ip), PORTS[curStep].port)) h.ports |= (1ULL << curStep);
    c.stop();
    curStep++;
  }
  if (curStep >= PORT_COUNT) { curStep = 0; curHost++; }
}

// ---------- Banner / web bilgisi ----------
void bannerHttp(Host& h) {
  const uint16_t cand[] = {80, 8080, 8000, 81, 8081, 8888};
  uint16_t port = 0;
  for (uint16_t p : cand) if (hasPort(h, p)) { port = p; break; }
  if (!port) return;
  h.webPort = port;
  IPAddress ip(h.ip);
  String r;
  rawRequest(ip, port, httpReq(ip, port, "/", nullptr), r, 3500);
  int code = statusCode(r);
  if ((code == 301 || code == 302 || code == 303 || code == 307) ) {
    String loc = headerVal(r, "location");
    String path;
    if (loc.startsWith("/")) path = loc;
    else {
      String pre = String("http://") + ip.toString();
      if (loc.startsWith(pre)) { int s = loc.indexOf('/', pre.length()); path = s >= 0 ? loc.substring(s) : "/"; }
    }
    if (path.length() && path.length() < 120) {
      String r2;
      rawRequest(ip, port, httpReq(ip, port, path, nullptr), r2, 3500);
      if (r2.length()) { r = r2; code = statusCode(r); }
    }
  }
  String sv = headerVal(r, "server");
  if (sv.length()) setField(h.server, sizeof(h.server), sv, true);
  if (code == 401) {
    h.flags |= F_WEB_401;
    String wa = headerVal(r, "www-authenticate");
    wa.toLowerCase();
    if (wa.startsWith("basic")) h.flags |= F_WEB_BASIC;
    String realm = headerVal(r, "www-authenticate");
    int q = realm.indexOf('"');
    if (q >= 0) { int q2 = realm.indexOf('"', q + 1); if (q2 > q) setField(h.model, sizeof(h.model), realm.substring(q + 1, q2)); }
  }
  int b = r.indexOf("\r\n\r\n");
  if (b > 0) {
    String title = tagVal(r.substring(b), "<title", "</title>");
    if (title.length()) setField(h.model, sizeof(h.model), title);
  }
}

void doBannerStep() {
  while (curHost < hostCount && hosts[curHost].self) { curHost++; curStep = 0; }
  if (curHost >= hostCount) {
    curHost = 0; curStep = 0;
    phase = scanDeep ? P_DEEP : P_UPNP;
    upnpIdx = 0;
    return;
  }
  Host& h = hosts[curHost];
  IPAddress ip(h.ip);
  switch (curStep) {
    case 0: bannerHttp(h); break;
    case 1: if (hasPort(h, 22)) setField(h.banner, sizeof(h.banner), readBanner(ip, 22)); break;
    case 2: if (hasPort(h, 21)) setField(h.banner, sizeof(h.banner), readBanner(ip, 21)); break;
    case 3: if (hasPort(h, 23)) setField(h.banner, sizeof(h.banner), "telnet: " + readBanner(ip, 23)); break;
    case 4: if (hasPort(h, 2323)) setField(h.banner, sizeof(h.banner), "telnet: " + readBanner(ip, 2323)); break;
  }
  if (++curStep > 4) { curStep = 0; curHost++; }
}

// ---------- Derin kontroller (isteğe bağlı) ----------
void deepDefaultCreds(Host& h) {
  if (!(h.flags & F_WEB_BASIC) || !h.webPort) return;
  IPAddress ip(h.ip);
  for (int i = 0; i < CRED_COUNT; i++) {
    String up = String(DEFAULT_CREDS[i][0]) + ":" + DEFAULT_CREDS[i][1];
    String r;
    rawRequest(ip, h.webPort, httpReq(ip, h.webPort, "/", b64(up).c_str()), r, 400, 1500);
    int code = statusCode(r);
    if (code >= 200 && code < 400) {
      h.flags |= F_DEFCRED;
      String shown = String(DEFAULT_CREDS[i][0]) + "/" + (DEFAULT_CREDS[i][1][0] ? DEFAULT_CREDS[i][1] : "(bos)");
      setField(h.cred, sizeof(h.cred), shown, true);
      return;
    }
    delay(150);
  }
}
void deepAnonFtp(Host& h) {
  if (!hasPort(h, 21)) return;
  WiFiClient c;
  c.setTimeout(1500);
  if (!c.connect(IPAddress(h.ip), 21)) return;
  String l = c.readStringUntil('\n');
  if (l.startsWith("220")) {
    c.print("USER anonymous\r\n");
    l = c.readStringUntil('\n');
    if (l.startsWith("331") || l.startsWith("230")) {
      if (l.startsWith("331")) { c.print("PASS anonymous@example.com\r\n"); l = c.readStringUntil('\n'); }
      while (l.startsWith("230-")) l = c.readStringUntil('\n');
      if (l.startsWith("230")) h.flags |= F_ANONFTP;
    }
    c.print("QUIT\r\n");
  }
  c.stop();
}
void deepRtsp(Host& h) {
  if (!hasPort(h, 554)) return;
  IPAddress ip(h.ip);
  const char* paths[] = {"/", "/Streaming/Channels/101", "/cam/realmonitor?channel=1&subtype=0", "/live", "/stream1"};
  for (const char* p : paths) {
    String req = String("DESCRIBE rtsp://") + ip.toString() + ":554" + p + " RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\nUser-Agent: AgHaritasi\r\n\r\n";
    String r;
    rawRequest(ip, 554, req, r, 300, 1500);
    int code = statusCode(r);
    if (code == 200) { h.flags |= F_RTSP_OPEN; return; }
    if (code == 401) { h.flags |= F_RTSP_AUTH; return; }
  }
}
void doDeepStep() {
  while (curHost < hostCount && hosts[curHost].self) { curHost++; curStep = 0; }
  if (curHost >= hostCount) { curHost = 0; curStep = 0; upnpIdx = 0; phase = P_UPNP; return; }
  Host& h = hosts[curHost];
  switch (curStep) {
    case 0: deepDefaultCreds(h); break;
    case 1: deepAnonFtp(h); break;
    case 2: deepRtsp(h); break;
  }
  if (++curStep > 2) { curStep = 0; curHost++; }
}

// ---------- UPnP cihaz açıklaması ----------
void doUpnpStep() {
  if (upnpIdx >= ssdpCount) { phase = P_NB_SEND; return; }
  SsdpEnt& e = ssdp[upnpIdx++];
  Host* h = findHost(e.ip);
  if (!h) return;
  String url = e.loc;
  if (!url.startsWith("http://")) return;
  url = url.substring(7);
  int sl = url.indexOf('/');
  String hostport = sl >= 0 ? url.substring(0, sl) : url;
  String path = sl >= 0 ? url.substring(sl) : "/";
  int col = hostport.indexOf(':');
  uint16_t port = col >= 0 ? hostport.substring(col + 1).toInt() : 80;
  IPAddress ip;
  if (!ip.fromString(col >= 0 ? hostport.substring(0, col) : hostport)) return;
  String r;
  rawRequest(ip, port, httpReq(ip, port, path, nullptr), r, 4000, 2500);
  int b = r.indexOf("\r\n\r\n");
  if (b < 0) return;
  String body = r.substring(b);
  String fn = tagVal(body, "<friendlyName", "</friendlyName>");
  String mf = tagVal(body, "<manufacturer", "</manufacturer>");
  String mn = tagVal(body, "<modelName", "</modelName>");
  String mnum = tagVal(body, "<modelNumber", "</modelNumber>");
  String model = mf;
  if (mn.length()) { if (model.length()) model += " "; model += mn; }
  if (mnum.length() && mn.indexOf(mnum) < 0) { model += " "; model += mnum; }
  if (model.length()) setField(h->model, sizeof(h->model), model, true);   // UPnP bilgisi en güvenilir
  if (fn.length()) setField(h->name, sizeof(h->name), fn);
}

// ---------- NetBIOS ----------
void doNbSend() {
  uint8_t q[50] = {0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 'C', 'K'};
  for (int i = 15; i < 45; i++) q[i] = 'A';
  q[45] = 0x00; q[46] = 0x00; q[47] = 0x21; q[48] = 0x00; q[49] = 0x01;
  udp.begin(13737);
  for (int i = 0; i < hostCount; i++) {
    if (hosts[i].self) continue;
    udp.beginPacket(IPAddress(hosts[i].ip), 137);
    udp.write(q, sizeof(q));
    udp.endPacket();
    delay(2);
  }
  phaseDeadline = millis() + 1500;
  phase = P_NB_WAIT;
}
void doNbWait() {
  int len = udp.parsePacket();
  if (len > 0) {
    uint8_t buf[512];
    int r = udp.read(buf, sizeof(buf));
    Host* h = findHost((uint32_t)udp.remoteIP());
    if (h && r > 57) {
      int num = buf[56];
      for (int i = 0; i < num; i++) {
        int off = 57 + i * 18;
        if (off + 18 > r) break;
        if (buf[off + 15] == 0x00 && !(buf[off + 16] & 0x80)) {
          char nm[16];
          memcpy(nm, &buf[off], 15); nm[15] = 0;
          for (int k = 14; k >= 0 && nm[k] == ' '; k--) nm[k] = 0;
          setField(h->name, sizeof(h->name), String(nm), true);
          h->nb = true;
          break;
        }
      }
    }
  }
  if ((int32_t)(millis() - phaseDeadline) > 0) { udp.stop(); mdnsIdx = 0; phase = P_MDNS; }
}

// ---------- mDNS ----------
void doMdnsStep() {
  if (mdnsIdx >= MDNS_COUNT) { phase = P_ANALYZE; return; }
  const char* svc = MDNS_SERVICES[mdnsIdx++];
  uint32_t n = MDNS.queryService(svc, "tcp", MDNS_WAIT_MS);
  for (uint32_t i = 0; i < n; i++) {
    Host* h = findHost((uint32_t)MDNS.IP(i));
    if (!h) continue;
    addSvc(h, svc);
    String hn = MDNS.hostname(i);
    if (hn.length()) {
      int dot = hn.indexOf(".local");
      if (dot > 0) hn = hn.substring(0, dot);
      setField(h->name, sizeof(h->name), hn);
    }
  }
  MDNS.removeQuery();
}

// ---------- Analiz: yeni cihazlar ----------
void doAnalyze() {
  bool baseline = (cfg.knownCount == 0);
  int newCount = 0;
  for (int i = 0; i < hostCount; i++) {
    Host& h = hosts[i];
    if (h.self || macZero(h.mac)) continue;
    if (!isKnown(h.mac)) {
      addKnown(h.mac);
      if (!baseline) {
        h.isNew = true;
        newCount++;
        addEvent(EV_NEW_DEVICE, IPAddress(h.ip).toString() + " " + macStr(h.mac));
      }
    }
  }
  saveCfg();
  scanEndMs = millis();
  addEvent(EV_SCAN_DONE, String(hostCount) + " cihaz, " + String(newCount) + " yeni");
  phase = P_DONE;
}

int progress() {
  switch (phase) {
    case P_WIFI:    return 2;
    case P_ARP: {
      uint32_t span = netLast - netBase;
      uint32_t done = (uint32_t)arpPass * span + (arpNext - netBase);
      return 4 + (int)(31UL * done / (span * ARP_PASSES));
    }
    case P_SSDP:    return 36;
    case P_PORTS:   return 40 + (hostCount ? 30 * curHost / hostCount : 30);
    case P_BANNER:  return 70 + (hostCount ? 10 * curHost / hostCount : 10);
    case P_DEEP:    return 80 + (hostCount ? 6 * curHost / hostCount : 6);
    case P_UPNP:    return 87;
    case P_NB_SEND:
    case P_NB_WAIT: return 90;
    case P_MDNS:    return 92 + 7 * mdnsIdx / MDNS_COUNT;
    case P_ANALYZE: return 99;
    case P_DONE:    return 100;
    default:        return 0;
  }
}
const char* phaseName() {
  switch (phase) {
    case P_NOCFG: return "nocfg";       case P_CONNECTING: return "connecting";
    case P_WIFI: return "wifi";         case P_ARP: return "arp";
    case P_SSDP: return "ssdp";         case P_PORTS: return "ports";
    case P_BANNER: return "banner";     case P_DEEP: return "deep";
    case P_UPNP: return "upnp";         case P_NB_SEND: case P_NB_WAIT: return "netbios";
    case P_MDNS: return "mdns";         case P_ANALYZE: return "analyze";
    case P_DONE: return "done";
  }
  return "?";
}

// =================================================================
//                              WEB / API
// =================================================================
bool fromAp() { return server.client().localIP() == AP_IP; }

bool captiveRedirect() {
  if (!fromAp()) return false;
  String host = server.hostHeader();
  if (host == AP_IP.toString() || host.startsWith(HOSTNAME)) return false;
  server.sendHeader("Location", String("http://") + AP_IP.toString() + "/", true);
  server.send(302, "text/plain", "");
  return true;
}

void handleRoot() {
  if (captiveRedirect()) return;
  server.sendHeader("Content-Encoding", "gzip");
  server.sendHeader("Cache-Control", "no-cache");
  server.send_P(200, "text/html; charset=utf-8", (PGM_P)PANEL_GZ, PANEL_GZ_LEN);
}
void handleOui() {
  server.sendHeader("Cache-Control", "public, max-age=604800");
  server.send_P(200, "application/octet-stream", (PGM_P)OUI_BIN, OUI_BIN_LEN);
}

String jbuf;
void jflush(bool force = false) {
  if (force || jbuf.length() > 1400) { server.sendContent(jbuf); jbuf = ""; }
}

void handleState() {
  bool conn = WiFi.status() == WL_CONNECTED;
  server.sendHeader("Cache-Control", "no-store");
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.send(200, "application/json", "");
  jbuf = "";
  jbuf.reserve(1600);
  jbuf += F("{\"v\":\"" FW_VERSION "\"");
  jsonStr(jbuf, "phase", phaseName());
  jbuf += F(",\"progress\":"); jbuf += progress();
  jsonStr(jbuf, "ssid", cfg.ssid);
  jbuf += F(",\"connected\":"); jbuf += conn ? "true" : "false";
  jbuf += F(",\"viaAp\":"); jbuf += fromAp() ? "true" : "false";
  jbuf += F(",\"deep\":"); jbuf += cfg.deep ? "true" : "false";
  jbuf += F(",\"scanDeep\":"); jbuf += scanDeep ? "true" : "false";
  jbuf += F(",\"monitor\":"); jbuf += cfg.monitorMin;
  jbuf += F(",\"up\":"); jbuf += millis() / 1000;
  jbuf += F(",\"scanNo\":"); jbuf += scanNo;
  jbuf += F(",\"elapsed\":"); jbuf += scanStartMs ? ((scanEndMs ? scanEndMs : millis()) - scanStartMs) / 1000 : 0;
  jbuf += F(",\"doneAgo\":"); jbuf += scanEndMs ? (long)((millis() - scanEndMs) / 1000) : -1;
  jbuf += F(",\"apSsid\":\""); jbuf += AP_SSID; jbuf += '"';
  if (conn) {
    jsonStr(jbuf, "self", WiFi.localIP().toString().c_str());
    jsonStr(jbuf, "gw", WiFi.gatewayIP().toString().c_str());
    jsonStr(jbuf, "mask", WiFi.subnetMask().toString().c_str());
    jsonStr(jbuf, "bssid", WiFi.BSSIDstr().c_str());
    jbuf += F(",\"dns\":[\""); jbuf += WiFi.dnsIP(0).toString(); jbuf += F("\",\""); jbuf += WiFi.dnsIP(1).toString(); jbuf += F("\"]");
  }
  jbuf += F(",\"inet\":{\"ok\":"); jbuf += ni.internet ? "true" : "false";
  jsonStr(jbuf, "ip", ni.pubIp); jsonStr(jbuf, "isp", ni.isp); jsonStr(jbuf, "city", ni.city); jsonStr(jbuf, "country", ni.country);
  jbuf += F("},\"wifi\":{\"rssi\":"); jbuf += ni.rssi;
  jbuf += F(",\"ch\":"); jbuf += ni.ch;
  jbuf += F(",\"enc\":\""); jbuf += (ni.enc >= 0 ? encStr(ni.enc) : ""); jbuf += '"';
  jbuf += F(",\"wps\":"); jbuf += ni.wps ? "true" : "false";
  jbuf += F(",\"tkip\":"); jbuf += ni.tkip ? "true" : "false";
  jbuf += F(",\"nets\":"); jbuf += ni.nets;
  jbuf += F(",\"chs\":[");
  for (int c = 1; c <= 13; c++) { if (c > 1) jbuf += ','; jbuf += ni.chCount[c]; }
  jbuf += F("]},\"aps\":[");
  for (int i = 0; i < apCount; i++) {
    ApInfo& a = aps[i];
    if (i) jbuf += ',';
    jbuf += F("{\"s\":\""); jsonEsc(jbuf, a.ssid);
    jbuf += F("\",\"b\":\""); jbuf += macStr(a.bssid);
    jbuf += F("\",\"c\":"); jbuf += a.ch;
    jbuf += F(",\"r\":"); jbuf += (int)a.rssi;
    jbuf += F(",\"e\":\""); jbuf += encStr(a.enc);
    jbuf += F("\",\"w\":"); jbuf += a.wps ? 1 : 0;
    jbuf += F(",\"t\":"); jbuf += a.tkip ? 1 : 0;
    jbuf += F(",\"h\":"); jbuf += a.hidden ? 1 : 0;
    jbuf += '}';
    jflush();
  }
  jbuf += F("],\"events\":[");
  for (int i = 0; i < evCount; i++) {
    const Ev& e = events[(evHead - 1 - i + EV_SIZE) % EV_SIZE];
    if (i) jbuf += ',';
    jbuf += F("{\"u\":"); jbuf += e.up;
    jbuf += F(",\"k\":"); jbuf += e.k;
    jsonStr(jbuf, "d", e.d);
    jbuf += '}';
  }
  jbuf += F("],\"hosts\":[");
  jflush();
  for (int i = 0; i < hostCount; i++) {
    Host& h = hosts[i];
    if (i) jbuf += ',';
    jbuf += F("{\"ip\":\""); jbuf += IPAddress(h.ip).toString(); jbuf += '"';
    jsonStr(jbuf, "mac", macStr(h.mac).c_str());
    jsonStr(jbuf, "n", h.name);
    jsonStr(jbuf, "m", h.model);
    jsonStr(jbuf, "sv", h.server);
    jsonStr(jbuf, "bn", h.banner);
    jsonStr(jbuf, "s", h.svc);
    jsonStr(jbuf, "cr", h.cred);
    jbuf += F(",\"f\":"); jbuf += h.flags;
    jbuf += F(",\"wp\":"); jbuf += h.webPort;
    jbuf += F(",\"nb\":"); jbuf += h.nb ? 1 : 0;
    jbuf += F(",\"me\":"); jbuf += h.self ? 1 : 0;
    jbuf += F(",\"nw\":"); jbuf += h.isNew ? 1 : 0;
    jbuf += F(",\"p\":[");
    bool first = true;
    for (int k = 0; k < PORT_COUNT; k++) if (h.ports & (1ULL << k)) { if (!first) jbuf += ','; jbuf += PORTS[k].port; first = false; }
    jbuf += F("]}");
    jflush();
  }
  jbuf += F("]}");
  jflush(true);
  server.sendContent("");
}

void handleRescan() {
  if (WiFi.status() == WL_CONNECTED && (phase == P_DONE)) scanRequested = true;
  server.send(200, "application/json", "{\"ok\":true}");
}
void handleNets() {
  int n = WiFi.scanNetworks(false, false);
  String j = "[";
  for (int i = 0; i < n && i < 25; i++) {
    if (i) j += ',';
    j += F("{\"s\":\""); jsonEsc(j, WiFi.SSID(i).c_str());
    j += F("\",\"r\":"); j += WiFi.RSSI(i);
    j += F(",\"c\":"); j += WiFi.channel(i);
    j += F(",\"e\":\""); j += encStr(WiFi.encryptionType(i));
    j += F("\"}");
  }
  j += ']';
  WiFi.scanDelete();
  server.send(200, "application/json", j);
}
void handleSave() {
  if (!server.hasArg("ssid") || server.arg("ssid").length() == 0 || server.arg("ssid").length() > 32 || server.arg("pass").length() > 64) {
    server.send(400, "application/json", "{\"ok\":false}");
    return;
  }
  bool netChanged = strcmp(cfg.ssid, server.arg("ssid").c_str()) != 0;
  strncpy(cfg.ssid, server.arg("ssid").c_str(), 32); cfg.ssid[32] = 0;
  strncpy(cfg.pass, server.arg("pass").c_str(), 64); cfg.pass[64] = 0;
  if (netChanged) cfg.knownCount = 0;     // yeni ağ = yeni cihaz geçmişi
  saveCfg();
  server.send(200, "application/json", "{\"ok\":true}");
  delay(200);
  WiFi.disconnect();
  WiFi.begin(cfg.ssid, cfg.pass);
  hostCount = 0;
  phase = P_CONNECTING;
}
void handleForget() {
  cfg.ssid[0] = 0; cfg.pass[0] = 0; cfg.knownCount = 0;
  saveCfg();
  WiFi.disconnect();
  hostCount = 0;
  phase = P_NOCFG;
  server.send(200, "application/json", "{\"ok\":true}");
}
void handleSettings() {
  if (server.hasArg("deep")) cfg.deep = server.arg("deep") == "1" ? 1 : 0;
  if (server.hasArg("monitor")) { int m = server.arg("monitor").toInt(); cfg.monitorMin = (m < 0) ? 0 : (m > 240 ? 240 : m); }
  if (server.hasArg("resetKnown")) cfg.knownCount = 0;
  saveCfg();
  addEvent(EV_SETTINGS, String("derin=") + cfg.deep + " izleme=" + cfg.monitorMin + "dk");
  server.send(200, "application/json", "{\"ok\":true}");
}
void handleNotFound() {
  if (captiveRedirect()) return;
  server.send(404, "text/plain", "Not found");
}

// =================================================================
//                                LED
// =================================================================
void updateLed() {
  uint32_t t = millis();
  bool on;
  switch (phase) {
    case P_NOCFG: case P_CONNECTING: on = (t / 600) % 2; break;
    case P_DONE:                     on = (t % 3000) < 40; break;
    default:                         on = (t / 120) % 2; break;
  }
  digitalWrite(LED_PIN, on ? LOW : HIGH);
}

// =================================================================
//                            SETUP / LOOP
// =================================================================
void setup() {
  Serial.begin(115200);
  delay(200);
  Serial.println(F("\n\n=== AG HARITASI v" FW_VERSION " ==="));
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, HIGH);

  EEPROM.begin(sizeof(Cfg) + 8);
  loadCfg();

  WiFi.persistent(false);
  WiFi.mode(WIFI_AP_STA);
  WiFi.hostname(HOSTNAME);
  WiFi.softAPConfig(AP_IP, AP_IP, IPAddress(255, 255, 255, 0));
  WiFi.softAP(AP_SSID, strlen(AP_PASS) >= 8 ? AP_PASS : nullptr);
  dns.setErrorReplyCode(DNSReplyCode::NoError);
  dns.start(53, "*", AP_IP);

  gotIpHandler = WiFi.onStationModeGotIP([](const WiFiEventStationModeGotIP&) { gotIpFlag = true; });
  discHandler  = WiFi.onStationModeDisconnected([](const WiFiEventStationModeDisconnected&) { discFlag = true; });

  addEvent(EV_BOOT, "v" FW_VERSION);
  if (cfg.ssid[0]) {
    WiFi.begin(cfg.ssid, cfg.pass);
    phase = P_CONNECTING;
    Serial.printf("Baglaniliyor: %s\n", cfg.ssid);
  } else {
    phase = P_NOCFG;
    Serial.println(F("Ayar yok. 'AgHaritasi' Wi-Fi agina baglanin -> http://192.168.4.1"));
  }

  if (MDNS.begin(HOSTNAME)) MDNS.addService("http", "tcp", 80);

  server.on("/", handleRoot);
  server.on("/oui.bin", handleOui);
  server.on("/api/state", handleState);
  server.on("/api/rescan", HTTP_POST, handleRescan);
  server.on("/api/nets", handleNets);
  server.on("/api/save", HTTP_POST, handleSave);
  server.on("/api/forget", HTTP_POST, handleForget);
  server.on("/api/settings", HTTP_POST, handleSettings);
  server.onNotFound(handleNotFound);
  server.begin();
}

void loop() {
  dns.processNextRequest();
  server.handleClient();
  MDNS.update();
  updateLed();

  if (gotIpFlag) {
    gotIpFlag = false;
    Serial.printf("Baglandi! Panel: http://%s/  |  http://%s.local/\n", WiFi.localIP().toString().c_str(), HOSTNAME);
    addEvent(EV_CONNECTED, WiFi.localIP().toString());
    startScan();
  }
  if (discFlag) {
    discFlag = false;
    if (phase != P_NOCFG && phase != P_CONNECTING) addEvent(EV_DISCONNECTED, cfg.ssid);
  }
  if (scanRequested) { scanRequested = false; startScan(); }

  if (phase != P_NOCFG && phase != P_CONNECTING && WiFi.status() != WL_CONNECTED) phase = P_CONNECTING;

  // Sürekli izleme: X dakikada bir otomatik tarama
  if (phase == P_DONE && cfg.monitorMin > 0 && millis() - scanEndMs > (uint32_t)cfg.monitorMin * 60000UL) startScan();

  switch (phase) {
    case P_WIFI:    doWifiPhase();  break;
    case P_ARP:     doArpStep();    break;
    case P_SSDP:    doSsdpStep();   break;
    case P_PORTS:   doPortStep();   break;
    case P_BANNER:  doBannerStep(); break;
    case P_DEEP:    doDeepStep();   break;
    case P_UPNP:    doUpnpStep();   break;
    case P_NB_SEND: doNbSend();     break;
    case P_NB_WAIT: doNbWait();     break;
    case P_MDNS:    doMdnsStep();   break;
    case P_ANALYZE: doAnalyze();    break;
    default: break;
  }
}
