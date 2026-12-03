<div align="center">

# 📡 Ağ Haritası · NetMap

**Cebinizdeki ağ nöbetçisi.** Tek bir ESP8266'yı profesyonel web paneline sahip bir ağ topolojisi haritalayıcısına ve güvenlik tarayıcısına dönüştürün.

[English README](README.md) · [Nasıl çalışır?](#-nasıl-çalışır) · Demo: `web/panel.html?demo` dosyasını tarayıcıda açın (veya GitHub Pages ile)

![ESP8266](https://img.shields.io/badge/ESP8266-NodeMCU%20%7C%20ESP--12F-blue) ![Arduino](https://img.shields.io/badge/Arduino-IDE%202.x-00979D) ![Kütüphane](https://img.shields.io/badge/ek%20k%C3%BCt%C3%BCphane-yok-success) ![Lisans](https://img.shields.io/badge/lisans-MIT-green)

![Topoloji](docs/screenshots/tr/01-topology.jpg)

</div>

> ⚠️ **Yasal uyarı:** Ağ Haritası'nı yalnızca **size ait** veya **yazılı izin aldığınız** ağlarda kullanın. İzinsiz ağ taraması TCK 243–244 kapsamında suç oluşturabilir.

---

## ✨ Özellikler

**Kurulumsuz captive portal**
- Kartı herhangi bir USB şarj aletine takın, `AgHaritasi` Wi-Fi ağı yayına girer.
- Telefon veya PC ile bu ağa bağlanınca panel **kendiliğinden açılır** (otel Wi-Fi giriş sayfaları gibi).
- Analiz edilecek ağı seçip şifresini girmeniz yeterli.

**Ağ keşfi**
- Tüm /24 alt ağında ARP taraması (ping'e cevap vermeyen cihazları da bulur)
- TCP servis kontrolü: 30 port (hızlı) veya 49 port (derin)
- Servis banner'ları: HTTP `Server` başlığı ve sayfa başlığı, SSH, FTP, Telnet
- UPnP/SSDP cihaz açıklamaları (üretici + model)
- NetBIOS bilgisayar adları, mDNS servisleri (Chromecast, AirPlay, yazıcılar, HomeKit…)
- Dahili IEEE OUI veritabanıyla MAC → üretici eşlemesi (8.800+ önek, 20 KB)

**Güvenlik değerlendirmesi**
- Wi-Fi: şifresiz/WEP/TKIP, **WPS açık**, **Evil Twin tespiti**, kanal yoğunluğu
- **ARP zehirlenmesi (MITM) şüphesi**, beklenmeyen DNS sunucusu, modemde UPnP-IGD
- Riskli servisler: Telnet, ADB, RDP, VNC, açık veritabanları, güvensiz DVR protokolleri, MQTT, SMB, FTP…
- İsteğe bağlı **derin tarama**: varsayılan şifre (HTTP Basic), anonim FTP, şifresiz RTSP kamera yayını
- 30 bulgu türü, 5 önem seviyesi, A–F **güvenlik puanı** ve her bulgu için çözüm önerisi
- **Yeni cihaz tespiti** ve sürekli izleme (5–60 dk'da bir otomatik tarama)

**Profesyonel panel** (internetsiz çalışır, ESP'nin içinden sunulur)
- Hiyerarşik **topoloji haritası** (İnternet → modem → bölgeler): yakınlaştırma, kaydırma, arama, ayrıca radyal görünüm
- Cihaz envanteri, cihaz detay paneli, Wi-Fi spektrum analizörü
- Yazdırılabilir rapor → PDF, JSON ve CSV dışa aktarım
- Türkçe 🇹🇷 / İngilizce 🇬🇧, masaüstü ve mobil

## 📸 Ekran görüntüleri

| Genel Bakış | Cihazlar |
|---|---|
| ![](docs/screenshots/tr/02-overview.jpg) | ![](docs/screenshots/tr/03-devices.jpg) |
| **Güvenlik** | **Wi-Fi analizörü** |
| ![](docs/screenshots/tr/05-security.jpg) | ![](docs/screenshots/tr/06-wifi.jpg) |
| **Cihaz detayı** | **Rapor** |
| ![](docs/screenshots/tr/04-device-detail.jpg) | ![](docs/screenshots/tr/07-report.jpg) |

<p align="center"><img src="docs/screenshots/10-mobile-setup-demo.png" width="260"> <img src="docs/screenshots/09-mobile-topology-demo.png" width="260"></p>

*Gizlilik için görsellerde dahili demo ağı (kurgusal veri) kullanılmıştır. Araç ayrıca izin alınmış gerçek bir ofis ağında test edilmiştir.*

## 🧰 Donanım

| | |
|---|---|
| Kart | 4 MB flash'lı herhangi bir ESP8266: NodeMCU v2/v3, Wemos D1 mini, çıplak ESP-12F |
| Güç | Herhangi bir USB şarj aleti veya powerbank |
| Ek parça | **Yok** |

<img src="docs/screenshots/hardware-nodemcu.jpg" width="300">

## 🚀 Kurulum

1. **Arduino IDE 2.x** kurun.
2. *File → Preferences → Additional boards manager URLs* alanına şunu ekleyin:
   ```
   https://arduino.esp8266.com/stable/package_esp8266com_index.json
   ```
   ![](docs/screenshots/boards-manager-url.png)
3. *Tools → Board → Boards Manager* → **esp8266 by ESP8266 Community** paketini kurun.
4. `firmware/AgHaritasi/AgHaritasi.ino` dosyasını açın ve şunları seçin:
   - Kart: **NodeMCU 1.0 (ESP-12E Module)** veya **Generic ESP8266 Module**
   - Flash Size: **4MB (FS:1MB OTA:~1019KB)**
   - Port: USB-seri portunuz (CH340 / CP2102 sürücüsü gerekebilir)

   | Port seçimi | Aygıt Yöneticisi (CH340) |
   |---|---|
   | ![](docs/screenshots/board-port-select.png) | ![](docs/screenshots/device-manager-ch340.png) |
5. **Yükle**'ye basın. Ek kütüphane gerekmez.

   ![](docs/screenshots/arduino-ide-upload.png)
6. **`AgHaritasi`** Wi-Fi ağına bağlanın (şifre `harita1234`). Panel kendiliğinden açılır, açılmazsa tarayıcıda `http://192.168.4.1` adresine gidin.

Cihaz ağınıza katıldıktan sonra panele `http://agharitasi.local` adresinden veya seri monitörde (115200 baud) yazan IP'den de ulaşabilirsiniz.

## 🔬 Nasıl çalışır?

```
 Telefon / PC ──Wi-Fi──► [ ESP8266  AP: "AgHaritasi" ]   ← kurulum + panel (captive portal)
                                │  (aynı anda AP + STA)
                                ▼
                      [ Analiz edilen ağ ] ──► Modem ──► İnternet
                                │
          ARP · TCP · SSDP · NetBIOS · mDNS · HTTP/RTSP sorguları
                                ▼
                         Ağdaki tüm cihazlar
```

ESP **AP+STA** modunda çalışır: panel için kendi erişim noktasını yayınlarken analiz edilen ağa sıradan bir istemci gibi bağlanır. Her alan adını kendisine yönlendiren bir DNS sunucusu sayesinde telefonlar bunu "giriş sayfası" sanıp paneli otomatik açar.

Tarama, web arayüzünü kilitlemeyen bir **durum makinesi** olarak çalışır:

| # | Aşama | Yöntem | Sonuç |
|---|---|---|---|
| 1 | Wi-Fi | Pasif tarama, beacon bilgisi, `1.1.1.1:443` erişimi, ip-api.com | Şifreleme, WPS, TKIP, mesh noktaları, Evil Twin, kanal yükü, ISP |
| 2 | ARP | lwIP `etharp_request`, /24 üzerinde 6'lı gruplar, 2 tur | Canlı cihazların IP + MAC adresi |
| 3 | SSDP | `239.255.255.250:1900` adresine `M-SEARCH` | UPnP cihazları, modemde UPnP-IGD |
| 4 | Portlar | TCP connect, 220 ms zaman aşımı | Açık servisler |
| 5 | Banner | HTTP `GET /`, SSH/FTP/Telnet karşılama satırı | Sunucu yazılımı, sayfa başlıkları, sürümler |
| 6 | Derin *(ops.)* | HTTP Basic varsayılan şifre, `USER anonymous`, RTSP `DESCRIBE` | Varsayılan şifre, anonim FTP, açık kamera yayını |
| 7 | UPnP | `description.xml` okuma | Üretici / model |
| 8 | NetBIOS | UDP 137 NBSTAT sorgusu | Windows bilgisayar adları |
| 9 | mDNS | 14 servis türü | TV, yazıcı, Apple, HomeKit… |
| 10 | Analiz | MAC'leri EEPROM geçmişiyle karşılaştırma | Yeni cihazlar |

ESP yalnızca **ham veriyi** toplar ve parça parça JSON olarak sunar (`/api/state`). Yorumlamanın tamamı tarayıcıda yapılır:
- **Cihaz türü tespiti:** Açık portlar, OUI üreticisi, isimler, rastgele MAC biti ve mesh BSSID yakınlığına dayanan kural tabanlı parmak izi.
- **Bulguların gruplanması:** Aynı sorun birden fazla cihazda varsa tek bulgu altında toplanır.
- **Güvenlik puanı:** `100·e^(−ceza/150)` formülüyle hesaplanır ve en ağır bulguya göre sınırlanır.
- **Topoloji yerleşimi:** Haritadaki konumlar tarayıcıda hesaplanır.

## 🗂 Proje yapısı

```
firmware/AgHaritasi/
  AgHaritasi.ino      tarama motoru, captive portal, JSON API
  panel_gz.h          panel (gzip, otomatik üretilir)
  oui_data.h          MAC üretici veritabanı (otomatik üretilir)
web/
  panel.html          panel kaynak kodu (?demo ile canlı demo)
  oui.bin             sıkıştırılmış IEEE OUI alt kümesi
tools/build_panel.py  paneli düzenledikten sonra iki başlık dosyasını yeniden üretir
docs/screenshots/     görseller
```

Paneli düzenleyin → `python3 tools/build_panel.py` komutunu çalıştırın → yükleyin.

## ⚠️ Sınırlamalar

- Yalnızca 2.4 GHz. Modemin 5 GHz bandındaki cihazlar yine de ARP ile bulunur.
- Tek bir /24 alt ağı taranır, en fazla 50 cihaz tutulur. Sadece TCP, UDP port taraması yok.
- nmap değildir: işletim sistemi tespiti ve sürüm veritabanı yoktur, cihaz türleri tahminidir.
- Topoloji mantıksal bir gruplamadır. ESP fiziksel switch veya AP bağlantılarını göremez.
- İsteğe bağlı ISP sorgusu `ip-api.com`'a bağlanır (`ISP_LOOKUP = false` ile kapatılabilir).

## 🛣 Yol haritası

- [ ] ESP32 sürümü (daha fazla RAM → daha çok cihaz, daha hızlı tarama)
- [ ] Yeni cihaz için Telegram / webhook bildirimi
- [ ] Canlı deauth / Evil Twin izleme
- [ ] OTA güncelleme

## 📄 Lisans

MIT. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın. Sorumlu kullanın.
