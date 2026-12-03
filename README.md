<div align="center">

# 📡 NetMap · Ağ Haritası

**A $3 network watchtower.** Turn a single ESP8266 into a pocket network topology mapper & security scanner with a professional web dashboard.

[Türkçe README](README.tr.md) · [How it works](#-how-it-works) · Demo: open `web/panel.html?demo` in a browser (or via GitHub Pages)

![ESP8266](https://img.shields.io/badge/ESP8266-NodeMCU%20%7C%20ESP--12F-blue) ![Arduino](https://img.shields.io/badge/Arduino-IDE%202.x-00979D) ![No libraries](https://img.shields.io/badge/extra%20libraries-none-success) ![License](https://img.shields.io/badge/license-MIT-green)

![Topology](docs/screenshots/en/01-topology.jpg)

</div>

> ⚠️ **Legal notice:** Only use NetMap on networks you own or have **written permission** to test. Unauthorized network scanning may be a criminal offence in your country.

---

## ✨ Features

**Zero-config captive portal**
- Plug the board into any USB charger → it broadcasts the `AgHaritasi` Wi-Fi.
- Join it with your phone/PC and the dashboard **opens automatically** (like hotel Wi-Fi login pages).
- Pick the network to analyze, enter the password, done.

**Network discovery**
- ARP sweep of the whole /24 (finds devices that block ping)
- TCP service check — 30 ports (quick) or 49 ports (deep)
- Service banners: HTTP `Server` / page title, SSH, FTP, Telnet
- UPnP/SSDP device descriptions (manufacturer + model)
- NetBIOS computer names, mDNS services (Chromecast, AirPlay, printers, HomeKit…)
- MAC vendor lookup from a built-in IEEE OUI database (8,800+ prefixes, 20 KB)

**Security assessment**
- Wi-Fi: open/WEP/TKIP, **WPS enabled**, **evil-twin detection**, channel congestion
- **ARP-spoofing (MITM) suspicion**, unexpected DNS servers, UPnP-IGD on the router
- Risky services: Telnet, ADB, RDP, VNC, exposed databases, insecure DVR protocols, MQTT, SMB, FTP…
- Optional **deep scan**: default credentials (HTTP Basic), anonymous FTP, unauthenticated RTSP camera streams
- 30 finding types, 5 severity levels, A–F **security score**, remediation advice for every finding
- **New-device detection** and continuous monitoring (auto-rescan every 5–60 min)

**Professional dashboard** (works offline, served from the ESP)
- Hierarchical **topology map** (Internet → router → zones) with pan/zoom/search, plus radial view
- Device inventory table, device detail drawer, Wi-Fi spectrum analyzer
- Printable report → PDF, JSON and CSV export
- Turkish 🇹🇷 / English 🇬🇧, desktop & mobile

## 📸 Screenshots

| Overview | Devices |
|---|---|
| ![](docs/screenshots/en/02-overview.jpg) | ![](docs/screenshots/en/03-devices.jpg) |
| **Security** | **Wi-Fi analyzer** |
| ![](docs/screenshots/en/05-security.jpg) | ![](docs/screenshots/en/06-wifi.jpg) |
| **Device detail** | **Report** |
| ![](docs/screenshots/en/04-device-detail.jpg) | ![](docs/screenshots/en/07-report.jpg) |

<p align="center"><img src="docs/screenshots/10-mobile-setup-demo.png" width="260"> <img src="docs/screenshots/09-mobile-topology-demo.png" width="260"></p>

*Screenshots use the built-in demo network (fictional data) for privacy. NetMap was also tested on a real office network with permission.*

## 🧰 Hardware

| | |
|---|---|
| Board | Any ESP8266 with 4 MB flash: NodeMCU v2/v3, Wemos D1 mini, bare ESP-12F |
| Power | Any USB charger / power bank |
| Extras | **None** |

<img src="docs/screenshots/hardware-nodemcu.jpg" width="300">

## 🚀 Installation

1. Install **Arduino IDE 2.x**.
2. *File → Preferences → Additional boards manager URLs*:
   ```
   https://arduino.esp8266.com/stable/package_esp8266com_index.json
   ```
   ![](docs/screenshots/boards-manager-url.png)
3. *Tools → Board → Boards Manager* → install **esp8266 by ESP8266 Community**.
4. Open `firmware/AgHaritasi/AgHaritasi.ino` and select:
   - Board: **NodeMCU 1.0 (ESP-12E Module)** or **Generic ESP8266 Module**
   - Flash size: **4MB (FS:1MB OTA:~1019KB)**
   - Port: your USB-serial port (CH340 / CP2102 driver may be required)

   | Port selection | Windows Device Manager (CH340) |
   |---|---|
   | ![](docs/screenshots/board-port-select.png) | ![](docs/screenshots/device-manager-ch340.png) |
5. Click **Upload**. No extra libraries needed.

   ![](docs/screenshots/arduino-ide-upload.png)
6. Join the **`AgHaritasi`** Wi-Fi (password `harita1234`). The dashboard opens automatically, or browse to `http://192.168.4.1`.

After it joins your network the dashboard is also reachable at `http://agharitasi.local` or the IP printed on the serial monitor (115200 baud).

## 🔬 How it works

```
 Phone / PC ──Wi-Fi──► [ ESP8266  AP: "AgHaritasi" ]   ← setup + dashboard (captive portal)
                              │  (AP + STA at the same time)
                              ▼
                    [ Target network ] ──► Router ──► Internet
                              │
          ARP · TCP · SSDP · NetBIOS · mDNS · HTTP/RTSP probes
                              ▼
                        Every device on the LAN
```

The ESP runs in **AP+STA** mode: it hosts its own access point for the dashboard while joining the target network as a normal client. A wildcard DNS server makes phones detect a captive portal and pop the dashboard open.

The scan is a **non-blocking state machine** (the web UI stays responsive):

| # | Phase | Method | Result |
|---|---|---|---|
| 1 | Wi-Fi | Passive scan, beacon info, `1.1.1.1:443` reachability, ip-api.com | Encryption, WPS, TKIP, mesh nodes, evil twins, channel load, ISP |
| 2 | ARP | lwIP `etharp_request` in batches of 6 over the /24, ×2 passes | IP + MAC of live hosts |
| 3 | SSDP | `M-SEARCH` to `239.255.255.250:1900` | UPnP devices, router UPnP-IGD |
| 4 | Ports | TCP connect, 220 ms timeout | Open services |
| 5 | Banners | HTTP `GET /`, SSH/FTP/Telnet greeting | Server software, page titles, versions |
| 6 | Deep *(opt.)* | HTTP Basic default creds, `USER anonymous`, RTSP `DESCRIBE` | Default passwords, anon FTP, open camera streams |
| 7 | UPnP | Fetch `description.xml` | Manufacturer / model |
| 8 | NetBIOS | NBSTAT query on UDP 137 | Windows host names |
| 9 | mDNS | 14 service types | TVs, printers, Apple, HomeKit… |
| 10 | Analyze | Compare MACs with EEPROM history | New devices |

The ESP only collects **raw data** and serves it as streamed JSON (`/api/state`). All interpretation happens in the browser: rule-based device fingerprinting (ports + OUI vendor + names + randomized-MAC bit + mesh-BSSID proximity), finding aggregation, the security score (`100·e^(−penalty/150)`, capped by worst severity) and the topology layout.

## 🗂 Project structure

```
firmware/AgHaritasi/
  AgHaritasi.ino      scan engine, captive portal, JSON API
  panel_gz.h          dashboard (gzip, generated)
  oui_data.h          MAC vendor DB (generated)
web/
  panel.html          dashboard source (open with ?demo for a live demo)
  oui.bin             compact IEEE OUI subset
tools/build_panel.py  regenerates the two headers after editing the panel
docs/screenshots/     images
```

Edit the dashboard → `python3 tools/build_panel.py` → upload.

## ⚠️ Limitations

- 2.4 GHz only (devices on the router's 5 GHz band are still discovered via ARP).
- Scans one /24 and keeps up to 50 hosts; TCP only, no UDP port scan.
- Not nmap: no OS fingerprinting or version database — device types are estimates.
- Topology is a logical grouping; the ESP cannot see physical switch/AP attachment.
- Optional ISP lookup contacts `ip-api.com` (disable with `ISP_LOOKUP = false`).

## 🛣 Roadmap

- [ ] ESP32 port (more RAM → more hosts, faster scans)
- [ ] Telegram / webhook alerts for new devices
- [ ] Deauth / evil-twin live monitor
- [ ] OTA updates

## 📄 License

MIT — see [LICENSE](LICENSE). Use responsibly.
