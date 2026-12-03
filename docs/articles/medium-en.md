# I X-Rayed a Network with a $3 Board: Building a Topology Mapper & Security Scanner on an ESP8266

*How a forgotten NodeMCU turned into a pocket network-mapping and security-assessment tool that opens right on your phone.*

---

[Image: hardware-nodemcu.jpg]
*The entire hardware bill of materials: one NodeMCU (ESP8266) and a USB cable.*

## The idea

I had an ESP-12F NodeMCU lying around. Instead of yet another temperature sensor or smart plug, I wanted to build something useful for cybersecurity:

> "If I carry this tiny board into a network, can it show me what's on it, what each device is, and where the risks are, as a clear map?"

No extra screen, no sensors, no laptop. Just one ESP8266.

The result is **NetMap (Ağ Haritası)**. Plug the board into a phone charger, join its Wi-Fi, and a professional security dashboard pops up.

[Image: 01-topology.jpg]
*Auto-generated topology map. Screenshots use demo data for privacy.*

## A dashboard that opens itself

The first challenge was how the user reaches the dashboard. The ESP8266 has no native USB (the CH340 chip only handles flashing), so "plug it into a PC and it opens" was not an option.

The answer is the same trick hotel Wi-Fi uses: a **captive portal**.

- The ESP runs in two modes at once:
  - **AP:** it broadcasts its own `AgHaritasi` Wi-Fi.
  - **STA:** it joins the target network like any normal device.
- On its own Wi-Fi it runs a tiny wildcard DNS server that answers every domain with its own address.
- When a phone joins, it sends an "is there internet?" check. That request lands on the ESP, so the phone thinks it found a login page and opens the dashboard **automatically**.

[Image: 10-mobile-setup-demo.png]
*First-time setup: pick the network to analyze right from your phone.*

## What happens on the wire: a 10-phase scan

You can't run nmap on an ESP8266. We have an 80 MHz CPU and roughly 80 KB of RAM. So I wrote lightweight versions of each technique I needed:

1. **Wi-Fi analysis:** Scans nearby networks and checks the encryption type, whether **WPS is on**, legacy TKIP, and channel congestion. A network with the same name but different security settings triggers an **evil twin** warning.
2. **ARP sweep:** Asks all 254 addresses "who has this IP?". Even devices that block ping must answer ARP, because the network can't work otherwise. The ESP8266's ARP table only holds 10 entries, so requests go out in batches of 6 and the table is read after each batch.
3. **SSDP/UPnP:** Broadcasts a UPnP discovery message. This reveals whether the router has UPnP enabled.
4. **Port check:** Tries 30 critical ports on every device (49 in deep mode).
5. **Banners:** Reads web server names, page titles and SSH/FTP versions.
6. **Deep checks (optional):** Default passwords, anonymous FTP, unauthenticated camera streams.
7. **UPnP descriptions:** Reads the manufacturer and model from the device's own XML file.
8. **NetBIOS:** Asks Windows machines for their names.
9. **mDNS:** Listens for Chromecast, AirPlay, printers, HomeKit and similar services.
10. **Analysis:** Compares against previous scans to flag **new devices**.

The scan is a non-blocking state machine. Each loop does a small slice of work, so the dashboard never freezes and progress streams live.

## "What *is* this device?"

An IP and a MAC address alone don't say much. Device type comes from combining several signals:

- **Vendor:** About 8,800 MAC prefixes from 68 common vendors, taken from the IEEE OUI registry, compressed to 20 KB and embedded in the board.
- **Open ports:** 554 means a camera, 9100 a printer, 62078 an iPhone, and so on.
- **Names:** From NetBIOS, mDNS and UPnP.
- **Randomized MACs:** Modern phones use random MACs for privacy, and a single bit in the address gives this away.

[Image: 03-devices.jpg]
*Device inventory. Printers, a camera, a NAS and PCs were all recognized automatically.*

For example, in the real office test the exact model of the multifunction printers was identified through UPnP and mDNS, with no configuration.

[Image: 04-device-detail.jpg]
*Device detail: open ports, banners and device-specific findings.*

## The security score

Findings fall into 5 severity levels, and each one comes with remediation advice. The score is `100 × e^(−penalty/150)`, capped by the worst finding, so a single critical issue is enough to keep a network from getting an A.

[Image: 05-security.jpg]
*Security score and findings (demo network).*

I also tested it on a real office network with permission. That 50-device network scored C (67/100), and the highlights were:

- **VNC** open on 3 multifunction printers (high)
- **Remote Desktop (RDP)** open on a PC (high)
- Cleartext **FTP** and **MQTT**, open **SMB** shares, an exposed camera stream port (medium)

None of these came from an attack. They are the kind of doors every network leaves open without anyone noticing, and the tool's job is to make them visible.

## The Wi-Fi side

[Image: 06-wifi.jpg]
*Channel spectrum, mesh access points and neighboring networks.*

The Wi-Fi tab has a channel spectrum like a professional analyzer. **Mesh access points** are detected automatically and added to the topology, and a less crowded channel is suggested when yours is busy.

## The report

[Image: 07-report.jpg]
*A printable security report, one click away from a PDF.*

Results can be exported as a printable report (PDF), JSON or CSV.

## Squeezing a web app into 1 MB of flash

The dashboard had to work offline, because a phone on the ESP's Wi-Fi has no internet. So:

- No frameworks and no external libraries. Everything is plain HTML, CSS, JavaScript and hand-drawn SVG.
- The 115 KB dashboard is gzipped to **38 KB** and embedded in flash.
- The ESP streams raw JSON in chunks. Device classification, scoring and topology layout all run in the browser, which keeps the ESP within its 80 KB of RAM.
- The dashboard is bilingual (Turkish/English) and works on desktop and mobile.

## Limitations

This doesn't replace nmap:

- It can only join 2.4 GHz networks.
- It scans a single /24 and keeps up to 50 hosts.
- There is no UDP scan and no OS fingerprinting.
- The topology is a logical grouping. It can't tell which switch a device is plugged into.

Still, getting a security overview of a network in a few minutes with a $3 board and a USB cable felt genuinely useful to me.

## Setup: 5 minutes

All you need is the Arduino IDE and a USB cable. No extra libraries.

**1. Add the ESP8266 board package.** Paste the ESP8266 package URL into *File → Preferences → Additional boards manager URLs*, then install **esp8266** from the *Boards Manager*.

[Image: boards-manager-url.png]
*Adding the ESP8266 board package URL to the Arduino IDE.*

**2. Select the board and port.** The NodeMCU's USB chip is a CH340, so Windows lists it as "USB-SERIAL CH340". Choose *Generic ESP8266 Module* or *NodeMCU 1.0* as the board.

[Image: device-manager-ch340.png]
*The board's COM port in Windows Device Manager.*

[Image: board-port-select.png]
*Board and port selection in the Arduino IDE.*

**3. Upload.** Flashing takes about 23 seconds, then the board reboots itself.

[Image: arduino-ide-upload.png]
*Upload finished: "Hash of data verified".*

**4. Connect.** Join the `AgHaritasi` Wi-Fi from your phone, pick the network to analyze, and enter its password. The device does the rest.

## Important

This is a **defensive, awareness-oriented** tool. Only use it on networks you own or are explicitly authorized to test. Unauthorized scanning is illegal in many countries.

## Source code

Fully open source (MIT):
👉 **github.com/2u1fuk4r/ag-haritasi**

Next up: an ESP32 port, Telegram alerts for new devices, and live evil-twin monitoring. Ideas and PRs are welcome.

*This project was built with help from Claude, Anthropic's AI assistant.*

---

*Tags: #ESP8266 #Cybersecurity #IoT #NetworkSecurity #Arduino #OpenSource*
