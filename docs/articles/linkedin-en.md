Can a $3 board give you a security X-ray of a network? 📡

I turned a spare NodeMCU (ESP8266) into a pocket network topology mapper and security scanner: **NetMap**.

🔌 Plug it into a phone charger, join its Wi-Fi, and the dashboard opens by itself (captive portal). No install, no app, no extra hardware.

Once it joins a network, in about 2–4 minutes it:
🗺️ Discovers every device via ARP and draws a zoned topology map
🔍 Identifies device types and models from ports, banners, UPnP, NetBIOS and mDNS
🛡️ Checks 30 risk types (WPS, evil twins, ARP-spoofing signs, exposed RDP/VNC/Telnet/ADB, cleartext MQTT/FTP…) and assigns an A–F security grade
📶 Shows the Wi-Fi channel spectrum and mesh access points
📄 Exports a one-click PDF, JSON or CSV report

On an office network I had permission to test, it found 50 devices, flagged VNC open on 3 printers and RDP exposed on a PC. Not attacks, just the quiet open doors every network accumulates.

The fun part was engineering within tight limits:
• A non-blocking scan engine that fits in ~80 KB of RAM
• A framework-free dashboard, gzipped to 38 KB, embedded in flash and fully offline
• An 8,800-prefix MAC vendor database squeezed into 20 KB

It's open source (MIT). Full write-up on Medium, code on GitHub 👇
🔗 GitHub: [link]
🔗 Medium: [link]

⚠️ Defensive/awareness tool. Only use it on networks you own or are authorized to test.

#Cybersecurity #ESP8266 #IoT #NetworkSecurity #OpenSource #EmbeddedSystems #InfoSec
