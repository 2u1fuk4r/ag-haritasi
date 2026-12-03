3 dolarlık bir kartla bir ağın güvenlik röntgenini çekmek mümkün mü? 📡

Masamda duran bir NodeMCU'yu (ESP8266) cebe sığan bir ağ topolojisi ve güvenlik tarayıcısına dönüştürdüm: **Ağ Haritası**.

🔌 Kartı bir şarj aletine takıyorsunuz, telefonunuzla onun Wi-Fi ağına bağlanıyorsunuz ve panel kendiliğinden açılıyor. Kurulum yok, uygulama yok, ek donanım yok.

Ağa katıldıktan sonra yaklaşık 2–4 dakikada şunları yapıyor:
🗺️ Tüm cihazları ARP ile bulup bölgelere ayrılmış bir topoloji haritası çiziyor
🔍 Port, banner, UPnP, NetBIOS ve mDNS bilgilerinden cihaz türünü ve modelini tanıyor
🛡️ WPS, Evil Twin, ARP zehirlenmesi şüphesi, açık RDP/VNC/Telnet/ADB, şifresiz MQTT/FTP gibi 30 farklı riski kontrol edip A–F arası güvenlik puanı veriyor
📶 Wi-Fi kanal spektrumunu ve mesh erişim noktalarını gösteriyor
📄 Tek tıkla PDF, JSON veya CSV rapor üretiyor

İzin alınmış bir ofis ağında yaptığım testte 50 cihaz buldu ve 3 yazıcıda açık VNC ile bir bilgisayarda açık RDP tespit etti. Hiçbiri saldırı değil, ama her ağda sessizce açık kalan kapılar bunlar.

Teknik tarafta en keyifli kısım kısıtlarla çalışmaktı:
• 80 KB RAM'e sığan, ekranı dondurmayan bir tarama motoru
• Framework'süz, gzip ile 38 KB'a sıkıştırılıp kartın içine gömülen, internetsiz çalışan bir panel
• 8.800 MAC önekli üretici veritabanının 20 KB'a sığdırılması

Proje açık kaynak (MIT). Detaylı yazı Medium'da, kodlar GitHub'da 👇
🔗 GitHub: [link]
🔗 Medium: [link]

⚠️ Bu bir savunma ve farkındalık aracıdır. Yalnızca size ait veya izin aldığınız ağlarda kullanın.

#SiberGüvenlik #ESP8266 #IoT #NetworkSecurity #AçıkKaynak #Arduino #BilgiGüvenliği
