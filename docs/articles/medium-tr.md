# 3 Dolarlık Bir Kartla Ağımın Röntgenini Çektim: ESP8266 ile Ağ Topolojisi ve Güvenlik Tarayıcısı

*Masamın çekmecesinde unutulmuş bir NodeMCU'yu, telefondan açılan profesyonel bir ağ haritalama ve güvenlik analizi aracına nasıl dönüştürdüm?*

---

[Görsel: hardware-nodemcu.jpg]
*Projenin tüm donanımı: bir NodeMCU (ESP8266) ve bir USB kablosu.*

## Fikir

Elimde bir ESP-12F'li NodeMCU vardı. Sıcaklık sensörü ya da akıllı priz gibi klasik projeler yerine siber güvenlik tarafında işe yarar bir şey yapmak istedim. Aklıma şu soru geldi:

> "Bu küçük kartı herhangi bir ağa götürsem, bana ağda ne olduğunu, hangi cihazın ne olduğunu ve nerede risk bulunduğunu anlaşılır bir haritayla gösterebilir mi?"

Bunun için ek ekran, sensör ya da bilgisayar kullanmayacaktım. Tek bir ESP8266 yetecekti.

Sonuçta ortaya **Ağ Haritası (NetMap)** çıktı. Kartı bir şarj aletine takıyorsunuz, telefonunuzla onun Wi-Fi ağına bağlanıyorsunuz ve karşınıza profesyonel bir güvenlik paneli açılıyor.

[Görsel: 01-topology.jpg]
*Otomatik çıkarılan topoloji haritası. Görsellerde gizlilik için demo verisi kullanıldı.*

## Telefonda kendiliğinden açılan panel

İlk sorun kullanıcının panele nasıl ulaşacağıydı. ESP8266'nın kendi USB'si yok, kartın üzerindeki CH340 çipi sadece kod yüklemeye yarıyor. Bu yüzden "bilgisayara tak, açılsın" yaklaşımı mümkün değildi.

Çözüm, otel Wi-Fi'larındaki giriş sayfasıyla aynı teknik oldu: **captive portal**.

- ESP aynı anda iki modda çalışıyor:
  - **AP:** `AgHaritasi` adında kendi Wi-Fi ağını yayınlıyor.
  - **STA:** Analiz edilecek ağa sıradan bir cihaz gibi bağlanıyor.
- Kendi ağında küçük bir DNS sunucusu çalıştırıyor ve bütün alan adlarını kendisine yönlendiriyor.
- Telefon bağlandığında "internet var mı?" diye bir kontrol isteği atıyor. Bu istek ESP'ye düştüğü için telefon bir giriş sayfası olduğunu düşünüp paneli **kendiliğinden açıyor**.

[Görsel: 10-mobile-setup-demo.png]
*İlk kurulum: analiz edilecek ağ telefondan seçiliyor.*

## Ağda neler oluyor? 10 aşamalı tarama

ESP8266'da nmap çalıştırmak mümkün değil. Elimizde 80 MHz bir işlemci ve yaklaşık 80 KB RAM var. Bu yüzden ihtiyacım olan yöntemleri sıfırdan, hafif biçimde yazdım:

1. **Wi-Fi analizi:** Çevredeki ağlar taranıyor. Şifreleme türü, **WPS açık mı**, eski TKIP kullanılıyor mu, kanal ne kadar kalabalık bakılıyor. Aynı isimde ama farklı güvenlik ayarlarıyla yayın yapan bir ağ varsa **Evil Twin** uyarısı veriliyor.
2. **ARP taraması:** Alt ağdaki 254 adrese "bu IP kimin?" diye soruluyor. Ping'i engelleyen cihazlar bile ARP'ye cevap vermek zorunda, çünkü ağ iletişimi buna dayanıyor. ESP8266'nın ARP tablosu yalnızca 10 kayıt tutabildiği için istekler 6'şarlı gruplar halinde gönderiliyor ve tablo her gruptan sonra okunuyor.
3. **SSDP/UPnP:** Ağa UPnP keşif mesajı yayınlanıyor. Modemde UPnP açık mı, bu aşamada anlaşılıyor.
4. **Port kontrolü:** Her cihazda 30 kritik port (derin modda 49) deneniyor.
5. **Banner okuma:** Web sunucusunun adı, sayfa başlığı, SSH/FTP sürümleri okunuyor.
6. **Derin kontroller (isteğe bağlı):** Varsayılan şifre, anonim FTP ve şifresiz kamera yayını kontrol ediliyor.
7. **UPnP açıklaması:** Cihazın kendi XML dosyasından üretici ve model bilgisi alınıyor.
8. **NetBIOS:** Windows bilgisayarlara adları soruluyor.
9. **mDNS:** Chromecast, AirPlay, yazıcı ve HomeKit gibi servisler dinleniyor.
10. **Analiz:** Önceki taramalarla karşılaştırılarak ağa **yeni katılan cihazlar** bulunuyor.

Tarama bir durum makinesi olarak yazıldı. Her döngüde işin küçük bir parçası yapılıyor, böylece tarama sürerken panel donmuyor ve ilerleme canlı olarak izlenebiliyor.

## "Bu cihaz ne?" sorusu

Bir IP adresi ve MAC adresi tek başına pek bir şey anlatmıyor. Cihaz türünü bulmak için birkaç sinyal birlikte değerlendiriliyor:

- **Üretici:** IEEE'nin OUI listesinden 68 yaygın üreticiye ait yaklaşık 8.800 MAC öneki 20 KB'a sıkıştırılıp kartın içine gömüldü.
- **Açık portlar:** 554 açıksa kamera, 9100 açıksa yazıcı, 62078 açıksa iPhone gibi.
- **İsimler:** NetBIOS, mDNS ve UPnP'den gelen cihaz adları.
- **Rastgele MAC:** Modern telefonlar gizlilik için rastgele MAC kullanıyor. Bu, MAC adresindeki tek bir bitten anlaşılabiliyor.

[Görsel: 03-devices.jpg]
*Cihaz envanteri. Yazıcılar, kamera, NAS ve bilgisayarlar otomatik olarak tanındı.*

Örneğin gerçek ofis testinde çok fonksiyonlu yazıcıların tam modeli, UPnP ve mDNS bilgileri sayesinde ayrıca yapılandırma yapmadan tanındı.

[Görsel: 04-device-detail.jpg]
*Cihaz detayı: açık portlar, banner bilgisi ve o cihaza özel güvenlik bulguları.*

## Güvenlik puanı

Bulgular 5 önem seviyesine ayrılıyor ve her birine bir çözüm önerisi ekleniyor. Puan, `100 × e^(−ceza/150)` formülüyle hesaplanıyor ve en ağır bulguya göre sınırlanıyor. Yani tek bir kritik sorun bile puanın A almasını engelliyor.

[Görsel: 05-security.jpg]
*Güvenlik puanı ve bulgular (demo ağı).*

Aracı izin alınmış gerçek bir ofis ağında da test ettim. 50 cihazlık o ağ C (67/100) aldı ve öne çıkan bulgular şunlardı:

- 3 çok fonksiyonlu yazıcıda **VNC** açık (yüksek risk)
- Bir bilgisayarda **Uzak Masaüstü (RDP)** açık (yüksek risk)
- Şifresiz **FTP** ve **MQTT**, açık **SMB** paylaşımları, kamera yayın portu (orta risk)

Bunların hiçbiri bir saldırı sonucu değil. Hepsi, bir ağda kimsenin fark etmeden açık bıraktığı türden kapılar. Aracın amacı da bunları görünür kılmak.

## Wi-Fi tarafı

[Görsel: 06-wifi.jpg]
*Kanal spektrumu, mesh erişim noktaları ve çevredeki ağlar.*

Wi-Fi sekmesinde profesyonel analizörlerdeki gibi bir kanal spektrumu var. Ağın **mesh erişim noktaları** otomatik tespit edilip topolojiye ekleniyor. Wi-Fi kanalı kalabalıksa daha boş bir kanal öneriliyor.

## Rapor

[Görsel: 07-report.jpg]
*Tek tıkla PDF'e dönüşebilen güvenlik raporu.*

Sonuçlar yazdırılabilir bir rapor halinde PDF, JSON veya CSV olarak indirilebiliyor.

## 1 MB'a bir web uygulaması sığdırmak

Panel internetsiz çalışmak zorundaydı, çünkü telefon ESP'nin kendi ağına bağlıyken internete erişemiyor. Bu yüzden:

- Hiçbir framework ve harici kütüphane kullanmadım. Her şey saf HTML, CSS, JavaScript ve elle yazılmış SVG.
- 115 KB'lık panel gzip ile **38 KB**'a sıkıştırılıp ESP'nin flash belleğine gömülüyor.
- ESP veriyi parça parça JSON olarak gönderiyor. Cihaz sınıflandırma, puanlama ve topoloji yerleşimi gibi hesaplamaların hepsi tarayıcıda yapılıyor. Böylece ESP'nin 80 KB'lık RAM'i yetiyor.
- Panel Türkçe ve İngilizce destekliyor, masaüstünde ve mobilde çalışıyor.

## Sınırlamalar

Bu araç nmap'in yerini almıyor:

- Sadece 2.4 GHz ağlara bağlanabiliyor.
- Tek bir /24 alt ağı tarıyor ve en fazla 50 cihaz tutuyor.
- UDP taraması ve işletim sistemi tespiti yok.
- Topoloji mantıksal bir gruplama. Hangi cihazın hangi switch'e bağlı olduğunu bilemiyor.

Ama 3 dolarlık bir kart ve bir USB kablosuyla bir ağın birkaç dakikada genel güvenlik resmini çıkarabilmek bana oldukça değerli geldi.

## Kurulum: 5 dakika

Projeyi denemek için sadece Arduino IDE ve bir USB kablo gerekiyor. Ek kütüphane yok.

**1. ESP8266 kart paketini ekleyin.** *File → Preferences* menüsündeki "Additional boards manager URLs" alanına ESP8266 paket adresini yazın, ardından *Boards Manager*'dan **esp8266** paketini kurun.

[Görsel: boards-manager-url.png]
*ESP8266 kart paketinin adresi Arduino IDE'ye ekleniyor.*

**2. Kartı ve portu seçin.** NodeMCU'daki USB çipi CH340 olduğu için Windows'ta "USB-SERIAL CH340" olarak görünüyor. Kart olarak *Generic ESP8266 Module* veya *NodeMCU 1.0* seçin.

[Görsel: device-manager-ch340.png]
*Aygıt Yöneticisi'nde kartın bağlı olduğu port (COM7).*

[Görsel: board-port-select.png]
*Arduino IDE'de kart ve port seçimi.*

**3. Yükleyin.** Kod yaklaşık 23 saniyede karta yazılıyor ve kart kendini yeniden başlatıyor.

[Görsel: arduino-ide-upload.png]
*Yükleme tamamlandı: "Hash of data verified".*

**4. Bağlanın.** Telefonunuzdan `AgHaritasi` Wi-Fi ağına bağlanın. Açılan sayfada analiz edilecek ağı seçip şifresini girin. Gerisini cihaz hallediyor.

## Önemli not

Bu araç **savunma** ve **farkındalık** amaçlı geliştirildi. Yalnızca size ait veya yazılı izin aldığınız ağlarda kullanın. İzinsiz ağ taraması pek çok ülkede, Türkiye'de de (TCK 243–244) suç oluşturabilir.

## Kaynak kod

Projenin tamamı açık kaynak (MIT lisansı):
👉 **github.com/2u1fuk4r/ag-haritasi**

Sırada ESP32 sürümü, yeni cihaz için Telegram bildirimi ve canlı Evil Twin izleme var. Fikirlerinizi ve katkılarınızı bekliyorum.

*Bu proje geliştirilirken Anthropic'in yapay zekâ asistanı Claude'dan destek alındı.*

---

*Etiketler: #ESP8266 #SiberGüvenlik #IoT #NetworkSecurity #Arduino #AçıkKaynak*
