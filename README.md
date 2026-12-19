# DiscordLane (`discordlane`) v0.1.0

**Türkiye'deki oyuncular için, saf Rust ile (sıfır harici kütüphane) yazılmış, çekirdek sürücüsü (WinDivert)
kullanmadan yalnızca Discord'u açan, son derece hafif (~843 KB, boşta ~4 MB özel RAM / ~%0 CPU) ve açık kaynaklı bir Windows aracı.**

Discord Masaüstü ve Web için TCP bağlantılarını aktarır. **Ses ve Go Live kapsam dışındadır:**
ses sunucuları (`*.discord.media`) izin listesinde değildir ve UDP trafiği aktarılmaz; İSS'niz
`discord.media` veya UDP erişimini engelliyorsa discordlane tek başına sesi açamaz.
VPN değildir; sistem DNS ayarlarınıza, proxy ayarlarınıza ve Windows Defender'a dokunmaz.
Windows 10 (1607 ve sonrası) veya Windows 11, 64 bit gerektirir.

> English speakers: see the [English TL;DR](#english-tldr) at the bottom.

---

## Hızlı başlangıç (5 önemli nokta)

1. **Doğru dosyayı indirin:** Resmî [Releases](https://github.com/Forexity/DiscordLane/releases)
   sayfasından (`https://github.com/Forexity/DiscordLane/releases`) `Source code (zip)`
   dosyasını **değil**, `DiscordLane-v0.1.0-win64.zip` paketini (ve doğrulama için
   `SHA256SUMS.txt` dosyasını) indirin.
2. **Önce doğrulayıp doğru klasöre çıkarın:** ZIP dosyasının SHA-256 özetini ayıklamadan önce
   [doğrulayın](#smartscreen-ve-doğrulama). Ardından ZIP'in içinden doğrudan çalıştırmadan
   **Tümünü ayıkla** ile `İndirilenler` veya `%USERPROFILE%\DiscordLane` gibi kişisel
   bir yerel klasöre çıkarın. `C:\` / `D:\` sürücü kökleri (başka kullanıcıların yazma izni
   nedeniyle) ve OneDrive senkronlu Masaüstü (bulut yer tutucusu nedeniyle) güvenlik gereği
   reddedilir.
3. **Diğer DPI/VPN araçlarını önceden kapatın:** Kurulumdan önce GoodbyeDPI, zapret (`winws`),
   VPN, Cloudflare WARP ve tarayıcı proxy eklentilerini geçici olarak kapatın. Aksi hâlde
   otomatik mod seçimi (`discordlane probe`) yanlış bölme modunu seçebilir.
4. **`discordlane.exe`'ye değil `scripts\kur.bat`'a çift tıklayın:** `discordlane.exe` komut satırı aracıdır;
   doğrudan çift tıklandığında kullanım bilgisini yazdırıp hemen kapanır.
5. **UAC penceresinde Windows PowerShell görünmesi normaldir:** `kur.bat` yönetici izni
   isterken uzun `-EncodedCommand` parametreli `Windows PowerShell` açılır. Betik, güvenlik
   nedeniyle kendini tek seferde belleğe yükleyip diskten tekrar okumamak ve `%` içeren klasör
   yollarını güvenle aktarmak için bu yöntemi kullanır.

---

## GoodbyeDPI'a saygıyla

Bu proje, ValdikSS'in geliştirdiği [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) olmadan
var olamazdı; DPI atlatma konusunda yıllardır topluluğa yol gösteren bu çalışmaya teşekkür
ederiz:

> *GoodbyeDPI tüm sistem trafiği için genel amaçlı harika bir araçtır; DiscordLane ise
> yalnızca Discord için çekirdek sürücüsüz (`WinDivert`'sız) bir alternatif olarak geliştirildi.*

---

## Nasıl çalışır?

İSS'ler Discord'u iki katmanda engeller; discordlane her katmana ayrı bir çözüm uygular:

| Engel katmanı | İSS ne yapıyor? | discordlane ne yapıyor? |
| --- | --- | --- |
| **1. DNS zehirleme** | `discord.com` gibi adlar için sahte veya boş adres döndürür. | Yalnızca 16 Discord adını Windows `hosts` dosyasıyla yerel aktarıcıya (`127.77.0.1`, IPv6 için `::1`) yönlendirir. Gerçek adresleri kendisi **DNS-over-HTTPS** ile (Cloudflare, Google, Quad9; sertifika doğrulamalı) çözer. |
| **2. SNI tabanlı DPI** | TLS el sıkışmasındaki sunucu adını (SNI) görüp bağlantıyı keser. | İlk TLS `ClientHello` mesajını RFC 8446 §5.1 kayıtlarına ayırır. `mid-sni` ve `two-writes` SNI ortasında, `multi-record` ayrıca SNI öncesinde, `first-byte` ise ilk bayttan sonra keser. Sonuç ağın filtreleme yöntemine bağlıdır. |

```text
Discord / tarayıcı ──(hosts: discord.com → 127.77.0.1)──► discordlane (yerel, 127.77.0.1:443)
                                                            │  SNI izin listesi kontrolü
                                                            │  DoH ile gerçek IP (1.1.1.1 …)
                                                            ▼  ClientHello → birkaç TLS kaydı
                                                       Discord sunucusu
Şifreleme uçtan uca Discord ile sizin aranızda kalır: discordlane trafiği çözmez (MITM yok).
```

- **0 çekirdek sürücüsü:** WinDivert, Npcap veya Wintun yok; yalnızca sıradan kullanıcı modu
  soketleri. Anti-cheat uyumluluğu oyun ve güvenlik yazılımının sürümüne göre değişebilir.
- **0 MITM / 0 sertifika:** Kök sertifika yüklenmez, TLS çözülmez; sertifika doğrulaması
  Discord'da kalır.
- **Arka planda en düşük yetki:** Zamanlanmış görev `LOCAL SERVICE` hesabıyla, yalnızca yerel
  döngü (loopback) adreslerini dinleyerek çalışır.

### Bilgisayarınızda neyi değiştirir?

| Alan | Ne değişir? |
| --- | --- |
| `hosts` dosyası | `C:\Windows\System32\drivers\etc\hosts` içine yalnızca 16 Discord adı için işaretli bir blok eklenir (`# BEGIN/END discordlane`). |
| Kurulum klasörü | `C:\ProgramData\discordlane` klasörü kısıtlı NTFS izinleriyle oluşturulur (`discordlane.exe`, günlük ve önbellek). |
| Zamanlanmış görev | Açılışta `LOCAL SERVICE` hesabıyla çalışan gizli `DiscordLane` görevi eklenir (`discordlane uninstall` ile kaldırılır). |
| Yerel dinleyiciler | Yalnızca `127.77.0.1:443`, `[::1]:443` (ve istenirse `:80`) dinlenir; yerel ağa veya internete port açılmaz. |
| Dış bağlantılar ve gizlilik | Telemetri ve otomatik güncelleme yoktur. Dış trafik yalnızca izinli Discord adlarına ve beş DoH sunucusuna (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`) gider. Sorun bildirirken tam `hosts` dosyanızı, kişisel IP adresinizi veya hesap bilgilerinizi paylaşmayın. |

Ayrıntılı güvenlik modeli için [SECURITY.md](SECURITY.md) dosyasına bakın.

---

## Uyumluluk

| Bileşen | Durum |
| --- | --- |
| Discord Masaüstü ve Phoenix (yeni Discord masaüstü istemcisi) | TCP ve izin verilen Discord adları kapsamda. İstemci sürümü bazında doğrulama gerekiyor. |
| Web tarayıcıları | Sistem hosts kayıtlarını kullanan HTTPS bağlantıları kapsamda. |
| Ses ve Go Live | Kapsam dışı: DiscordLane UDP taşımaz ve ses sunucuları (`*.discord.media`) izin listesinde değildir. İSS'niz bunları engelliyorsa discordlane sesi açamaz. |
| Riot Vanguard / Valorant | DiscordLane sürücü yüklemez. Oyun sürümüne göre uyumluluk ayrıca sınanmalı (anti-cheat garantisi verilmez). |
| Discord PTB / Canary | `--include-beta` ile iki ek ad etkinleşir. |

Bu sürümün çevrimdışı testleri Windows x64, geçici dosyalar ve yerel TCP soketleri kullanır.
Uygulama ve oyun sürümlerini içeren canlı bir uyumluluk matrisi henüz yoktur.

## İSS uyumluluk tablosu

| İSS | Durum | Notlar |
| --- | --- | --- |
| Türk Telekom (AS9121) | *v0.1.0 topluluk testi bekleniyor* | Önceki geliştirme sürümünde `mid-sni` ile gözlemlendi; bu sürümde yeniden doğrulanmadı. |
| Superonline | *Topluluk testi bekleniyor* | `discordlane probe` ile otomatik mod algılama desteklenir |
| Kablonet | *Topluluk testi bekleniyor* | `discordlane probe` ile otomatik mod algılama desteklenir |
| Vodafone | *Topluluk testi bekleniyor* | `discordlane probe` ile otomatik mod algılama desteklenir |
| TurkNet | *Topluluk testi bekleniyor* | `discordlane probe` ile otomatik mod algılama desteklenir |

Farklı bir İSS kullanıyorsanız önce GoodbyeDPI, zapret, VPN ve WARP'ı kapatıp `discordlane probe` çıktısını İSS adınızla birlikte bir
[Issue](https://github.com/Forexity/DiscordLane/issues/new/choose) olarak paylaşın. `General reachability` satırı tüm seçili hedefleri,
`Installation suitability` satırı otomatik kurulumun kullandığı üç temel hedefi özetler.
İlk satır başarılı olsa da ikinci satır başarısızsa otomatik kurulum için uygun bir bölme modu bulunamamıştır.
Çıktı tüm hedeflerde *"Plain TLS already works"* diyorsa ya ağınız engellemiyordur ya da başka bir DPI/VPN aracı hâlâ çalışıyordur.
Ölçüm TLS sunucu yanıtını sınar. Oturum açmayı, sertifika zincirini, sesi veya Go Live’ı doğrulamaz.

---

## Kurulum

Sürüm dosyaları yalnızca resmî [Releases](https://github.com/Forexity/DiscordLane/releases)
sayfasındadır *(kararlı sürüm için [Latest](https://github.com/Forexity/DiscordLane/releases/latest); ön sürüm/beta dönemlerinde doğrudan ilgili sürüm sayfasını açın)*:

| Dosya | İçerik |
| --- | --- |
| `DiscordLane-v0.1.0-win64.zip` | `discordlane.exe`, `README.md`, `LICENSE`, `SECURITY.md` ve `scripts\` klasöründe dört yardımcı `.bat` dosyası *(önerilen)* |
| `discordlane.exe` | Tek başına program (PowerShell ile kurmak isteyenler için) |
| `SHA256SUMS.txt` | Yukarıdaki iki dosyanın SHA-256 özetleri |

> GitHub'ın otomatik eklediği **Source code (zip)** / **Source code (tar.gz)** dosyalarında
> `discordlane.exe` yoktur ve içlerindeki `.bat` dosyaları sürüm özeti içermeyen şablonlardır.

### A) Oyuncular için: çift tıkla kur

1. `DiscordLane-v0.1.0-win64.zip` ve `SHA256SUMS.txt` dosyalarını indirin ve ayıklamadan
   önce ZIP dosyasını [doğrulayın](#smartscreen-ve-doğrulama).
2. Varsa GoodbyeDPI, zapret (`winws`), VPN, WARP ve tarayıcı proxy eklentilerini geçici olarak
   kapatın (eski klasörleri henüz silmeyin).
3. Zip'e sağ tıklayıp **Tümünü ayıkla** deyin (zip'in içinden doğrudan çalıştırmayın) ve
   `İndirilenler` veya `%USERPROFILE%\DiscordLane` gibi kişisel bir yerel klasöre
   çıkarın (OneDrive senkronlu Masaüstü veya sürücü kökü kullanmayın).
4. Çıkan klasördeki `scripts\kur.bat` dosyasına çift tıklayın. Önce bağlantınız yönetici izni
   olmadan test edilir; ardından kurulum için **Kullanıcı Hesabı Denetimi (UAC)** penceresi açılır.
   Pencerede `-EncodedCommand` parametreli **Windows PowerShell** görünmesi beklenen güvenlik
   davranışıdır — **Evet**'i seçin.
5. Betik sırasıyla şunları yapar ve pencereyi siz kapatana kadar açık tutar:
   - `discordlane probe` — salt okunur canlı test,
   - `discordlane install --http-redirect` — İSS'nize en uygun bölme modunu otomatik seçerek kurar,
   - `discordlane status` — son durumu gösterir.
6. Kurulumdan sonra Discord'u sistem tepsisinden tamamen kapatıp yeniden açın, tarayıcıda
   `discord.com/app` adresini ve ses kanalını ayrı ayrı deneyin (isterseniz oynadığınız oyunlarla
   uyumluluğu da ayrıca sınayın).

> **Paketi saklayın:** İleride `scripts\kaldir.bat` veya `scripts\durum.bat` kullanmak için
> çıkardığınız klasörü saklamanız (veya gerektiğinde aynı doğrulanmış sürüm ZIP'ini yeniden
> indirmeniz) önerilir. Güncelleme otomatik değildir; yeni bir sürüm çıktığında yeni paketteki
> `scripts\kur.bat` dosyasını çalıştırabilirsiniz.

| Betik | Ne yapar? | Yönetici |
| --- | --- | --- |
| `scripts\kur.bat` | Test → kurulum → durum | Evet (kendisi ister) |
| `scripts\durum.bat` | Sürüm, durum ve salt okunur canlı test | Hayır |
| `scripts\kaldir.bat` | Onay (`E/H`) sonrası tamamen kaldırır | Evet (kendisi ister) |
| `scripts\windivert-temizle.bat` | Onay sonrası eski GoodbyeDPI WinDivert sürücüsünü kaldırır | Evet (kendisi ister) |

Betikler yalnızca doğrulanmış release ZIP’inin kökündeki `discordlane.exe` dosyasını çalıştırır.
Çalıştırmadan ve UAC yükseltmesinden önce paket klasörü, sürücü kökünün altındaki üst dizinler,
betik ve `discordlane.exe` üzerindeki ACL izinleri, yeniden ayrıştırma (junction/symlink) öznitelikleri
ve `discordlane.exe` SHA-256 özeti açık okuma tanıtıcısı üzerinden doğrulanır; doğrulanan kopya özel bir
geçici klasöre alınarak çalıştırılır. Dizinin başka kullanıcılar tarafından yazılabildiği
paylaşımlarda ve ağ yollarında işlem reddedilir (`%` gibi özel karakterler içeren yerel yollar
kodlanmış veri olarak aktarıldığı için desteklenir). Paketi kendi hesabınıza
ait özel bir klasöre (örneğin `%USERPROFILE%\DiscordLane` veya `İndirilenler`) çıkarın.
Yükseltilen işlem tamamlandığında ilk pencere sonucu devralır. Kurulum başarılı olsa bile
son durum sorgusu okunamazsa betik uyarı gösterir ve sıfırdan farklı sonuç döndürür.

`kur.bat` yalnızca doğrulanmış bir 80 numaralı HTTP portu çakışması veya temiz geri yükleme
sonrası yalnızca HTTP dinleyicisinin zaman aşımına uğraması durumunda (çıkış kodu `3`) HTTP
yönlendirmesini kapatarak tekrar denemeyi önerir; geri yükleme veya diğer hatalarda
otomatik yeniden kurulum önermez. Yönlendirici kapalıysa şifresiz
`http://discord.com` / `http://discord.gg/…` bağlantıları 80 numaralı portu dinleyen yerel
programa gider (HTTPS bağlantıları etkilenmez). İsteğe bağlı yönlendirici,
`http://discord.gg/…` dahil izin listesindeki Discord adlarına gelen uygun GET ve HEAD
isteklerine HTTPS adresini içeren geçici bir 302 yanıtı verir.

### B) PowerShell ile kurulum

**Yönetici olarak** açılmış bir PowerShell'de (Windows 11: Başlat'a sağ tık → *Terminal
(Yönetici)*), zip'i çıkardığınız klasöre geçin:

```powershell
cd "$env:USERPROFILE\Downloads\DiscordLane-v0.1.0-win64"   # kendi klasörünüz
.\discordlane.exe probe                      # salt okunur test, sistemde hiçbir şeyi değiştirmez
.\discordlane.exe install --http-redirect    # bölme modu otomatik seçilir (--split-mode auto)
.\discordlane.exe status
```

Kurulum, programı `C:\ProgramData\discordlane` klasörüne kopyalar ve Windows açılışında
kendiliğinden başlayan `DiscordLane` görevini oluşturur. Seçilen mod çıktıda
`Recommended mode for your ISP: …` ve `Installed … (mode=…)` satırlarında görünür. Güncelleme
sırasında dinleyiciler ortak 240 saniyelik yeniden deneme aralığını paylaşır. Kurucu,
görevin başlaması ve sahiplik sorguları için 45 saniye ek pay bırakır. Yükseltme
başarısız olursa önceki EXE ve görev tanımı geri yüklenmeye çalışılır. Kısmi hatalarda
[el ile kurtarma](SECURITY.md#uninstalling-and-manual-recovery) bölümünü izleyin.

---

## Günlük kullanım

Aşağıdaki komutlar Yönetici PowerShell gerektirir (`status` hariç). `off`, `on` ve `status`
komutları için kurulu kopyayı doğrudan kullanabilirsiniz:
`& "C:\ProgramData\discordlane\discordlane.exe" off`.
Ancak **`uninstall` işlemini** kurulu dosyanın kilitli kalmaması için doğrulanmış sürüm
paketindeki `scripts\kaldir.bat` (veya paketteki `.\discordlane.exe uninstall`) üzerinden çalıştırın.

```powershell
.\discordlane.exe off          # Anında kapat: yalnızca hosts bloğunu kaldırır (görev zararsızca bekler)
.\discordlane.exe on --ipv6    # Tekrar aç (IPv6 dinleyicisi yoksa: .\discordlane.exe on)
.\discordlane.exe status       # Durum (yönetici gerekmez)
.\discordlane.exe uninstall    # Tamamen kaldır (sürüm paketinden): hosts bloğu → görev → kurulum klasörü
```

Beklenen `status` çıktısı yetki düzeyine göre değişir:
- **Yönetici PowerShell'de:** `127.77.0.1:443: listening (verified discordlane)`, `hosts block: present (16/16 …)`
  (IPv4 ve IPv6 sayıları ayrı belirtilir) ve `DiscordLane task: running`.
- **Standart kullanıcıda (`scripts\durum.bat` dahil):** görev satırı
  `DiscordLane task: restricted (run as Administrator to inspect)`, dinleyici satırı
  `discordlane.exe detected; full ownership check requires Administrator` olarak görünür ve çıkış kodu `0`
  kalır. Yönetici izni yokken `restricted` görmek **normaldir ve hata değildir**.

`status` her iki sürücü hizmetini ayrı sorgular. Öğe yoksa `absent`, sahiplik veya durum
doğrulanamazsa `unknown` görürsünüz. `on` için IPv4 ve istenirse IPv6 dinleyicisinin aynı DiscordLane
sürecine ait olması gerekir. Elle çalıştırırken `run` ve `on` için aynı EXE’yi kullanın.

---

## GoodbyeDPI'dan geçiş ve WinDivert temizliği

GoodbyeDPI kullanıyorsanız eski WinDivert çekirdek sürücüsü sisteminizde kalır. DiscordLane'in buna
ihtiyacı yoktur; otomatik mod seçiminin sağlıklı çalışması için **önce GoodbyeDPI'ı geçici olarak
durdurup** aşağıdaki sırayla güvenle geçebilirsiniz:

1. **GoodbyeDPI'ı (ve varsa zapret / VPN / WARP'ı) geçici olarak durdurun:** pencereyle
   çalıştırıyorsanız kapatın; hizmet olarak kurduysanız Yönetici PowerShell'de
   `sc.exe stop GoodbyeDPI` ile durdurun (hizmet kaydını tamamen silmek isterseniz GoodbyeDPI
   klasöründeki `service_remove.cmd` dosyasını kullanabilirsiniz, ancak geri dönüş için eski
   GoodbyeDPI klasörünü **henüz silmeyin**).
2. Discord'un bu anda gerçekten engelli olduğunu doğrulayın (böylece `discordlane probe` ve otomatik mod
   seçimi eski DPI aracından etkilenmez).
3. DiscordLane'i kurun (`scripts\kur.bat`).
4. **GoodbyeDPI kapalıyken** Discord Masaüstü, Web ve ses/ekran paylaşımını doğrulayın.
   *(Ağınızda ses kanalları discordlane ile çalışmıyorsa ve sese ihtiyacınız varsa WinDivert temizliğine
   geçmeyip GoodbyeDPI'ı koruyabilirsiniz.)*
5. Her şey yolundaysa `scripts\windivert-temizle.bat` dosyasını çalıştırın (veya Yönetici PowerShell'de
   `.\discordlane.exe cleanup-windivert`). discordlane; `goodbyedpi.exe` veya `winws.exe` çalışıyorsa ya da
   süreç sorgusu başarısızsa durur. İlk silmeden önce `WinDivert` ve `WinDivert14` hizmetlerinin
   ikisini de denetler. Mevcut hizmetler yalnızca tanınan GoodbyeDPI dizininde bulunan
   `WinDivert64.sys` veya `WinDivert32.sys` çekirdek sürücüleriyse işleme alınır.
   Sürücü dosyası eksikse veya dizin özel olarak yeniden adlandırılmışsa otomatik temizleme reddedilir.
   Sonraki bir Windows hatası ilk hizmet silindikten sonra da oluşabilir. İki sonucu ayrı kontrol edin.
6. Windows'u **bir kez** yeniden başlatın ve şunu çalıştırın:

   ```powershell
   sc.exe query WinDivert
   sc.exe query WinDivert14
   ```

   Her iki hizmette `1060` hatası (*Belirtilen hizmet yüklü bir hizmet olarak yok*) sürücü
   **hizmet kayıtlarının** artık sistemde yüklü olmadığını gösterir (eski `.sys` dosyaları kendi
   GoodbyeDPI klasörünüzde durmaya devam edebilir). PowerShell'de `sc` değil `sc.exe` yazın; `sc`
   orada başka bir komutun kısaltmasıdır.
7. Artık eski GoodbyeDPI klasörünü güvenle silebilirsiniz.

---

## SmartScreen ve Doğrulama

discordlane açık kaynaklıdır ancak ücretli bir kod imzalama sertifikasıyla imzalanmamıştır. Bu yüzden
Windows SmartScreen ilk çalıştırmada *"Windows kişisel bilgisayarınızı korudu"* uyarısı
gösterebilir; Windows 11'de **Akıllı Uygulama Denetimi (Smart App Control)** açıksa imzasız
programları tamamen engelleyebilir (kapatmanızı önermiyoruz). Bu, yeni ve imzasız her açık kaynak
program için beklenen bir durumdur.

Çalıştırmadan önce dosyaları doğrulayın. Release sayfasındaki `SHA256SUMS.txt`, bu deponun
GitHub Actions `Windows release` iş akışı tarafından etiketlenmiş koddan üretilir.

**1) ZIP paketini indirdiyseniz (önerilen — ayıklamadan önce doğrulayın):**

```powershell
# Hızlı tek satırlık kontrol (eşleşirse True yazar):
Select-String -Path .\SHA256SUMS.txt -Pattern (Get-FileHash .\DiscordLane-*-win64.zip -Algorithm SHA256).Hash -SimpleMatch -Quiet

# Veya elle karşılaştırma:
Get-FileHash .\DiscordLane-*-win64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

**2) Tek başına `discordlane.exe` indirdiyseniz (ileri düzey PowerShell kurulumu):**

```powershell
Get-FileHash .\discordlane.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

Özetler birebir aynı olmalıdır (`SHA256SUMS.txt` küçük, `Get-FileHash` büyük harf kullanır;
harf ve rakamlar aynı olmalıdır). Özet eşleşmesi, dosyanın yayınlanan sürümle aynı ve bozulmamış
olduğunu doğrular; tek başına yazılım güvenliği garantisi değildir. Dosyaları yalnızca resmî GitHub Releases sayfasından
(`https://github.com/Forexity/DiscordLane/releases`) indirin. Özetler eşleştikten sonra SmartScreen çıkarsa
**Ek bilgi → Yine de çalıştır** diyebilirsiniz. Daha fazla ayrıntı: [SECURITY.md](SECURITY.md).

### Kaynaktan Kendin Derle

En güvenilir yol, programı kendiniz derlemektir. Dış bağımlılık (crate) yoktur; CI ile aynı araç
zinciri ve komut kullanılır:

1. [rustup](https://rustup.rs) kurun.
2. Kaynak kodu indirin (`git clone` veya GitHub'da **Code → Download ZIP**) ve yolunda yalnızca
   ASCII karakter bulunan bir klasöre koyun, örneğin `C:\src\discordlane` (MinGW bağlayıcı araçları
   Türkçe karakter içeren yollarda hata verebilir).
3. O klasörde:

```powershell
rustup toolchain install 1.100.1-x86_64-pc-windows-gnu --profile minimal
cargo +1.100.1-x86_64-pc-windows-gnu build --locked --offline --release --target x86_64-pc-windows-gnu
# Sonuç: target\x86_64-pc-windows-gnu\release\discordlane.exe
```

CI derlemeleri `1.100.1-x86_64-pc-windows-gnu` sürümüne sabitlidir (güncel `stable-x86_64-pc-windows-gnu`
araç zincirleri ile de derlenebilir). Cargo çıktı dizinindeki `discordlane.exe` NTFS üzerinde sabit bağlantı
(hard link) olabileceği için `discordlane install` çalıştırmadan önce derlenen dosyayı yalnızca sizin
yazabildiğiniz kişisel bir klasöre bağımsız bir dosya olarak kopyalayıp oradan çalıştırın:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\DiscordLane" | Out-Null
Copy-Item .\target\x86_64-pc-windows-gnu\release\discordlane.exe "$env:USERPROFILE\DiscordLane\discordlane.exe"
& "$env:USERPROFILE\DiscordLane\discordlane.exe" install --http-redirect
```

Kaynak ağacındaki betikler şablondur. Dağıtım iş akışı EXE özetini
yalnızca ZIP içindeki kopyalara yerleştirir. Bit düzeyinde tekrarlanabilir derleme garanti edilmez.

---

## Kaynak kullanımı

Saf **Rust** ile sıfır harici bağımlılıkla yazıldığı için ek çalışma zamanı (Electron, .NET, JVM vb.)
gerektirmez ve arka planda yok denecek kadar az sistem kaynağı tüketir:

| Ölçüt | Değer |
| --- | --- |
| Dil / ikili boyut | Saf Rust, 0 harici crate, tek ikili dosya (~843 KB) |
| Bellek ve CPU *(gözlenen)* | Boşta/normal kullanımda ~3–5 MB özel RAM (~10–15 MB Working Set) ve ~%0 CPU *(aktif bağlantı sayısına göre değişebilir)* |
| TLS | En fazla 512 bağlantı. ClientHello okuma süresi 10 saniye, mesaj 64 KiB, kayıt sayısı en çok 2.048. |
| HTTP | Etkinse dinleyici başına 64 bağlantı. İki HTTP dinleyicisi ve TLS ile en çok 640 bağlantı. |
| Aktarım | Bekleyen veri 60 saniye yazılamazsa bağlantı kapatılır. Sessiz ve açık WebSocket oturumlarında bu sayaç çalışmaz. |
| DoH | Sorgu başına toplam bekleme 12 saniye, kullanılabilir son iyi kayıtla 3 saniye. Başarısızlık tablosunda en çok 256 ad. |
| Sürücü / hizmet | 0 çekirdek sürücüsü; 1 zamanlanmış görev (`LOCAL SERVICE`) |

---

## Sorun Giderme

**Discord hâlâ açılmıyor**
- `scripts\durum.bat` çalıştırın; `listening` ve `present` satırlarını kontrol edin (`durum.bat`
  yönetici izni istemediği için görev satırında `restricted` görmeniz normaldir; tam görev
  durumu için Yönetici PowerShell'de `discordlane status` çalıştırıp `running` satırına bakın).
- Kurulum sırasında GoodbyeDPI / zapret / VPN / WARP açıktıysa hepsini kapatıp `scripts\kur.bat`
  dosyasını yeniden çalıştırın.
- `C:\Windows\System32\drivers\etc\hosts` dosyasında discordlane bloğu dışında daha önceden elle eklenmiş
  eski `discord.com` satırları varsa kaldırın.
- Discord'u sistem tepsisinden tamamen kapatıp açın; tarayıcınızı yeniden başlatın.
- VPN, proxy veya tarayıcı proxy eklentilerini kapatıp deneyin.
- Bazı güvenlik yazılımlarının "hosts koruması" DiscordLane'in hosts bloğunu engelleyebilir;
  `discordlane status` bloğu `absent` gösteriyorsa bu özelliği kontrol edin.
- Günlük dosyası: `C:\ProgramData\discordlane\logs\discordlane.log`

**Port 443 veya 80 kullanımda (kurulum duruyor)** — Kurulum, başka bir programın dinlediği
porta dokunmaz ve `Port in use by <program> (PID …)` mesajıyla durur. Hangi programın
dinlediğini görmek için:

```powershell
Get-NetTCPConnection -State Listen -LocalPort 443,80 |
  Select-Object LocalAddress, LocalPort, OwningProcess,
    @{ n = 'Program'; e = { (Get-Process -Id $_.OwningProcess).ProcessName } }
```

Sık görülenler: IIS, Apache/XAMPP, nginx, VMware Workstation, açık kalmış bir `discordlane run`
penceresi (`System` / PID 4 görürseniz genellikle IIS gibi bir HTTP.sys hizmetidir). O programı
durdurun ya da yalnızca 80 numaralı port sorunluysa `--http-redirect` olmadan kurun.

**Başka bir bölme modu denemek (`--split-mode`)** — Otomatik seçim (`auto`) dört modu dener:
`mid-sni`, `two-writes`, `first-byte`, `multi-record`. Karşılaştırmak için `.\discordlane.exe probe`,
belirli bir modu zorlamak için kurulumu o modla tekrarlayın:

```powershell
.\discordlane.exe install --http-redirect --split-mode two-writes
```

**Hiçbir mod çalışmıyor / IP engeli (`--upstream-socks5`, ileri düzey)** — İSS'niz Discord'u IP
düzeyinde engelliyorsa TLS bölme yetmez. Bilgisayarınızda yerel bir SOCKS5 tüneli (örneğin
TUN kullanmayan sing-box) `127.0.0.1:10808` adresinde çalışıyorsa DiscordLane'i ön planda bu tünel
üzerinden çalıştırabilirsiniz. Bu seçenek yalnızca `discordlane run` ile kullanılır ve kurulu görevle
aynı portu ister:

```powershell
.\discordlane.exe uninstall                                                        # Yönetici
.\discordlane.exe run --bind-v6 '[::1]:443' --upstream-socks5 127.0.0.1:10808      # pencere açık kalmalı
.\discordlane.exe on --ipv6                                                        # ikinci Yönetici penceresinde
```

**Kurulum portları bekliyor** — Güncelleme sırasında Discord açıksa eski bağlantıların
Windows'ta kapanması (TIME_WAIT) birkaç dakika sürebilir. Pencereyi kapatmayın.

**Tamamen eski haline döndürmek** — `scripts\kaldir.bat` veya `.\discordlane.exe uninstall`. Program
dosyası kaybolduysa elle geri dönüş adımları [SECURITY.md](SECURITY.md) dosyasındadır.

---

## Komut başvurusu

| Komut | Yönetici | Açıklama |
| --- | --- | --- |
| `discordlane --version` (`-V`) | – | Sürümü yazdırır (`discordlane 0.1.0`) |
| `discordlane status [--include-beta]` | – | Salt okunur durum |
| `discordlane probe [--split-mode auto\|<mod>] [--include-beta]` | – | Düz TLS ile otomatik seçimde dört, sabit seçimde bir modu karşılaştırır |
| `discordlane doh-test <alan-adı> [--include-beta]` | – | Tüm DoH uçlarını paralel dener. Beta bayrağı izin listesi bilgisini değiştirir. |
| `discordlane run [...]` | – | Aktarıcıyı ön planda çalıştırır (ileri düzey; varsayılan `mid-sni`) |
| `discordlane install [--http-redirect] [--split-mode auto\|<mod>] [--ipv6\|--no-ipv6] [--include-beta]` | Evet | Kurar; varsayılan mod `auto`, IPv6 açık |
| `discordlane on [--ipv6] [--include-beta]` | Evet | hosts bloğunu ekler |
| `discordlane off` | Evet | hosts bloğunu kaldırır |
| `discordlane uninstall` | Evet | Önce hosts bloğunu, ardından doğrulanmış görevi ve bilinen kurulum dosyalarını kaldırır |
| `discordlane cleanup-windivert` | Evet | Eski GoodbyeDPI WinDivert sürücüsünü kaldırır |

`<mod>`: `mid-sni`, `two-writes`, `first-byte`, `multi-record`. `--include-beta` Discord PTB ve
Canary adlarını da ekler. Çıkış kodları: `0` başarı, `1` işlem veya teşhis hatası, `2` hatalı
komut satırı, `3` yalnızca `install --http-redirect` sırasında doğrulanmış 80 numaralı HTTP portu
çakışması veya temiz geri yükleme sonrası yalnızca HTTP dinleyicisinin zaman aşımına uğraması
(ön denetimde durdurulmuş veya kurulum geri alınmıştır).

`probe` aynı DoH yanıtındaki ilk üç IPv4 adresini aktarıcının TCP bağlantı sırasıyla dener.
Üç temel hedef `discord.com`, `updates.discord.com` ve `gateway.discord.gg` adresleridir.
Genel test ayrıca CDN ve medya hedeflerini, istenirse beta adlarını içerir. `probe` ancak
genel test ve temel hedefler için ortak bir bölme modu denetimi başarılıysa 0 döndürür.
`install --split-mode <sabit-mod>` otomatik ölçümü atlar.
`on` ve `off` DNS önbelleği temizlenemezse uyarı verir. Bu uyarı başarılı hosts yazımını geri almaz.

---

## Güvenlik, lisans ve katkı

- **Güvenlik:** Tehdit modeli ve güvenlik garantileri [SECURITY.md](SECURITY.md) dosyasındadır.
  Güvenlik açıklarını herkese açık Issue yerine GitHub'ın özel güvenlik bildirimiyle iletin.
- **Lisans:** [MIT](LICENSE) — Copyright (c) 2026 DiscordLane Contributors.
- **Katkı:** İSS test sonuçları (`discordlane probe` çıktısı), hata bildirimleri ve pull request'ler
  memnuniyetle karşılanır.
- **Sorumluluk:** Yazılım MIT lisansı kapsamında "olduğu gibi" sunulur. discordlane yalnızca kendi
  bilgisayarınızdaki ayarları değiştirir; kullanımınızın yürürlükteki mevzuata uygunluğundan
  siz sorumlusunuz.

---

## English TL;DR

**DiscordLane (`discordlane`)** is a lightweight (~843 KB, ~4 MB private RAM / near-0% idle CPU),
pure-Rust (zero third-party crates), open-source, **kernel-driver-free** Windows tool that
forwards **Discord** TCP connections on networks that use DNS
poisoning and SNI-based DPI. It maps 16 Discord host names to a local loopback forwarder via the
`hosts` file, resolves real addresses with DNS-over-HTTPS, and splits the first TLS ClientHello
into several RFC 8446-compliant TLS records. No WinDivert, no MITM or certificates, no Defender
exclusions, no system DNS/proxy changes; it runs as a `LOCAL SERVICE` scheduled task.
Voice UDP traffic and voice/Go Live servers (`*.discord.media`) are outside the forwarder. Client, game and ISP compatibility require live tests.
Please stop other DPI/VPN tools first and share your `discordlane probe` output and ISP in an issue.

- **Install:** download `DiscordLane-v0.1.0-win64.zip` (not GitHub's "Source code") and
  `SHA256SUMS.txt` from the official [Releases](https://github.com/Forexity/DiscordLane/releases)
  page, verify the ZIP hash before extracting, extract all files to a
  private local folder (such as Downloads or `%USERPROFILE%\DiscordLane`, not a drive root
  or OneDrive Desktop), stop other DPI/VPN tools, and double-click `scripts\kur.bat` (the expected
  UAC prompt elevates `Windows PowerShell` with `-EncodedCommand`) — or, in an administrator
  PowerShell: `.\discordlane.exe probe`, `.\discordlane.exe install --http-redirect`, `.\discordlane.exe status`.
- **Toggle / remove:** `discordlane off`, `discordlane on --ipv6`, or run `scripts\kaldir.bat` (`discordlane uninstall`)
  from the verified release package.
- **Migrating from GoodbyeDPI:** temporarily stop GoodbyeDPI first (keep its folder for rollback),
  install discordlane and confirm Discord works, then run `scripts\windivert-temizle.bat`
  (`discordlane cleanup-windivert`), reboot once, and check that both `sc.exe query WinDivert` and
  `sc.exe query WinDivert14` report error 1060 (services no longer registered).
- **SmartScreen:** releases are unsigned, so a warning is expected; verify hashes or build from
  source with `cargo +1.100.1-x86_64-pc-windows-gnu build --locked --offline --release --target x86_64-pc-windows-gnu`
  (any current `stable-x86_64-pc-windows-gnu` also works).
- **Security model:** [SECURITY.md](SECURITY.md). **License:** [MIT](LICENSE).
- **Credits:** [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) by ValdikSS is the excellent
  general-purpose tool for all system traffic; discordlane is a narrower, Discord-only, driverless
  alternative.
