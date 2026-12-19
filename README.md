# AntiviRUST v0.1.0 — Windows x64 Taşınabilir Gözlem Önizlemesi

AntiviRUST v0.1.0, Windows x64 için **taşınabilir**, **imzasız** ve yalnızca **çevrimdışı gözlem
arayüzü** sunan erken önizleme sürümüdür. Bir antivirüs yerine geçmez ve koruma garantisi vermez.
Kurulum yapılmaz. Panelde gömülü iki kalkan logosu bulunur: varsayılan **`01B` (Forge Shield)** ve
alternatif **`01A` (Rust Armor)**.

## Hızlı başlangıç (son kullanıcı)

1. **`AntiviRUST-v0.1.0-windows-x64.zip` paketinin bütününü** güvenilir, ayrı bir yerel klasöre
   çıkarın (örneğin sabit diskte kendinize ait bir araç klasörü). ZIP içinden doğrudan
   çalıştırmayın; `antivirust.exe` ve `core-guard.exe` aynı klasörde kalmalıdır.
2. İsteğe bağlı olarak indirdiğiniz ZIP dosyasının SHA-256 özetini aynı sürümdeki
   `AntiviRUST-v0.1.0-windows-x64.zip.sha256` dosyasıyla doğrulayın.
3. Paket **imzasız** olduğundan Windows SmartScreen uyarısı gösterebilir; güveniyorsanız yalnızca
   kaynağını doğruladığınız sürümü açın.
4. `antivirust.exe` dosyasını **standart kullanıcı** olarak çalıştırın. Uygulama yönetici
   yetkisiyle başlatılırsa güvenlik gereği kapanır.
5. **Klasör seçme:** `Klasör Seç...` (`Ctrl+O`) düğmesiyle yerel sabit diskte bulunan bir alt
   klasör seçin veya yolu doğrudan metin kutusuna yazın. Bazı imzasız kabuk uzantıları süreç
   imza politikası nedeniyle klasör seçiciyi engelleyebilir; bu durumda yolu metin kutusuna yazın.
   UNC yolları, `..` gezinmesi, 8.3 kısa adlar, reparse/offline klasörler ve sonda boşluk/nokta
   içeren bölümler reddedilir.
6. **Gözlem başlatma:** `Tara` (`F5`) tek seferlik salt okunur gözlem yapar; `Kurtarma Planı`
   (`Ctrl+R`) salt okunur inceleme planı üretir; `Durdur` (`Esc`) etkin işlemi sonlandırır.
7. **Logo seçimi (`01B` / `01A`):** Araç çubuğunun sağ üstündeki `Logo:` yanından `01B` (varsayılan)
   veya `01A` mini önizleme düğmelerini tıklayarak ya da `Tab` / `Shift+Tab` ve `Space` / `Enter`
   ile seçebilirsiniz. Değişiklik başlık önizlemesinde, küçük/büyük çalışma zamanı pencere
   simgelerinde ve sistem tepsisinde (Explorer yeniden başlatma sonrası geri ekleme dahil) anında
   uygulanır. Yalnızca açık seçim yaptığınızda mevcut kullanıcı için
   `HKCU\Software\AntiviRUST` altında `LogoVariant` (`REG_DWORD`: `0` = `01B`, `1` = `01A`)
   kaydedilir; kayıt yoksa veya geçersizse `01B` kullanılır.
8. **Sistem tepsisi ve çıkış (isteğe bağlı):** `Tepsiye Gizle` (`Ctrl+H`) veya pencereyi kapatma
   işlemi (tepsi simgesi eklendiyse) uygulamayı sistem tepsisine küçültür. `Gizliyken arka planda
   gözlem yap (60 sn)` kutucuğu **varsayılan olarak kapalıdır**; yalnızca siz açarsanız ve pencere
   gizliyse salt okunur tarama zamanlanır. Uygulamadan tamamen çıkmak için tepsi simgesine sağ
   tıklayıp **`Çıkış`** seçeneğini kullanın (tepsi simgesi yoksa pencereyi kapatmak çıkış yapar).

## Paket içeriği

- `antivirust.exe`: Türkçe yerel Win32 masaüstü gözlem paneli (argüman almaz, yönetici reddeder).
- `core-guard.exe`: Panelin yalnızca izin listeli salt okunur kip bayraklarıyla (`--once --watch`,
  `--recovery-plan --watch`) çağırdığı çevrimdışı çekirdek.
- `vt-worker.exe`: İleri düzey geliştirici CLI yardımcısı (bayraksız çağrıldığında yalnızca
  yükseltilmemiş ön kontrol iletisi verir; panel tarafından kullanılmaz).
- `README.md` ve `LICENSE`.

## Dürüst kapsam ve sınırlamalar

- **Panel yalnızca gözlem yapar:** `antivirust.exe` çevrimdışıdır; her olayda `dry_run = true`
  denetimi uygular. Panelden dosya silme, taşıma, karantina, süreç dondurma, güvenlik duvarı
  kuralı ekleme veya VirusTotal yüklemesi yapılmaz.
- **Varsayılan `dry_run`, ayrıcalıklı bayrak notu:** `dry_run = true` **varsayılandır**; ancak
  `core-guard.exe` CLI içinde açıkça ayrılmış ayrıcalıklı müdahale (`--live-actions` ve
  `--confirm-privileged-containment`) ve çevrimdışı kurtarma (`--confirm-offline-recovery`)
  bayrakları mevcuttur. Bu bayraklar varsayılan olarak kapalıdır ve masaüstü paneli bunları asla
  çağırmaz.
- **Otomatik yükleme kapalı:** VirusTotal dosya yükleme (`POST`) bu sürümde kapalıdır.
- **İzole canlı test bekleyen alanlar:** İmzalı `C:\Program Files\AntiviRUST\` kurulumu ve NTFS
  ACL betikleri, çift yönlü imzalı named pipe IPC, etkileşimli DPAPI anahtar girişi, canlı VT
  `GET`/TLS, Windows Toast bildirimleri, canlı `NtSuspendProcess`/`NtResumeProcess`, `INetFwPolicy2`
  güvenlik duvarı kuralları, gerçek trafik altında TCP/UDP IPv6 tabloları ve gerçek dosya
  üzerinde karantina/geri yükleme akışları henüz izole ve yetkili bir Windows ortamında uçtan uca
  doğrulanmamıştır.
- **Kişisel veri uyarısı:** Gözlem çıktıları dosya yolları içerebilir; günlükleri paylaşmadan
  önce gözden geçirin.

---

## Geliştirici ve tarihsel notlar

Aşağıdaki bölümler kaynak kodun geliştirme aşamalarını (Faz 1–7) ve tarihsel tasarım notlarını
belgeler. Son kullanıcı kullanımı için yukarıdaki `AntiviRUST v0.1.0` hızlı başlangıcını izleyin.

### Faz 1 (tarihsel gözlem özeti ve geliştirici derlemesi)

Faz 1, Windows x64 için salt okunur süreç gözlemcisi olarak tasarlanmıştır. Bu ilk fazda yönetici
yetkisi gerekmezdi ve `dry_run` her zaman açıktı; sonraki fazlarda eklenen ayrıcalıklı müdahale
ve çevrimdışı kurtarma bayrakları varsayılan olarak kapalı tutulur (masaüstü paneli yalnızca salt
okunur kipleri çağırır). Program süreç belleğini okumaz ve bir koruma garantisi vermez.

#### Derleme ve deneme (geliştirici)

Windows x64, kararlı Rust MSVC araç zinciri, MSVC C++ Build Tools ve Windows SDK gerekir.
Standart kullanıcı PowerShell oturumunda depo kök dizininde aşağıdaki komutları çalıştırın.

```powershell
Set-Location <depo-dizini>
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
.\target\debug\core-guard.exe --inspect "$env:SystemRoot\System32\find.exe"
.\target\debug\core-guard.exe --once --watch <ornek-yerel-klasor>
```

`vt-worker.exe` bayraksız çalıştırıldığında yalnızca yükseltilmemiş belirteç ön kontrolü metnini
yazar (`--run`, `--setup-key`, `--inspect-quota` veya `--check-upload-gate` kipleri olmadan IPC,
DPAPI ya da kota işlemi başlatmaz). Ayrıntılı `vt-worker` kipleri aşağıdaki Faz 2 CLI bölümünde
belgelenmiştir.

Bağımlılıklar önbellekteyse Cargo komutlarına `--offline` eklenebilir.
Sürekli izlemek için son komuttaki `--once` seçeneğini kaldırın. Ctrl+C ile çıkın.
Çıktı her satırda bir JSON nesnesidir. Dosya yolları kişisel bilgi içerebilir.
Günlükleri paylaşmadan önce gözden geçirin.

## Kararların anlamı

- `--signer` ile DER biçimli imza sertifikasının 64 haneli SHA-256 özetini verin.
  WinVerifyTrust başarılıysa ve imzalayan sertifika eşleşirse kişisel güven uygulanır.
  Bozuk imza yüksek önceliklidir. Çevrimdışı kontrol güncel iptal durumunu garanti etmez.
- `--tool` ile önceden doğruladığınız geliştirici aracının **dosya** SHA-256 özetini verin.
  İki seçenek de tekrarlanabilir. İmzalanmamış debug uygulamaları için uygun yol,
  izinli araç adı, eşleşen özet ve daha eski, gözlemlenebilen ebeveyn gerekir.
  Ebeveyn bilgisi tek başına güvenlik kanıtı değildir. Davranış alarmları devam eder.
- Diğer bilinmeyen dosyalar inceleme için kaydedilir. İmzasızlık tek başına zararlı yazılım kanıtı değildir.
  Bu fazda imzasız yerel derlemelerin açılış denetimi gözlem amaçlıdır. Güvenli kurulum
  ve imzalama tamamlanmadan programı ayrıcalıklı hizmet olarak kullanmayın.

## Kapsam

`shared` sabit uzunluklu mesaj türlerini tanımlar. `vt-worker` yalnızca yükseltilmiş
belirteci reddeden bir ön kontroldür. IPC bağlantısı ve çevrimiçi sorgu yoktur.

`core-guard` süreçleri PID ve oluşturulma zamanıyla izler. Yeni süreçlerin diskteki
görüntüsünü inceler. Önceden çalışan görüntünün bellekteki durumunu kanıtlamaz.
Korumalı süreçlerde erişim reddi beklenebilir. İlk tarama disk kullanımını artırabilir.

`--watch` tekrarlanabilir. Belirtilen dizinler, Startup ve çalışan uygulamaların
dizinleri alt klasörlere inilmeden taranır. Görünür bir uygulama ve gizli g önekli
eşleşmesi `ground_renamer_alert` üretir. Bir tarama en fazla 10.000 dizin girdisini inceler.
Run ve RunOnce değerleriyle Startup dosyaları karşılaştırılır. Kısayollar çalıştırılmaz.
İki tarama arasındaki bekleme iki saniyedir. Kısa ömürlü değişiklikler kaçabilir.
Sysmon erişilebilir ve uygun olaylar etkinse 11–14 numaralı olaylardan yazan uygulama
araştırılır. Sysmon yoksa anlık görüntüler yazarı göstermez. Olaydan sonra diskte
değişen bir uygulamanın imzası olay anındaki imzayla aynı olmayabilir.

## Faz 1 doğrulaması

Bu kontrolleri yalnızca temiz bir Windows x64 ortamında güvenilir bir Rust MSVC araç
zinciriyle çalıştırın. Önceki bir derlemenin çıktılarını veya karantina dosyalarını
yeni ortama taşımayın. Kaynak kodu, Cargo yapılandırmasını ve kilit dosyasını kullanın.

```powershell
.\scripts\verify-phase1.ps1
```

Bağımlılıklar temiz makinede önbellekteyse `-Offline` kullanılabilir. Betik sırasıyla
Cargo check, tüm hedeflerde Clippy, testler ve derlemeyi çalıştırır. Ardından
`--inspect` ile Windows sistem dosyasını denetler. JSON çıktısındaki gözlem modu
bayrağını, iki açılış denetimini ve dosya özetini PowerShell ile kontrol eder.
Bu deneme sürekli izlemeyi, gerçek Sysmon olaylarını veya tüm Windows sürümlerini kapsamaz.

### Dosya çifti uyarılarını okuma

- `ground_renamer_alert` bir görünür EXE ile aynı dizindeki gizli g önekli eşini
  bildirir. İki dosya için ayrı özet, imza durumu ve varsa imzalayan sertifikanın
  SHA-256 değeri yer alır. İmza tek başına dosyanın beklenen uygulama olduğunu kanıtlamaz.
- `grenam_code_match` gözlemlenen örneklerle aynı PE kod bölümü özetinin bulunduğunu
  gösterir. Bu eşleşme geliştirici güveninden önceliklidir. Eşleşmemek dosyanın
  zararsız olduğunu göstermez. Bu kontrol bütün Grenam çeşitlerini kapsamaz.
- Her dizin tarama grubunda en fazla 16 yeni veya değişen çift incelenir.
  Çift başına her dosya için sınır 64 MiB'dir. Okunamayan veya boyut sınırını aşan
  dosyalarda `evidence_complete` yanlış olur. Ertelenen çiftler varsa `--once`
  tek başına yeterli değildir. Sürekli gözlemde sonraki turda yeniden değerlendirilir.
- Değişiklik takibi dosya boyutu, zamanlar ve özniteliklere dayanır. Bu bilgiler
  aynı kaldığında içerik değişikliği kaçabilir. Uygulama dosya silmez, yeniden
  adlandırmaz, karantinaya almaz ve geri yüklemez.

## Faz 2 · Güvenli IPC ve standart kullanıcı VT worker

Faz 2'de `core-guard` çevrimdışı kalır ve `vt-worker` yükseltilmiş belirteci reddetmeye
devam eder. Tüm Faz 3 eylemleri (`AntiviRUST_Block_` güvenlik duvarı kuralı, dondurma,
karantina ve dosya yükleme) etkisizdir (`dry_run: true`, `phase3_action: "inert"`).

### Protokol ve karşılıklı kimlik doğrulama

- `shared` 52 bayt sabit boyutlu v2 çerçevesi tanımlar (`version = 2`, `opcode`, `status`,
  `flags = 0`, sıfır olmayan `request_id: [u8; 16]`, `sha256: [u8; 32]`). Eski 34 baytlık
  v1 çerçeveler, yanlış yönlü opkodlar, sıfır `request_id` ve fazladan baytlar reddedilir.
  İstemci kaynaklı dosya yolu, keyfi PID komutu veya kabuk verisi protokolde yer almaz.
- Yerel named pipe (`\\.\pipe\AntiviRUST_VT_v2`) `FILE_FLAG_FIRST_PIPE_INSTANCE`,
  `PIPE_REJECT_REMOTE_CLIENTS` ve korumalı SDDL ACL ile oluşturulur (`Network`/`Anonymous`
  reddedilir; yalnızca `SYSTEM`, `Administrators` ve belirlenen kullanıcı SID'sine
  `FILE_CREATE_PIPE_INSTANCE` hariç okuma/yazma maskesi `0x0012019b` verilir).
- İstemci (`vt-worker`) `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` ve
  `FILE_CREATE_PIPE_INSTANCE` içermeyen `0x00120183` erişim maskesiyle bağlanır.
  Her kabul edilen `Unknown` yanıtından sonra ya bir kullanıcı kararı ya da açık
  `DecisionDeferred` çerçevesi gönderilir.
- `--ipc-server` bu fazda başlangıçta tek bir doğrulanmış worker bağlantısını kabul eder;
  oturum koptuğunda çekirdek gözlem kipinde çevrimdışı devam eder.
- Her iki taraf komut alışverişinden önce karşı tarafın boru PID'ini, açık süreç tutamacı
  üzerinden oluşturma zamanını (PID yeniden kullanım koruması), kanonik mutlak korumalı
  yolu (`C:\Program Files\AntiviRUST\core-guard.exe` veya `vt-worker.exe`), `WinVerifyTrust`
  imzasını ve sabitlenmiş sertifika SHA-256 özetini doğrular. `core-guard` ayrıca worker
  belirtecinin yükseltilmemiş, en fazla Medium bütünlük düzeyinde ve tehlikeli ayrıcalıklardan
  arınmış olduğunu denetler.
- Yalnızca doğrulanmış SHA-256 özetine sahip `needs_review = true` süreç olayları ve
  `attribution = "inspected"` Sysmon olayları boruya iletilir; `deferred` ve yalnızca PID
  içeren olaylar gönderilmez.

### CLI seçenekleri

- `core-guard` yeni seçenekleri:
  - `--ipc-server`: Yerel kısıtlı named pipe sunucusunu başlatır.
  - `--worker-signer <CERT_SHA256>`: Tekrarlanabilir; `vt-worker.exe` için zorunlu imza pini.
  - `--peer-sid <SID>`: İzinli kullanıcı SID'si (varsayılan: mevcut kullanıcı SID'si; geniş SID'ler reddedilir).
  - `--ipc-timeout-ms <MS>`: 1000–120000 ms arası sınırlı bekleme (varsayılan: 15000). Toast
    etkileşimi kullanıldığında `--toast-timeout-ms` değerini kapsayacak kadar yüksek olmalıdır.
- `vt-worker` kipleri (tam olarak biri seçilir; argüman veya ortam değişkeninden gizli anahtar alınmaz):
  - Bayraksız çalışma: Faz 1 yükseltilmemiş ön kontrol çıktısını verir.
  - `--setup-key --key-file <PATH>`: Echo kapalı etkileşimli konsoldan VirusTotal anahtarını
    okur, mevcut kullanıcı kapsamlı DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`) ile şifreler ve CSPRNG
    önekli benzersiz geçici dosyayı özel (`create_new`, `share_mode(0)`) oluşturup tutamaç
    üzerinden (`FileRenameInfo`, `ReplaceIfExists = 0`) `<PATH>` dosyasına üzerine yazmadan
    yayımlar. Mevcut hedef veya bağlantı varsa kapalı başarısız olur; düz metin kalıcılaştırma
    yapılmaz; bellek temizlenir.
  - `--inspect-quota --db <PATH>`: Kalıcı SQLite kota kullanımını ağa çıkmadan görüntüler.
  - `--check-upload-gate --db <PATH> --request-id <HEX> --sha256 <HEX> --file <PATH>`: Yan etkisiz
    salt kontrol; onay ve kota tüketmeden dosya özeti/boyut/tutamaç doğrulamasını ve kapı durumunu
    denetler; Faz 2'de `POST` kapalı olduğundan başarısız (sıfır olmayan) çıkış koduyla sonlanır.
  - `--run --db <PATH> --core-signer <CERT_SHA256> [--server-sid <SID>] [--key-file <PATH>] [--online | --dry-run] [--retry-once] [--toast] [--toast-timeout-ms <MS>] [--ipc-timeout-ms <MS>] [--once]`:
    Varsayılan `--dry-run` kipinde ağ çıkışı sıfırdır. Yalnızca açık `--online` (ve DPAPI
    `--key-file`) ile, izin listesi ve SQLite önbellek ıskalandıktan sonra sabit `www.virustotal.com`
    üzerinden yönlendirmesiz TLS 1.2/1.3 `GET /api/v3/files/{sha256}` yapılır (maks. 256 KiB,
    10 sn zaman aşımı). `--retry-once` yalnızca geçici taşıma hatasında kotadan düşerek en fazla
    bir kez dener. `--toast` bilinmeyen özetler için `[Bu Hash'e Güven]`, `[Sadece LAN / Localhost]`
    ve `[Dondur ve VT'ye Yükle]` düğmeli Windows Toast gösterir; aktivasyon verisi yalnızca
    sürümlü, sabit uzunluklu ve geçerli `(request_id, sha256)` eşleşmesiyle kabul edilir.

### Depolama ve kalıcı kota

- `vt-worker` yeni Cargo bağımlılığı eklememek için `System32` içinden `LOAD_LIBRARY_SEARCH_SYSTEM32`
  ile Microsoft imzalı `winsqlite3.dll` kütüphanesini kullanır (`rusqlite` yerine; kilit dosyası
  değiştirilmez). Önbellek, izin listesi, tek kullanımlık onaylar ve kota yalnızca tam SHA-256
  anahtarıyla ve parametreli sorgularla saklanır.
- Kalıcı kota tüm `get`, `retry` ve `upload` denemelerini `BEGIN IMMEDIATE` işlemi altında
  4/dk token bucket, kayan 4/60 sn ve kayan 500/24 sa sınırlarıyla denetler; saat geri alma
  tespit edilirse kapalı başarısız olur (`ClockRollback`).

### İzole Windows entegrasyon doğrulamasında gerekenler

Bu fazdaki birim testleri saf, mock veya bellek-içi SQLite ile çalışır. Aşağıdaki davranışlar
ayrı, imzalı ve izole bir Windows test ortamında ayrıca doğrulanmalıdır:

1. `C:\Program Files\AntiviRUST\` altında imzalı `core-guard.exe` ve `vt-worker.exe` ile
   gerçek SDDL ACL, sahte boru ele geçirme reddi ve çift yönlü `WinVerifyTrust` + pin doğrulaması.
2. Etkileşimli konsolda echo kapalı DPAPI anahtar girişi ve farklı kullanıcı hesabında çözme reddi.
3. Kontrollü yerel test/mock HTTPS ortamında WinHTTP TLS 1.2/1.3 ve yönlendirme reddi davranışı
   (`www.virustotal.com` sabiti nedeniyle gerçek VT çağrısı yalnızca yetkili çevrimiçi denemede).
4. Kayıtlı AUMID kısayolu ile canlı Windows Toast gösterimi ve düğme aktivasyon döngüsü.
5. Windows 10/11 SDK sürümünde `winsqlite3.dll` yüklemesi ve eşzamanlı iki worker sürecinin
   aynı SQLite veritabanı üzerindeki kota kilidi davranışı.

## Faz 3 · Ağ gözlemi, tipli kararlar ve kontrollü engelleme

Faz 3'te varsayılan kip yine `dry_run = true`'dur. Canlı müdahale varsayılan olarak kapalıdır;
etkinleştirme yalnızca ayrı `--live-actions`, ayrı `--confirm-privileged-containment` ve yerel
yükseltilmiş süreç belirtecinin üçü birden sağlandığında mümkündür. `core-guard` çevrimdışı kalır,
`vt-worker` yükseltilmiş belirteci reddetmeye devam eder ve otomatik dosya yükleme (`POST`)
kapalı tutulur.

### Yeni yetenekler ve koruma sınırları

- **Ağ gözlemi (`GetExtendedTcpTable` / `GetExtendedUdpTable`, IPv4/IPv6):**
  TCP bağlantıları PID ve süreç oluşturulma zamanıyla eşleştirilir. UDP tabloları yalnızca
  yerel bağ (`local_addr`, `local_port`) olarak kaydedilir; yerel bağdan uzak uç çıkarımı yapılmaz.
- **IPC yeniden bağlanma ve tipli kararlar:**
  Mevcut 52 bayt v2 çerçeveleri korunur; ek olarak yalnız Core→Worker yönlü 64 bayt
  `OP_FREEZE_CONFIRMED` çerçevesi (`version = 2`, `status = 1`, `flags = 0`, `request_id`,
  `sha256`, `pid`, `creation_time`; ham yol içermez) tanımlanır. `core-guard` gözlemi
  tıkamayan sınırlı kabul dilimleriyle çalışır ve `PendingTable` tekrar geçmişini bağlantı
  kopmalarında korur. `DecisionRequestUpload` kabul edildiğinde sıra kaymasını önlemek için
  tek sonuç çerçevesi satır içi gönderilir: yalnız canlı ve yeniden doğrulanmış
  `Contained { freeze_proof: Some(p), .. }` için `FreezeConfirmed`, `dry_run`/red/geri almada
  `ActionAck(RejectedState)` döner. `vt-worker`, `TrustHash` (`Allowlisted`) ile `LanOnly`
  (`Unknown` + Toast/VT olmadan `DecisionLanOnly` tekrarı) kararlarını ayrı tutar; davranış
  alarmları bastırılmaz.
- **Müdahale uygunluğu ve yeniden doğrulama:**
  Yalnızca `Temp`/`AppData`/`Downloads`/`Public` içinden dış TCP açan imzasız süreçler,
  kimliği doğrulanmış ve bekleyen `(request_id, sha256, pid, creation_time)` kaydına bağlı
  zararlı VT kararı, doğrulanmış imzalı uygulama özet bozulması (`bad_digest`) veya açık
  kullanıcı yükleme dondurma seçimi değerlendirilir. Windows, kritik süreçler, oyunlar,
  anti-cheat, güvenlik ürünleri, güvenilir süreçler, kendisi/`vt-worker` ve eksik/belirsiz
  kanıtlı hedefler reddedilir. Eylem öncesi PID, oluşturulma zamanı, yol, özet ve imza
  yeniden doğrulanır; bellek erişimi veya `SeDebugPrivilege` kullanılmaz.
- **Geri alınabilir dondurma ve güvenlik duvarı kuralları:**
  Hedefli `NtSuspendProcess`/`NtResumeProcess` (`System32\ntdll.dll`) yalnız
  `PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION` ile açılır; kural ekleme veya
  son doğrulama başarısız olursa geri alınır. Program özel giden kurallar `AntiviRUST_Block_`
  öneki, `AntiviRUST` grubu ve sahiplik açıklamasıyla eklenir; loopback ve LAN/link-local/ULA
  dışında IPv6 dahil interneti engeller.
- **Yükleme kapısı ve ikinci onay:**
  `FreezeConfirmed` alındığında `vt-worker` ham yol kabul etmez; OS üzerinden yalnızca
  `PROCESS_QUERY_LIMITED_INFORMATION` ile `OpenProcess`, `GetProcessTimes` ve
  `QueryFullProcessImageNameW` çağırarak yolu çözer, `dpapi::verify_open_disk_handle` ile
  SHA-256 ve boyutu doğrular ve TTL/saat geri alma korumalı `freeze_evidence` kaydını
  SQLite'ta saklar. Yükseltilmiş hedef süreçlerde erişim reddi (`ERROR_ACCESS_DENIED`) veya
  kimlik/özet uyuşmazlığında kapalı başarısız olunur ve yükleme devre dışı kalır. İlk
  düğmeden farklı CSPRNG nonce'lu ikinci tek kullanımlık Toast (`confirm_upload`) yalnızca
  ayrı `--online` + `--toast` kipinde gösterilir; gövdesinde temizlenmiş dosya temel adı,
  tam SHA-256 özeti ve salt okunur kota kullanım notu yer alır, onay `pid`/`creation_time`/nonce
  ile bağlanır ve onay sonrasında canlı süreç kimliği, disk özeti, boyut ve temel ad yeniden
  doğrulanmadan `upload_approvals` yazılmaz. 4/dk, 4/60 sn ve 500/24 sa kotaları korunur.
  Otomatik `POST` kapalıdır; `--check-upload-gate` kalıcı `freeze_evidence` okur, `--file`
  yolunun canlı `(pid, creation_time)` sürecinin gerçek OS görüntü yoluyla eşleştiğini
  doğrular ve doğrulanan zincirde dahi `UploadDisabledDryRun` ile kapalı başarısız olur.

### Ek CLI seçenekleri (`core-guard`)

- `--live-actions`: Kuru çalışmayı kapatmayı talep eder (tek başına yetersizdir).
- `--confirm-privileged-containment`: Ayrıcalıklı yerel müdahale için ayrı açık onay bayrağı.
- `--cleanup`: Yalnızca `AntiviRUST_Block_` önekli, `AntiviRUST` gruplu, sahiplik açıklamalı
  giden engelleme kurallarını denetler; varsayılan `dry_run = true` kipinde silmeden listeler.

### Doğrulama notu

Bu fazdaki yeni testler saf, mock veya bellek-içi olarak yazılmıştır. Canlı `NtSuspendProcess`,
`INetFwPolicy2` COM kural yazma/silme, `GetExtendedTcpTable`/`GetExtendedUdpTable` IPv6 davranışı
ve yeniden bağlanan çift yönlü imzalı named pipe akışı henüz gerçek bir Windows oturumunda
çalıştırılmamıştır; izole ve yetkili test ortamında doğrulanmalıdır.

## Faz 4 · İncelemeye hazır betikler, kanonik yol sertleştirmesi ve sürüm hazırlığı

Faz 4'te varsayılan `dry_run = true` kipi, çevrimdışı `core-guard`, yükseltilmiş belirteci reddeden
`vt-worker` ve kapalı `POST` dosya yükleme sınırı aynen korunur. Hiçbir gerçek sertifika üretimi,
imzalama, kurulum, NTFS ACL değişikliği, güvenlik duvarı kuralı veya VT `POST` yüklemesi
yapılmamıştır. İsteğe bağlı `yara-x` ağır harici bağımlılık ve kilit dosyası değişimi getireceği
için bu sürümde eklenmemiştir; dört `Cargo.toml` ve `Cargo.lock` değişmemiştir.

### Faz 4 kod değişiklikleri ve ek regresyon testleri

- **Kanonik tam yol doğrulaması (`crates/vt-worker/src/worker.rs`, `crates/vt-worker/src/main.rs`):**
  `verify_and_record_freeze`, IPC çerçevesine hiçbir yol eklemeden OS üzerinden çözülen kanonik
  tam yolu (`PathBuf`) döndürür. `confirm_frozen_upload` ve `confirm_frozen_upload_with_verifier`
  ikinci onay Toast'ından **hem önce hem sonra** `vt::verify_live_frozen_image(..., Some(expected_path))`
  ile aynı kanonik tam yolu, boyut, SHA-256 ve canlı `(pid, creation_time)` kimliğini doğrular.
  Önceki dosya temel adı (`basename`) eşitliği kaldırılmıştır; temizlenmiş temel ad yalnızca Toast
  XML gösteriminde kullanılır ve arayanın verdiği ad yerine doğrulanmış OS temel adı gösterilir.
- **Canlı PID içermeyen birim testleri (`crates/vt-worker/src/vt.rs`, `crates/vt-worker/src/worker.rs`):**
  `vt.rs` içindeki gerçek PID 4242 `check_upload_gate` çağrısı kaldırılıp bellek-içi
  `MockFrozenVerifier` ile değiştirilmiştir. Ek saf/mock regresyon testleri aynı temel ad ve özetli
  farklı dizin reddini (Toast öncesi ve sonrası), geçersiz/traversal/ADS/UNC yol reddini, sahte
  görüntü adı bastırmasını, Toast sırasında boyut/özet/PID değişimi reddini ve `pending_approvals`
  nonce çakışması reddini doğrular.

### İncelemeye hazır PowerShell betikleri (çalıştırılmadı)

Tüm yeni betikler Windows PowerShell 5.1 ve PowerShell 7+ uyumlu, `-WhatIf` destekli, kapalı
hatalı (fail-closed) kaynak şablonlarıdır; yalnızca kullanıcı tarafından yetkili ve izole ortamda
gözden geçirildikten sonra başlatılmalıdır.

- `scripts/new-cert.ps1`: `Cert:\CurrentUser\My` altında dışa aktarılamaz (`NonExportable`) özel
  anahtarlı, RSA-3072/4096, SHA-256, kendinden imzalı Authenticode kod imzalama sertifikası üretir.
  İsteğe bağlı `-ExportPublicCerPath` yalnızca açık `.cer` sertifikasını (asla `.pfx` değil) yazar.
  `Root`, `TrustedPublisher` veya `LocalMachine` güven depolarını değiştirmez. Hem `sign.ps1` için
  SHA-1 `thumbprint_sha1` hem de Rust sabitlemesi için DER SHA-256 `cert_sha256_pin` çıktısı verir.
- `scripts/sign.ps1`: Yalnızca proje ikililerini (`core-guard.exe`, `vt-worker.exe`), sabitlenmiş
  40 haneli `-Thumbprint` (ve isteğe bağlı 64 haneli `-ExpectedCertSha256`) ile geçici `.tmp.exe`
  kopyası üzerinde (`-FilePath`; `[`/`]` jokerleri ve 8.3 kısa adlar reddedilir, PS 5.1/7+ uyumlu)
  imzalar. Parmak izi, DER SHA-256 ve `SignatureStatus::Valid` doğrulaması geçerse hedefi atomik
  değiştirir ve diskte yeniden doğrular; başarısızlıkta özgün ikili dokunulmadan kalır. Güven
  deposu değişikliği yapmaz.
- `scripts/install-acl.ps1`: Yalnızca `C:\Program Files\AntiviRUST` hedefini ve iki proje
  ikilisini **temiz kurulum** olarak kabul eder; dizinde herhangi bir mevcut girdi varsa yerinde
  güncellemeyi herhangi bir yazma işleminden önce reddeder ve mevcut dosyaları silmez. Yönetici
  yetkisi, sabit disk, `[`/`]` ve 8.3 kısa ad reddi, reparse/offline/recall reddi ve `g`-önekli
  ikiz yokluğu denetlenir (`new-cert.ps1` de aynı katı yol kurallarını uygular). İki ikili de
  `FileShare.Read` kilidi açıkken SHA-256, Authenticode `Valid` ve sabitlenmiş DER SHA-256
  yönünden doğrulandıktan sonra ikisi birden geçici dosyalara kopyalanır, yerel dilden bağımsız
  SID tabanlı NTFS izinleri uygulanıp (`S-1-5-18` ve `S-1-5-32-544` Tam Denetim, `S-1-5-32-544`
  sahip, `S-1-5-32-545` yalnızca Okuma ve Çalıştırma, devralma kapalı) diskte doğrulanır; ancak
  ikisi de geçtikten sonra nihai adlara üzerine yazmadan taşınır ve kurulum sonrasında yeniden
  doğrulanır.

**Geri alma rehberi:** Çalışan `core-guard.exe` ve `vt-worker.exe` süreçlerini durdurun. Canlı
güvenlik duvarı kuralı eklendiyse önce kuru çalışmada `core-guard.exe --cleanup` ile yalnızca
`AntiviRUST_Block_` sahipli kuralları listeleyip gerekirse ayrı ayrıcalıklı onayla temizleyin.
Yerinde güncelleme reddedildiğinden eski kurulumu yönetici oturumundan yedekleyip manuel olarak
kaldırdıktan sonra temiz kurulum yapın. Temiz kurulumda ikinci ikili taşınırken veya doğrulanırken
hata olursa betik yeni taşınan ilk ikiliyi geri almaya çalışır ve önceden var olan dosyaları
silmez; geri alma başarısız olursa `C:\Program Files\AntiviRUST` klasörünü yönetici oturumundan
elle denetleyin. Betikler güvenlik duvarı kuralı, hizmet, zamanlanmış görev veya güven deposu
kaydı oluşturmaz.

### Faz 1–4 özeti

- **Faz 1:** Çevrimdışı süreç, kalıcılık (Run/RunOnce/Startup), dosya çifti (`ground_renamer_alert`)
  ve PE `.text` gösterge gözlemi; Sysmon 11–14 salt okunur aboneliği; `dry_run = true`.
- **Faz 2:** 52 bayt sabit v2 IPC, kısıtlı SDDL named pipe, çift yönlü `WinVerifyTrust` ve sertifika
  sabitleme, standart kullanıcı DPAPI anahtar saklama, `winsqlite3.dll` kalıcı önbellek/kota,
  yönlendirmesiz TLS 1.2/1.3 VT `GET` ve Toast kullanıcı kararları.
- **Faz 3:** IPv4/IPv6 TCP/UDP gözlemi, 64 bayt `OP_FREEZE_CONFIRMED` satır içi çerçevesi,
  korumalı hedef/TOCTOU doğrulamalı geri alınabilir dondurma, `AntiviRUST_Block_` LAN-only/engelleme
  kuralları, farklı nonce'lu ikinci Toast onayı ve kapalı `POST` kapısı.
- **Faz 4:** Kanonik tam yol doğrulamalı ikinci Toast akışı, canlı PID içermeyen `vt.rs` testleri,
  ek güvenlik regresyon testleri, incelemeye hazır sertifika/imza/kurulum-ACL betikleri ve sürüm
  hazırlık denetimi.

### Sürüm hazırlık kontrol listesi

- [x] Çalışma alanı sınırları korundu (3 crate `antivirust`, Rust 2024, `windows` 0.62.2, `Cargo.toml` ve `Cargo.lock` değişmedi).
- [x] `dry_run = true` varsayılanı, çevrimdışı `core-guard`, yükseltilmiş worker reddi ve kapalı `POST` korundu.
- [x] Kanonik tam yol doğrulaması Toast öncesi ve sonrası bağlandı; sahte temel ad ve farklı dizin açığı kapatıldı.
- [x] Faz 4 PowerShell betikleri `-WhatIf`, kapalı hata, reparse engeli ve geri alma rehberiyle eklendi (çalıştırılmadı).
- [x] Faz 4 son güvenlik yaması eklendi: DPAPI benzersiz/üzerine yazmayan tutamaç yayını, SQLite dizin ve `-wal`/`-shm`/`-journal` denetimi, ortak worker ayrıcalık politikası ve temiz-kurulum-only `install-acl.ps1`.
- [ ] Sabit Cargo biçim/denetim/derleme/clippy/test paketi ile statik PowerShell ayrıştırmasının ekip çalıştırıcısında yeniden doğrulanması.
- [ ] İzole ve yetkili Windows VM üzerinde aşağıdaki canlı entegrasyon testlerinin tamamlanması.
- [ ] Sürüm öncesi tüm artık bulguların işletim risk değerlendirmesi ve kullanıcı tarafından onaylanmış imzalama.

### Doğrulanmamış izole Windows entegrasyon testleri

1. `C:\Program Files\AntiviRUST\` altında imzalı iki ikili ile gerçek SDDL named pipe,
   `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, sahte boru reddi, yeniden bağlanma
   ve çift yönlü `WinVerifyTrust` + sertifika pin doğrulaması.
2. Etkileşimli konsolda echo kapalı DPAPI anahtar girişi ve farklı kullanıcı hesabında çözme reddi.
3. İzole mock HTTPS ucuna karşı WinHTTP TLS 1.2/1.3, `NO_PROXY`, yönlendirme reddi ve boyut sınırı.
4. Kayıtlı AUMID kısayolu ile canlı Windows Toast gösterimi ve farklı nonce'lu ikinci onay akışı.
5. Windows 10/11 sürümlerinde `winsqlite3.dll` yüklemesi ve çoklu worker WAL/kota kilidi yarışı.
6. Canlı `NtSuspendProcess`/`NtResumeProcess` yürütmesi ve hata anında tutamaç/geri alma davranışı.
7. Canlı `INetFwPolicy2` COM kural yazma, sahiplik denetimi, silme ve çift yığın IPv4-eşlenmiş
   IPv6 (`::ffff:0:0/96`) kural davranışı.
8. Gerçek trafik altında `GetExtendedTcpTable` ve `GetExtendedUdpTable` IPv4/IPv6 çözümlemesi.
9. Tek kullanımlık izole Windows VM'de `new-cert.ps1`, `sign.ps1` ve `install-acl.ps1` betiklerinin
   `-WhatIf`, gerçek imzalama/kurulum, reparse reddi, Türkçe Windows SID ACL kontrolü ve geri alma
   adımlarıyla uçtan uca denenmesi.

### Fazlar arası artık bulgular

- `crates/vt-worker/src/dpapi.rs`: Üst dizin tutamaçla sabitlenir, geçici dosya CSPRNG ekiyle
  özel oluşturulur ve tutamaç üzerinden `FileRenameInfo` (`ReplaceIfExists = 0`) ile yayımlanıp
  hata anında `FileDispositionInfo` ile yalnız kendi tutamacı temizlenir. Mevcut hedef üzerine
  yazılmaz (anahtar döndürmek için yeni yol veya manuel kaldırma gerekir). Anahtar dosyası yine de
  kullanıcıya özel kısıtlı bir dizinde tutulmalıdır.
- `crates/core-guard/src/peer_auth.rs`, `crates/core-guard/src/image.rs` ve
  `crates/vt-worker/src/peer_auth.rs`: `WTD_REVOKE_NONE` ve yalnız önbellek tabanlı URL erişimi
  nedeniyle canlı sertifika iptal (CRL/OCSP) durumu garanti edilmez.
- `crates/vt-worker/src/peer_auth.rs`: Başlangıç öz denetimi artık `shared::check_standard_worker_token`
  üzerinden `core-guard` ile aynı yükseltme, `<= Medium` bütünlük ve tehlikeli/beklenmeyen etkin
  ayrıcalık reddini uygular (SID eşleşmesi IPC bağlantısında denetlenir).
- `crates/vt-worker/src/store.rs`: Üst dizin `FILE_SHARE_DELETE` olmadan sabitlenir; ana DB ile
  `-wal`, `-shm` ve `-journal` yan dosyaları açılış öncesi ve sonrası reparse/offline/final-path
  açısından denetlenir. Paylaşımlı yazılabilir dizinde küçük yarış penceresi kalabileceğinden
  veritabanı kullanıcıya özel kısıtlı bir dizinde tutulmalıdır.
- `crates/vt-worker/src/vt.rs`: TLS için Windows kök sertifika deposuna dayanır (ek sertifika
  sabitleme yoktur); canlı `POST` yükleme bilinçli olarak kapalıdır.
- `crates/core-guard/src/firewall.rs`: Kayıt defteri kural taraması 16.384 kayıtla sınırlıdır;
  IPv4-eşlenmiş IPv6 (`::ffff:0:0/96`) adresleri IPv6 engelleme aralığına düşer.
- `crates/core-guard/src/containment.rs` ve `crates/core-guard/src/main.rs`: Dondurma defteri ile
  `trusted_hashes`/`lan_only_hashes` kümeleri bellek-içidir; beklenmeyen çökme veya sonlandırma
  durumunda dondurulmuş süreçler harici devam ettirilene kadar askıda kalabilir.
- `crates/core-guard/src/persistence.rs`: Dosya boyutu/zaman/öznitelik ipuçları aynı kaldığında
  yerinde içerik değişiklikleri kaçabilir.
- `scripts/install-acl.ps1`: `Add-Type` kullanmadan saf PowerShell ile `GetFinalPathNameByHandleW`
  çağrılamaz; katı yol/öznitelik denetimi, `FileShare.Read` kilidi ve kopyalama sonrası özet, imza
  ve ACL doğrulamasıyla risk azaltılmıştır. Betik yalnız temiz kurulum kabul eder ve yerinde
  güncellemeyi yazma öncesinde reddeder; ikinci ikili yayını başarısız olursa ilk yeni ikiliyi
  geri almaya çalışır, geri alma hatasında manuel denetim gerekir.
- `yara-x` isteğe bağlı tutulduğu için eklenmemiştir; tüm canlı/izole Windows testleri bekliyor.

## Faz 5 · İzole entegrasyon doğrulaması ve güvenli geri dönüşlü kurtarma

Faz 5'te `dry_run = true` varsayılanı, çevrimdışı `core-guard` ve yükseltilmiş belirteci reddeden
`vt-worker` sınırları aynen korunur. Kurtarma kipleri çalışan süreçlere dokunmaz, IPC üzerinden
keyfi hedef komutu almaz, asılları silmez/değiştirmez ve otomatik yürütme yapmaz.

### Kurtarma CLI kipleri (`core-guard`)

- `--recovery-plan --watch DIR`: Salt okunur JSON inceleme planı üretir; Ground/Renamer dosya
  çiftlerini yalnızca ad kalıbına göre zararlı sınıflandırmaz (`name_pattern_only_needs_review`).
- `--quarantine-isolated --recovery-dir DIR --watch DIR --confirm-offline-recovery`:
  Yalnızca yükseltilmemiş kullanıcı, ayrı onay, kullanıcının seçtiği izole dizin ve bilinen zararlı
  içerik göstergesi (`indicator::matches`) sağlandığında çalıştırılamaz `.avrust_q` uzantılı
  kopyalama tabanlı kayıt oluşturur; asıllar korunur.
- `--restore-isolated --recovery-dir DIR --entry-id HEX32 --dest FILE (--trusted-sha256 HEX64 | --expected-signer HEX64) --confirm-offline-recovery`:
  Yalnızca boş, doğrulanmış ve korumasız hedefe geri yükler; yeniden enfeksiyon (`known_code`),
  `bad_digest`, belirsiz imza, sistem/güvenlik/anti-cheat/oyun/öz-kurulum yolları ve eşleşen
  Ground/Renamer ikizi bulunan hedef dizinler reddedilir.
- `--recovery-status --recovery-dir DIR [--reconcile-interrupted --confirm-offline-recovery]`:
  `recovery-journal.json` günlüğünü ve kayıtlı yüklerin bütünlüğünü denetler; kesintiye uğrayan
  `preparing` / `restore_preparing` kayıtlarını güvenli yeniden başlatma kurallarıyla uzlaştırır.

Tüm kurtarma dosya işlemleri açık tutamaçta `FILE_FLAG_OPEN_REPARSE_POINT`, `FILE_TYPE_DISK`,
reparse/offline/recall reddi, `nNumberOfLinks == 1` (hardlink reddi), `NtQueryInformationFile` ile
NTFS alternatif veri akışı (ADS) reddi, `final_local_path`, SHA-256 doğrulaması ve benzersiz geçici
dosyadan `ReplaceIfExists = 0` yayını uygular (atomik günlük güncellemesi mevcut tek bağlantılı
dosya doğrulandıktan sonra yapılır).

### CI iş akışı ve sınırlamalar

- `.github/workflows/windows.yml`: `push` ve `workflow_dispatch` üzerinde, salt okunur izinlerle
  (`contents: read`), `windows-latest` geçici çalıştırıcıda
  `actions/checkout@11d5960a326750d5838078e36cf38b85af677262` (`v4`, `persist-credentials: false`)
  sabitlemesi ile gizli bilgi/önbellek/üçüncü taraf aksiyon olmadan biçim, Clippy, test,
  release derlemesi ve duman testini çalıştırır.
- `scripts/verify-isolated.ps1`: Yalnızca tek kullanımlık CI Windows çalıştırıcısında çalışır;
  `target\release\core-guard.exe` ile imzalı `System32\find.exe` özetini `Get-FileHash` ile,
  zararsız metin tabanlı görünür/gizli `g` çiftini ise yanlış pozitiflerle karşılaştırarak JSON
  çıktısında `dry_run: true`, kanıt, `--recovery-plan` reddi ve dosya değişmezliğini doğrular
  (gerçek makine yollarını yazdırmaz).
- Testler ve CI iş akışı bu ortamda çalıştırılmamıştır; doğrulama yalnızca ekip çalıştırıcısında
  ve izole CI Windows çalıştırıcısında yapılır. GitHub Windows çalıştırıcıları yükseltilmiş
  çalışabileceğinden `vt-worker` yükseltme reddi gevşetilmemiş, kurtarma mantığı `MockRecoveryBackend`
  ve zararsız sentetik fikstürlerle sınanmıştır. Gerçek iyileştirme, canlı `NtSuspendProcess`,
  `INetFwPolicy2`, imzalama ve kurulum bu fazda yapılmamıştır.

## Faz 6 · Türkçe Windows masaüstü paneli ve sistem tepsisi

Faz 6'da `vt-worker` paketi içine yeni bir yerel Win32 masaüstü uygulaması ikilisi
(`crates/vt-worker/src/bin/antivirust.rs`, çıkış dosyası `antivirust.exe`) eklenmiştir.
Mevcut `vt-worker` CLI hedefi `default-run = "vt-worker"` ile korunmuş; 3 crate çalışma alanı,
Rust 2024, `windows = "0.62.2"` sürümü ve `Cargo.lock` değiştirilmemiştir.

### Sürüm hızlı başlangıç (standart kullanıcı)

- Release derlemesi sonrasında `antivirust.exe` ve `core-guard.exe` aynı klasörde bulunmalıdır
  (planlanan korumalı kurulum yolu: `C:\Program Files\AntiviRUST\`).
- `antivirust.exe` **yönetici yetkisiyle çalışmaz**: başlangıçta `shared::check_standard_worker_token`
  ile yükseltme, Medium üstü bütünlük düzeyi ve tehlikeli/beklenmeyen etkin ayrıcalıkları reddeder.
- `antivirust.exe` hiçbir komut satırı argümanı kabul etmez ve `windows` alt sistemini kullanır
  (konsol penceresi açılmaz).
- Arayüzde yerel sabit disk üzerinde bulunan bir alt klasör seçin (`Klasör Seç...` veya metin
  kutusu) ve `Tara` (`F5`) ya da `Kurtarma Planı` (`Ctrl+R`) düğmesini kullanın.
- `Durdur` (`Esc`) etkin taramayı ve Job Object kapsamındaki `core-guard.exe` alt sürecini
  sonlandırır. `Tepsiye Gizle` (`Ctrl+H`) pencereyi sistem tepsisine gizler; tam çıkış için tepsi
  menüsündeki `Çıkış` öğesini kullanın.

### Kullanılan kardeş çekirdek bayrakları (yalnız izin listeli)

`antivirust.exe` kabuk veya `PATH` araması yapmaz, kullanıcıdan çalıştırılabilir dosya ya da
argüman almaz ve yalnızca aynı klasördeki doğrulanmış kardeş `core-guard.exe` ikilisini şu iki
salt okunur kip ile başlatır:

- `--once --watch <DİZİN>`: tek seferlik çevrimdışı gözlem (süreç, dosya çifti, kalıcılık,
  ağ tablosu ve erişilebiliyorsa Sysmon 11–14 olayları).
- `--recovery-plan --watch <DİZİN>`: salt okunur kurtarma inceleme planı.

Çıktı boru üzerinden sınırlandırılarak okunur (maks. 8 MiB toplam stdout, 64 KiB satır,
2.000 olay, 16 KiB stderr, 90 sn zaman aşımı). Her olayda `dry_run = true` alanı denetlenir.

### Güvenlik sınırları ve sınırlamalar

- **Güven sınırı:** İmzalı kurulum (`C:\Program Files\AntiviRUST\`) ve sertifika/hash sabitlemeli
  dağıtım henüz tamamlanmamıştır. Geliştirme/release klasöründen çalıştırıldığında uygulama kardeş
  `core-guard.exe` yolunu reparse/offline/sabit disk/nihai yol açısından denetler, başlatma
  sırasında `FILE_SHARE_READ` kilidi tutar ve ilk okunan SHA-256 özetini oturum boyunca sabitler;
  ancak bu kontrol imzalı yükleyicinin yerini tutmaz. Bu durum panel başlığında açıkça gösterilir.
- **Yalnız gözlem:** Uygulama çevrimdışıdır, VirusTotal veya başka bir ağ hizmetine bağlanmaz,
  dosya silmez/taşımaz/karantinaya almaz ve otomatik kurtarma/müdahale yürütmez. Koruma garantisi
  vermez; Faz 6'daki geçici standart Windows kalkan simgesi Faz 7'de gömülü marka kalkanlarıyla
  değiştirilmiştir (`IDI_SHIELD` yalnızca ikon oluşturma başarısız olursa paylaşılan yedek olarak
  kullanılır).
- **Sistem tepsisi ve arka plan gözlemi:** `Shell_NotifyIconW` ile gerçek tepsi simgesi oluşturulur
  ve Explorer yeniden başlattığında (`TaskbarCreated`) geri yüklenir. `Gizliyken arka planda gözlem
  yap (60 sn)` kutucuğu varsayılan olarak **kapalıdır**; yalnızca kullanıcı açıkça etkinleştirip
  pencereyi gizlediğinde çakışmayan tek seferlik salt okunur tarama zamanlanır. İşlem günlüğü
  sınırlıdır (en fazla 200 satır / 64 KiB).
- **Dosya yolu ve metin güvenliği:** Seçilen klasörler yerel sabit disk, traversal/ADS/8.3/reparse/
  offline ve ayrılmış aygıt adı denetiminden geçer. Arayüzde gösterilen tüm adlar, yollar ve
  hatalar kontrol, sıfır genişlik ve BiDi yön değiştirme karakterlerine karşı kaçışlanır.
- **Kabuk uzantıları notu:** `ProcessSignaturePolicy` etkin olduğundan bazı imzasız üçüncü taraf
  kabuk uzantıları klasör seçici diyaloğunu (`IFileOpenDialog`) engelleyebilir; bu durumda hata
  kaydedilir ve yol doğrudan metin kutusundan girilebilir.
- **CI yükseltme ayrımı ve doğrulama:** GitHub Windows çalıştırıcıları yükseltilmiş çalışabilir.
  Sürüm `antivirust.exe` ikilisinin yükseltme reddi gevşetilmemiştir; `scripts/verify-isolated.ps1`
  yükseltilmiş koşucuda sürüm ikilisinin sıfır dışı çıkışla reddedildiğini ve x64 GUI PE alt
  sistemini denetler. Gerçek pencere oluşturma, boyutlandırma, bellek içi çizim kontrolü ve zaman
  aşımlı kapanış testi yalnızca `#[cfg(test)]` altındaki `ui::tests::ci_headless_gui_smoke` ile
  izole CI ortamında çalışır (ekran görüntüsü diske yazılmaz veya yüklenmez). Faz 6 kodu bu yerel
  oturumda derlenmemiş ve test edilmemiştir; doğrulama ekip çalıştırıcısı ve CI üzerinden
  beklemektedir.

## Faz 7 · Gömülü marka logoları (`01B` / `01A`), seçici ve kullanıcı tercihi

Faz 7'de kullanıcının seçtiği **`01B` Forge Shield (varsayılan)** ve **`01A` Rust Armor
(alternatif)** kalkan logoları `crates/vt-worker/src/bin/antivirust/brand.rs` içinde saf Rust ile
(408×470 koordinat uzayı, en-boy oranı korunmuş, ortalanmış, süper örneklemeli yumuşak kenarlı,
önceden çarpılmış BGRA) gömülü olarak üretilir; metin/glifle veya hazır simgeyle çizilmez.

- **Seçici ve erişilebilirlik:** Ana panel araç çubuğunda `Logo:` etiketi yanında `01B` ve `01A`
  mini önizleme düğmeleri bulunur. Seçili ve odaklı durumlar ayrı görsel işaretlerle gösterilir;
  düğmelerin erişilebilir adları seçime göre `(seçili)` ekini alır ve `Tab`/`Shift+Tab` ile
  `Space`/`Enter` kullanılarak yönetilir.
- **Anlık simge güncellemesi ve yaşam döngüsü:** Seçim değiştiğinde başlık önizlemesi,
  `WM_SETICON` (`ICON_BIG` / `ICON_SMALL`) çalışma zamanı pencere simgeleri ve `Shell_NotifyIconW`
  tepsi simgesi (`TaskbarCreated` sonrası geri ekleme dahil) anında güncellenir. Eski sahip olunan
  `HICON` tutamaçları pencere ve tepsi yeni tutamaca geçtikten sonra serbest bırakılır; paylaşılan
  yedek simge (`IDI_SHIELD`) asla yok edilmez. DPI değişiminde simgeler yeniden oluşturulur.
- **Kalıcılık (yalnızca açık seçim):** `crates/vt-worker/Cargo.toml` içine yalnızca
  `Win32_System_Registry` özelliği eklenmiştir. Başlangıçta `HKCU\Software\AntiviRUST` altındaki
  `LogoVariant` (`REG_DWORD`: `0` = `01B`, `1` = `01A`) salt okunur denetlenir; anahtar veya değer
  yoksa, türü/boyutu/sayısı geçersizse ya da okuma hatası olursa paniklemeden `01B` kullanılır.
  Kayıt yalnızca kullanıcı açıkça `01B` veya `01A` seçtiğinde yazılır. Başlangıç kaydı
  (`Run`/`RunOnce`) veya dosya yolu tutulmaz.
- **Sınırlamalar ve doğrulama:** Bu faz yalnızca çalışma zamanı başlık, pencere ve tepsi simgelerini
  günceller; EXE dosya/kısayol kaynak simgesi (`PE RT_ICON`) eklenmemiştir. `dry_run = true`,
  çevrimdışı çalışma, yükseltme reddi ve mevcut güvenlik kontrolleri korunur. Birim ve
  `ci_headless_gui_smoke` testleri bellek içi sahte kayıt backend'iyle çalışır (gerçek kayıt defteri
  G/Ç yapılmaz). Faz 7 değişiklikleri bu oturumda derlenmemiş ve test edilmemiştir; doğrulama ekip
  çalıştırıcısı (biçim/denetim/derleme/clippy/`test --no-run`) ve izole CI Windows koşucusu
  üzerinden beklenmektedir.
