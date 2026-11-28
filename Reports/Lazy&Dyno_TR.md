
> **Yasal Uyarı**
>
> Bu depo yalnızca zararlı yazılım analizi, tersine mühendislik araştırmaları ve eğitim amaçlı kullanılmaktadır. Zararlı yazılım örnekleri izole edilmiş laboratuvar ortamında incelenmiştir.

<p align="center">
  <img src="../Images/Kapak.png" width="1000">
</p>

<h1 align="center">LazyWiper & DynoWiper Teknik Analiz Raporu</h1>

<p align="center">
  Statik Analiz • Dinamik Analiz • Tersine Mühendislik • YARA • MITRE ATT&CK
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Malware-Wiper-80040A?style=for-the-badge&labelColor=010101">
  <img src="https://img.shields.io/badge/Category-Data%20Destruction-80040A?style=for-the-badge&labelColor=010101">
  <img src="https://img.shields.io/badge/Platform-Windows-AC9D9D?style=for-the-badge&labelColor=1B1B1B">
  <img src="https://img.shields.io/badge/Language-PowerShell%20%2F%20Native-6E5D5D?style=for-the-badge&labelColor=010101">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Analysis-Static%20%2B%20Dynamic-AC9D9D?style=for-the-badge&labelColor=1B1B1B">
  <img src="https://img.shields.io/badge/Behavior-File%20Destruction-80040A?style=for-the-badge&labelColor=010101">
  <img src="https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-6E5D5D?style=for-the-badge&labelColor=010101">
  <img src="https://img.shields.io/badge/Detection-YARA-312F30?style=for-the-badge&labelColor=010101">
</p>


# Ön Bakış

**29 Aralık 2025** tarihinde Rusya askeri istihbarat servisi (GRU) bünyesinde faaliyet gösteren **Unit 74455** ile ilişkilendirilen **Sandworm (APT44)** tehdit aktörüyle bağlantılı olduğu değerlendirilen bir siber sabotaj operasyonu kapsamında Polonya'nın kritik enerji altyapısı ve üretim sektörü hedef alınmıştır. Saldırı kapsamında 30'dan fazla rüzgar ve fotovoltaik enerji santrali, yaklaşık yarım milyon kişiye ısı sağlayan büyük bir kojenerasyon santrali (CHP) ve üretim sektöründe faaliyet gösteren özel bir şirket hedef alınmıştır. Operasyonun temel amacı, hedef sistemlerdeki verileri geri döndürülemez biçimde bozarak kurumların operasyonel faaliyetlerini sekteye uğratmaktır.

Saldırı sürecinde elde edilen sistem erişiminin ardından `ağ keşfi`, `kimlik bilgisi toplama` ve `Active Directory` ortamında `yanal hareket` faaliyetleri gerçekleştirilmiştir. Operasyonun ilerleyen aşamalarında hedef sistemlere veri imha amaçlı zararlı yazılımlar dağıtılmıştır.

Saldırının yıkıcı aşamasında **DynoWiper** ve **LazyWiper** olarak adlandırılan iki farklı wiper aracı kullanılmıştır. Windows ortamında çalışacak şekilde geliştirilen `DynoWiper`, enerji sektöründeki hedeflere yönelik saldırılarda gözlemlenmiştir. Zararlı, dosya sistemini tarayarak dosyaların belirli bölümlerine sözde rastgele veriler yazmakta ve dosya bütünlüğünü bozarak kullanılabilirliklerini ortadan kaldırmaktadır. Dosyaların tamamını üzerine yazmak yerine belirli konumlarını hedefleyen bu yaklaşım, veri imha işleminin gerçekleştirilmesini amaçlamaktadır. `DynoWiper` örneklerinde yıkım aşamasının ardından sistem yeniden başlatma mekanizması da bulunmaktadır.

Üretim sektörünü hedef alan **LazyWiper** ise PowerShell tabanlı bir veri imha betiğidir. Betik, içerisinde gömülü olarak tanımlanan C# kodunu `Add-Type` aracılığıyla derleyerek `RandomByteWriter` sınıfını kullanıma açmaktadır. Sınıf içerisinde bulunan `WriteRandomBytes` metodu, hedef dosyaların içeriğine 32 baytlık sözde rastgele veri blokları yazmakta ve her yazma işleminin ardından dosya konumunu 16 bayt ilerletmektedir. Bu işlem sonucunda dosya içeriğinin yaklaşık üçte ikisi değiştirilerek dosyaların kullanılabilirliği ortadan kaldırılmaktadır.

Bu rapor kapsamında `LazyWiper` ve `DynoWiper` örnekleri statik analiz, dinamik analiz ve tersine mühendislik yöntemleriyle incelenmektedir. Analiz sürecinde zararlıların yürütme akışları, sistem etkileşimleri, dosya hedefleme yöntemleri ve veri imha mekanizmaları değerlendirilerek elde edilen teknik göstergeler YARA kuralları ve MITRE ATT&CK çerçevesinde ele alınmaktadır.


---
# KB284726.ps1 Analizi

| |  |
|-----------|-------|
| Ad | KB284726 |
| MD5 | 4cb091e1adf824f406a315a087fa75fa |
| SHA256 | 033cb31c081ff4292f82e528f5cb78a503816462daba8cc18a6c4531009602c2 |
| Dosya Türü | PowerShell |

---

## Statik Analiz

<p align="center">
<img src="../Images/1.png" width="900">
</p>

<p align="center">
<b>Şekil 1.</b> PowerShell Dosyasının Bilgisi
</p>

Analiz edilen ilk örnek `LazyWiper` zararlısına ait olan powershell betiğidir. İlgili betiğin dosya boyutu `2.68 KB` olarak görülmektedir.

---

<p align="center">
<img src="../Images/2.png" width="900">
</p>

<p align="center">
<b>Şekil 2.</b> C# Kodunun PowerShell İçerisinde Tanımlanması
</p>

PowerShell betiği içerisinde C# dilinde hazırlanmış bir kod bloğunun `$CSharpCode` değişkenine atandığı görülmektedir. İlgili kod bloğunda `RandomByteWriter` isimli bir sınıf tanımlanmıştır.

Sınıf içerisinde bulunan `WriteRandomBytes` metodu, parametre olarak aldığı dosyanın içeriğini açmakta ve dosyanın belirli aralıklarına rastgele baytlar yazmaktadır.

---

<p align="center">
<img src="../Images/3.png" width="900">
</p>

<p align="center">
<b>Şekil 3.</b> Windows Defender Gerçek Zamanlı Korumasının Devre Dışı Bırakılması
</p>

C# kodunun PowerShell ortamına yüklenmesinin ardından `Set-MpPreference -DisableRealTimeMonitoring $True` komutunun çalıştırıldığı görülmektedir.

İlgili komut, Windows Defender'ın gerçek zamanlı koruma özelliğini devre dışı bırakmayı amaçlamaktadır. Bu işlem sayesinde sistem üzerinde gerçekleştirilecek zararlı faaliyetlerin antivirüs tarafından anlık olarak tespit edilmesinin zorlaştırılması hedeflenmektedir.

---

<p align="center">
<img src="../Images/4.png" width="900">
</p>

<p align="center">
<b>Şekil 4.</b> Sistem Adı Üzerinden Gerçekleştirilen Host Kontrolü
</p>

Betiğin devamında hedef sistemin adını belirlemek amacıyla iki farklı kontrol gerçekleştirilmektedir.

İlk olarak `[System.Net.Dns]::GetHostName` metodu aracılığıyla sistemin hostname bilgisi alınmakta ve küçük harflere dönüştürülmektedir. Elde edilen değer `$s1` değişkenine aktarılmaktadır.

İkinci aşamada ise `$env:COMPUTERNAME` ortam değişkeni üzerinden bilgisayar adı alınarak `$s2` değişkenine kaydedilmektedir.

Her iki değişken üzerinde `Contains("pe-dc")` kontrolü gerçekleştirilmektedir. Sistem adının `pe-dc` ifadesini içermesi durumunda `exit` komutu çalıştırılarak betiğin yürütülmesi sonlandırılmaktadır.

---

<p align="center">
<img src="../Images/5.png" width="900">
</p>

<p align="center">
<b>Şekil 5.</b> Dosya Araması İçin Hedef Dizinlerin Belirlenmesi
</p>

Host kontrolünün ardından `$slf` değişkenine `KB284726.ps1` değeri atanmakta ve betiğin kendi dosya adını temsil eden bir değişken oluşturulmaktadır.

Daha sonra `$targets` dizisi tanımlanarak ilk hedef dizin olarak `C:\Users` yolu eklenmektedir.

Bunun ardından `Get-WmiObject -Class Win32_LogicalDisk` komutu kullanılarak sistemdeki mantıksal diskler listelenmektedir. `DriveType=3` filtresi ile yalnızca yerel sabit diskler seçilmektedir.

Son aşamada ise aşağıdaki dizinler hedef listesine eklenmektedir:

- `C:\Program Files (x86)`
- `C:\Program Files`
- `C:\Windows`

Bu yapı sonucunda betik kullanıcı profillerini, sistemdeki diğer yerel sabit diskleri ve Windows ile program kurulum dizinlerini tarayabilecek bir hedef dizin listesi oluşturmaktadır.

---

<p align="center">
<img src="../Images/6.png" width="900">
</p>

<p align="center">
<b>Şekil 6.</b> Hedef Alınan Dosya Uzantılarının Tanımlanması
</p>

Betiğin devamında `$ext` değişkeni içerisinde, hedef alınacak dosya türlerini belirleyen geniş bir uzantı listesi tanımlanmıştır. İlgili liste incelendiğinde arşiv, veritabanı, belge, sertifika, mühendislik ve sistem dosyaları gibi farklı kategorilerdeki dosyaların hedef alındığı görülmektedir.

Tanımlanan dosya uzantıları aşağıdaki tabloda gösterilmiştir.

| Dosya Uzantıları | Dosya Uzantıları | Dosya Uzantıları |
|:---|:---|:---|
| `.rar` \| `.tar.gz` \| `.zip` \| `.7z` | `.json` \| `.xml` \| `.sql` \| `.dat` | `.bcp` \| `.bak` \| `.gho` \| `.erf` |
| `.edb` \| `.onepkg` \| `.pst` \| `.ldiff` | `.pcf` \| `.pfx` \| `.crt` \| `.key` | `.pcks` \| `.pcks12` \| `.pcks7` \| `.p7b` |
| `.pem` \| `.rtf` \| `.asd` \| `.wbk` | `.xlk` \| `.xlsx` \| `.xls` \| `.doc` | `.docx` \| `.odt` \| `.pdf` \| `.txt` |
| `.dit` \| `.pcp` \| `.old` \| `.png` | `.jpg` \| `.jpeg` \| `.img` \| `.vhd` | `.vsdx` \| `.vsd` \| `.vss` \| `.vib` |
| `.dll` \| `.exe` \| `.log` \| `.sln` | `.prj` \| `.proj` \| `.cad` \| `.dwg` | `.nwf` \| `.nwd` \| `.nwc` \| `.ddf` |
| `.dt` \| `.1cd` \| `.adt` \| `.epf` | `.cfe` \| `.acd` \| `.xsd` \| `.vbm` | `.sta` \| `.xdw` \| `.ger` \| `.cfl` |
| `.bkp` | | |

**Tablo 1. Hedef Alınan Dosya Uzantıları**

Dosya uzantılarının bu şekilde geniş tutulması, zararlı yazılımın yalnızca belirli bir dosya türünü değil, kullanıcı ve sistem açısından farklı önem seviyelerine sahip çok sayıda dosyayı hedeflediğini göstermektedir.

---

<p align="center">
<img src="../Images/7.png" width="900">
</p>

<p align="center">
<b>Şekil 7.</b> Hedef Dosyaların Taranması ve Yeniden Adlandırılması
</p>

İlk olarak $targets değişkeninde tanımlanan dizinler, Get-ChildItem -Recurse aracılığıyla alt dizinleriyle birlikte taranmaktadır. -Exclude parametresiyle `KB284726.ps1` ve `powershell.exe` hariç tutulurken, `-Include $ext` aracılığıyla yalnızca belirlenen uzantılara sahip dosyalar seçilmektedir.

Bulunan dosyalar `try-catch` bloğunda işlenmekte ve `Get-Random` ile dört karakterli küçük harflerden oluşan yeni isimler üretilerek `Rename-Item -Force` ile yeniden adlandırılmaktadır. Başarılı işlem sonrasının ardından dosya içeriğini bozma işlemi başlatılmaktadır. Son aşamada ise `shutdown /r /t 0` komutu çalıştırılmaktadır. Bu komut, herhangi bir bekleme süresi olmadan sistemin yeniden başlatılmasını sağlamaktadır.

---

<p align="center">
<img src="../Images/8.png" width="900">
</p>

<p align="center">
<b>Şekil 8.</b> Dosya İçeriği Değiştirme İşlemi Öncesinde Hedef Görselin Görünümü
</p>

Bir önceki aşamada açıklanan dosya tarama ve yeniden adlandırma işlemlerinin ardından, hedef alınan dosyalardan biri üzerinde gerçekleştirilecek değişikliğin etkisini gözlemlemek amacıyla örnek bir görsel kullanılmıştır.

İlgili görsel, zararlı yazılımın dosya içeriğine müdahale etmesinden önceki orijinal durumunu göstermektedir. Bu aşamada görselin içeriği ve dosya bütünlüğü korunmaktadır.

Bir sonraki aşamada C# içerisinde tanımlanan `WriteRandomBytes` metodunun bu dosya üzerinde gerçekleştirdiği rastgele bayt yazma işleminin sonuçları incelenecektir. Böylece işlem öncesi ve sonrası arasındaki farklar üzerinden dosya içeriğinin nasıl bozulduğu gözlemlenebilecektir.

---
<p align="center">
<img src="../Images/9.png" width="900">
</p>

<p align="center">
<b>Şekil 9.</b> Orijinal ve Değiştirilmiş Görselin Karşılaştırılması
</p>

Dosya üzerindeki değişikliğin etkisini belirlemek amacıyla orijinal `a.png` dosyası ile işlem sonrasında `sbdw` olarak yeniden adlandırılan dosyanın bayt dizileri karşılaştırılmıştır.

Orijinal dosyanın başlangıcında bulunan PNG imza baytlarının (`89 50 4E 47 0D 0A 1A 0A`) değiştirilmiş dosyada rastgele verilerle üzerine yazıldığı görülmektedir. Ayrıca değişikliğin dosyanın tamamına tek seferde uygulanmadığı; `WriteRandomBytes` metodu doğrultusunda 32 baytlık blokların yazıldığı ve her yazma işleminden sonra dosya işaretçisinin 16 bayt ilerletildiği tespit edilmiştir.

Bu karşılaştırma, zararlının dosyaları yalnızca yeniden adlandırmadığını, içeriklerini de belirli aralıklarla üzerine yazılan rastgele veriler aracılığıyla bozduğunu göstermektedir. PNG imzasının ve görüntü verilerinin tahrip edilmesi, dosyanın normal şekilde açılmasını engellemektedir.

---

<p align="center">
<img src="../Images/10.png" width="900">
</p>

<p align="center">
<b>Şekil 10.</b> İncelenecek DynoWiper Örnekleri
</p>

Analiz kapsamında DynoWiper zararlısına ait dört farklı örnek incelenmiştir. İncelemelerde bu örnekler, davranışsal ve yapısal farklılıklarına göre iki grupta sınıflandırılmıştır. `Source.exe` ve `dynacom_update.exe` örnekleri Version ilk grubu oluştururken, `schtask.exe` örneği ise diğer grupta yer almaktadır. Sürümler arasındaki temel farklılıklar, dosya bozma ve silme işlemlerinin sıralanması ile sistemin kapatılmasına yönelik davranışlarda görülmektedir.

---

# Schtask.exe Analizi

| |  |
|-----------|-------|
| Ad | 	Schtask|
| MD5 | 75fec5afb2deebab6dd9c16d9de35032 |
| SHA256 | 60c70cdcb1e998bffed2e6e7298e1ab6bb3d90df04e437486c04e77c411cae4b |
| Dosya Türü | PE32/EXE |

---

## Statik Analiz

<p align="center">
<img src="../Images/11.png" width="900">
</p>

<p align="center">
<b>Şekil 11.</b> DynoWiper Zararlısına Ait Örnek Dosyanın Temel PE Bilgileri
</p>

Analiz edilen `schtask.exe` dosyasının temel özellikleri incelendiğinde, örneğin 32-bit Portable Executable (PE32) formatında olduğu görülmektedir.

Dosya özellikleri üzerinden elde edilen bilgilere göre örneğin dosya boyutu 163.50 KB olarak belirlenmiştir.

---

<p align="center">
<img src="../Images/12.png" width="900">
</p>

<p align="center">
<b>Şekil 12.</b> Zararlı Yazılım İçerisinde Bulunan Program Veritabanı (PDB) Bilgisi

İncelenen `DynoWiper` örneğinde, derleme sürecine ilişkin bilgi sağlayan `Program Database (PDB)` yolunun bulunduğu tespit edilmiştir. İlgili metin aşağıdaki gibidir:

```text
C:\Users\vagrant\Documents\Visual Studio 2013\Projects\Source\Release\Source.pdb
```

Bu yol, `vagrant` kullanıcı dizini ve proje klasör yapısı, derleme ortamına dair bilgi sunmaktadır.

---

## Dinamik Analiz

<p align="center">
<img src="../Images/13.png" width="900">
</p>

<p align="center">
<b>Şekil 13.</b> MT19937 Algoritmasının Başlangıç Durumunun Oluşturulması
</p>

Fonksiyon, `Mersenne Twister (MT19937)` sayı üretme algoritmasının başlangıç durumu hazırlanmaktadır. `5489` seed değeri ve `1812433253` sabiti kullanılarak 624 elemanlı dizi oluşturulmaktadır. İşlem tamamlandığında indeks değeri `624` olarak ayarlanmakta ve `this` işaretçisi aracılığıyla oluşturulan veri yapısının bellek adresi döndürülmektedir.

---

<p align="center">
<img src="../Images/14.png" width="900">
</p>

<p align="center">
<b>Şekil 14.</b> Dinamik Seed ile MT19937 Algoritması Kullanılarak Veri Üretilmesi
</p>

İncelenen fonksiyonda, `std::_Random_device` aracılığıyla elde edilen seed değeri kullanılarak `Mersenne Twister (MT19937)` algoritmasının başlangıç durumu oluşturulmaktadır. 624 elemanlı durum dizisinin hazırlanmasının ardından `twist` ve `tempering` işlemleri uygulanarak 16 baytlık sözde rastgele veri üretilmektedir. Elde edilen baytlar, nesnenin başlangıç adresinden 5000 bayt ileride bulunan bellek alanına yazılmaktadır. Önceki fonksiyondan farklı olarak bu fonksiyon, sabit seed yerine dinamik seed kullanmakta ve MT19937 algoritmasını yalnızca başlatmakla kalmayıp 16 baytlık çıktı üretmek için de çalıştırmaktadır.

---

<p align="center">
<img src="../Images/15.png" width="900">
</p>

<p align="center">
<b>Şekil 15.</b> Sistemdeki Mantıksal Sürücülerin Tespit Edilmesi
</p>

Zararlı `GetLogicalDrives` API'sini kullanarak sistemdeki mantıksal sürücüleri tespit etmektedir. `A:` ile `Z:` arasındaki sürücüler kontrol edilerek mevcut sürücülerin kök dizin yolları oluşturulmaktadır. `GetDriveTypeW` API'si aracılığıyla sürücü türleri belirlenmekte, yalnızca sabit disk (`DRIVE_FIXED`) ve çıkarılabilir sürücüler seçilmektedir.

---

<p align="center">
<img src="../Images/16.png" width="900">
</p>

<p align="center">
<b>Şekil 16.</b> Unicode Formatındaki Sürücü Yolunun UTF-8 Formatına Dönüştürülmesi.
</p>

`sub_EC2180` fonksiyonunda `WideCharToMultiByte` API'si kullanılarak Unicode formatındaki sürücü yolu `UTF-8` formatına dönüştürülmektedir.

---

<p align="center">
<img src="../Images/17.png" width="900">
</p>

<p align="center">
<b>Şekil 17.</b> Dizin Arama Yolunun Hazırlanması
</p>

İncelenen fonksiyonda, UTF-8 formatındaki dizin yolu Unicode formatına dönüştürülmekte ardından `\\*` ifadesi mevcut dizin yoluna eklenerek dizin içerisindeki tüm öğelerin aranması sağlanmaktadır. `FindFirstFileW` API'si ile dizin taraması başlatılmakta ve bulunan ilk öğeye ait bilgiler `FindFileData` yapısına aktarılmaktadır.

---

<p align="center">
<img src="../Images/18.png" width="900">
</p>

<p align="center">
<b>Şekil 18.</b> Bulunan Dosya ve Dizinler Üzerinde Gerçekleştirilen Erişim İşlemleri
</p>

Zararlı yazılım, `C:\` kök dizinini açarak `QueryDirectory` işlemi üzerinden dizin girdilerini listelemektedir. `Program Files (x86)` dizini de açılarak içeriği listelenmekte, ancak hariç tutulan dizinler arasında yer aldığı için özyinelemeli taramaya alınmamaktadır.

---

<p align="center">
<img src="../Images/19.png" width="900">
</p>

<p align="center">
<b>Şekil 19.</b> Hariç Tutulan Dizin Listesi
</p>

İncelemede `FindFileData.dwFileAttributes` alanı üzerinden bulunan girdinin dizin olup olmadığı kontrol edilmektedir. Dizin olarak tespit edilen girdiler, `sub_EC5430` ve `sub_EC4AC0` fonksiyonları aracılığıyla belirlenen hariç tutma listesiyle karşılaştırılmaktadır. Eşleşme bulunmayan dizinler `sub_EC2500` fonksiyonuna yeniden aktarılarak alt dizinlerinin özyinelemeli olarak taranması sağlanırken, listede bulunan dizinler tarama kapsamı dışında bırakılmaktadır.


| Dizin adı                | Dizin adı            |
| ------------------------ | -------------------- |
| `system32`               | `windows`            |
| `program files`          | `program files(x86)` |
| `temp`                   | `recycle.bin`        |
| `$recycle.bin`           | `boot`               |
| `perflogs`               | `appdata`            |
| `documents and settings` | —                    |

**Tablo 2. Hariç Tutulan Dizinler**

---

<p align="center">
<img src="../Images/20.png" width="900">
</p>

<p align="center">
<b>Şekil 20.</b> Dosyalara 16 Baytlık Veri Yazılması
</p>

`sub_192B30` fonksiyonu, parametre olarak aldığı dosya yolunu kullanarak hedef dosyayı açar ve dosya boyutunu `GetFileSize` API'si aracılığıyla belirler. Dosya üzerinde yazma işlemi gerçekleştirebilmek için öncelikle `SetFileAttributesW` ile dosya özniteliklerini değiştirmeyi dener; ardından `CreateFileW` API'sini `GENERIC_READ | GENERIC_WRITE` erişim haklarıyla çağırır.

Dosyanın başlangıç konumuna gidilerek `this + 5000` adresinde bulunan 16 baytlık veri `WriteFile` aracılığıyla yazılır. Dosya boyutu 16 bayttan büyükse `sub_192900` fonksiyonu çağrılarak dosya boyutuna bağlı yazma konumları üretilir. Oluşturulan her konuma `SetFilePointerEx` ile gidilir ve aynı 16 baytlık veri tekrar yazılır. Böylece dosyanın başlangıcının yanı sıra belirlenen farklı konumlarındaki içerikler de değiştirilmektedir.

---

<p align="center">
<img src="../Images/21.png" width="900">
</p>

<p align="center">
<b>Şekil 21.</b> Orijinal ve Bozulmuş Dosya İçeriklerinin Karşılaştırılması
</p>

Orijinal dosyada okunabilir metin olarak bulunan ilk 32 baytlık bölümün üzerine farklı bayt değerleri yazılmış, bu nedenle ilgili bölüm bozulmuş karakterler haline gelmiştir. Dosyanın devamındaki metin içeriği ise görselde büyük ölçüde korunmuştur. Bu değişiklik, `sub_192B30` fonksiyonunda gözlemlenen 16 baytlık veri yazma işlemiyle uyumludur.

---

<p align="center">
<img src="../Images/22.png" width="900">
</p>

<p align="center">
<b>Şekil 22.</b> Dizinleri Tarama ve Dosyaları Silme İşlemi
</p>

`sub_192290` fonksiyonu, kendisine parametre olarak verilen dizin içerisindeki dosya ve alt dizinleri `FindFirstFileW` ve `FindNextFileW` API'leri aracılığıyla listeler. `.` ve `..` girdileri işlem dışında bırakıldıktan sonra, mevcut dizin adı ile bulunan girdinin adı birleştirilerek tam dosya yolu oluşturulur.

`dwFileAttributes & 0x10` kontrolü ile girdinin dizin olup olmadığı belirlenir. Dizinler için öncelikle `SetFileAttributesW` API'si kullanılarak öznitelik `FILE_ATTRIBUTE_NORMAL (0x80)` olarak ayarlanmaya çalışılmaktadır.

Dizin kontrolünün ardından, koşul bloğunun dışında bulunan `DeleteFileW` API'si her girdi için çağrılır. Böylece normal dosyalar doğrudan silinmeye çalışılırken, dizinler için de silme girişiminde bulunulur. Ancak `DeleteFileW` standart dizinleri silmek için kullanılan API değildir bu nedenle çağrının başarılı olduğu varsayılmamalıdır.

---

# dynacom_update.exe Analizi

| |  |
|-----------|-------|
| Ad | 		dynacom_update|
| MD5 | a727362416834fa63672b87820ff7f27 |
| SHA256 | 835b0d87ed2d49899ab6f9479cddb8b4e03f5aeb2365c50a51f9088dcede68d5 |
| Dosya Türü | PE32/EXE |

---

## Statik Analiz

<p align="center">
<img src="../Images/23.png" width="900">
</p>

<p align="center">
<b>Şekil 23.</b> Dynacom_update Dosyanın PE Bilgileri
</p>

Analiz edilen `Dynacom_update.exe` dosyası 32-bit Portable Executable (PE32) formatında olduğu görülmekte ve dosya boyutu ise 163.50 KB'dir.

---

<p align="center">
<img src="../Images/24.png" width="900">
</p>

<p align="center">
<b>Şekil 24.</b> dynacom_update Ve schtask Örneklerinin Başlatma Akışlarının Karşılaştırılması
</p>

Her İki Örnek De Benzer İşlevleri Gerçekleştiren `sub_401F40`, `sub_402E40` Ve `sub_402F30` Fonksiyonlarını Çağırmaktadır. Ancak İşlem Sıraları Farklıdır.

`dynacom_update.exe`, `SeShutdownPrivilege` yetkisini etkinleştirerek `ExitWindowsEx` API'si üzerinden sistemin kapatılmasını tetikler. `schtask.exe` ise fonksiyonç ağrısından önce 5 saniyelik bekleme uygular ve Gösterilen Akışta Herhangi Bir Sistem Kapatma İşlemi Gerçekleştirmez.

## Dinamik Analiz

<p align="center">
<img src="../Images/25.png" width="900">
</p>

<p align="center">
<b>Şekil 25.</b> dynacom_update.exe ve schtask.exe Örneklerinde Aynı MT19937 Başlatma Algoritmasının Kullanılması
</p>

`sub_403A90` Ve `sub_403A30` fonksiyonlarının kodları birebir aynıdır. Fonksiyonlar, `5489` başlangıç değeri ve `1812433253` çarpanı kullanarak 624 elemanlı MT19937 sayı dizisini oluşturmaktadır.

---

<p align="center">
<img src="../Images/27.png" width="900">
</p>

<p align="center">
<b>Şekil 27.</b> Dizin Tarama ve Kara Liste Kontrollerinin Karşılaştırılması
</p>

`FindFirstFileW` Ve `FindNextFileW` API'leriyle Dizin İçerikleri Listelenmekte, Alt Dizinler Belirli Kara Liste Kontrollerinden Geçirilerek Özyinelemeli Biçimde Taranmakta Ve Dosyalar `sub_402B30` Fonksiyonuna Aktarılmaktadır. Her iki örnekte için bu akış aynıdır.

---

<p align="center">
<img src="../Images/28.png" width="900">
</p>

<p align="center">
<b>Şekil 28.</b> Özyinelemeli Olarak Bulunan Öğeleri Silmeye Çalışan Fonksiyonlarının Karşılaştırılması
</p>

İlgili fonksiyonlar, dizin içeriklerini `FindFirstFileW` ve `FindNextFileW` API'leri aracılığıyla listelemektedir. `.` ve `..` girdileri atlandıktan sonra her öğe için tam dosya yolu oluşturulmakta ve dizin olup olmadığı `dwFileAttributes & 0x10` kontrolüyle belirlenmektedir. İki örnekte de temel işlem akışı aynıdır.

---

<p align="center">
<img src="../Images/29.png" width="900">
</p>

<p align="center">
<b>Şekil 29.</b> ExitWindowsEx Üzerinden Sistemin Yeniden Başlatılması
</p>

Bu örnekte zararlı, mevcut işlemin erişim belirtecini açarak `SeShutdownPrivilege` yetkisini etkinleştirmeye çalışmaktadır. Ardından `ExitWindowsEx(6, 0x20003)` çağrısıyla `EWX_REBOOT` ve `EWX_FORCE` bayraklarını kullanarak sistemin zorla yeniden başlatılmasını talep etmektedir. Bu işlem, zararlı faaliyetlerin ardından sistemin yeniden başlatılmasını sağlamaya yöneliktir.

---

# **MITRE ATT&CK**

| Execution | Persistence | Defense Evasion | Credential Access | Discovery | Collection | Command & Control | Exfiltration | Impact |
|---|---|---|---|---|---|---|---|---|
| Native API (**T1106**) | — | Masquerading (**T1036**) | — | File and Directory Discovery (**T1083**) | — | — | — | Data Destruction (**T1485**) |
| Command and Scripting Interpreter: PowerShell (**T1059.001**) | — | Selective Exclusion (**T1679**) | — | Local Storage Discovery (**T1680**) | — | — | — | System Shutdown/Reboot (**T1529**) |
| — | — | Delay Execution (**T1678**) | — | Peripheral Device Discovery (**T1120**) | — | — | — | — |

---
