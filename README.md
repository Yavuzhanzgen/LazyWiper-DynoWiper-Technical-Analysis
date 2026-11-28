
> **Yasal Uyarı**
>
> Bu depo yalnızca zararlı yazılım analizi, tersine mühendislik araştırmaları ve eğitim amaçlı kullanılmaktadır. Zararlı yazılım örnekleri izole edilmiş laboratuvar ortamında incelenmiştir.

<p align="center">
  <img src="Images/Banner.png" width="1000">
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
