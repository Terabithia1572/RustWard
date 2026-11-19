# RustWard

**Windows 10/11 Pro için, Windows Aygıt Yükleme Kısıtlamaları üzerine kurulu
çevrimdışı USB depolama erişim denetimi.**

[English](README.md) · Geliştirici: **Yunus İNAN**

> **Durum — sürüm 1.1.1 (Kasım 2026): sürüm adayı; üretim onayı yoktur.**
>
> - RustWard, **listedeki markaların** USB depolama aygıtlarını Windows
>   ilkesiyle engeller. **Bilinmeyen markalar Windows tarafından
>   engellenmez**; RustWard bu aygıtlar için yalnızca kendi "reddet" kararını
>   gösterir.
> - Windows kanıtı tek bir Windows 10 Pro 22H2 sanal makinesinden ve önceki
>   derlemelerden gelir. 1.1.1 için neyin çalıştırıldığı, neyin
>   çalıştırılmadığı [docs/TEST-RESULTS-V1.1.md](docs/TEST-RESULTS-V1.1.md)
>   belgesindedir.
> - RustWard 1.1.1 Windows'ta hiçbir şeyi değiştirmez. Yönetici ilkeyi Grup
>   İlkesi Düzenleyicisi'nde kendi eliyle uygular; RustWard sonucu Windows'tan
>   okuyarak doğrular. **1.1.2-test:** RustWard ilkeyi ilke planından, yükseltilmiş bir yöneticinin onayıyla kendisi de uygulayıp geri alabilir — bkz. [docs/V1.1.2-TEST-BUILD.md](docs/V1.1.2-TEST-BUILD.md). Windows üzerinde çalışma zamanında henüz doğrulanmadı.
> - Aygıt kimliği aygıtın kendi bildirimidir; özgünlük kanıtı değildir.
> - Dosyalar **kod imzalı değildir**.

## Ne yapar

| | |
|---|---|
| Envanter | USB depolama (USBSTOR ve UASP/SCSI), diğer USB aygıtları ve dahili diskleri doğrudan Windows'tan okur: kimlikler, üst aygıt, sürücü durumu, sorun kodu |
| Politika | Marka kuralları (izin ver / reddet), varsayılan reddet. Her karar açıklanır: kimlik, kural, gerekçe, güven düzeyi ve Windows kanıtı olup olmadığı |
| Uygulama | Reddetme kurallarını Aygıt Yükleme Kısıtlamalarına dönüştürür. Engellemeyi Windows yapar |
| Doğrulama | İlkeyi geri okur ve Windows'un bağlı aygıtlara ne yaptığını gözler. Hazırlandı, uygulandı, doğrulandı ve engel gözlendi ayrı durumlardır |
| Geri alma | Yalnızca kendi kayıtlarını kaldırır; Windows okunarak doğrulanır |
| Denetim | Yalnızca eklenebilen, karma zincirli yerel denetim kaydı: süzme, arama, dışa aktarma, saklama süresi; Windows Olay Günlüğüne de yazılır |
| Diller | Türkçe ve İngilizce |

## Hedef politika ve gerçek durum

| Aygıt türü | Hedef | 1.1.1'deki durum |
|---|---|---|
| Kingston USB depolama | Reddet | İlke uygulandığında Windows engeller (önceki derlemelerle sanal makinede gözlendi) |
| Seagate USB depolama | Reddet | Kurallar herkese açık kimliklerden üretilir; gerçek aygıtta hiç denenmedi |
| SanDisk USB depolama | İzin ver | Çalışır: onu engelleyen kural yoktur |
| TÜBİTAK / SIR II | İzin ver | Kimlikleri bilinmiyor; bilinmeyen aygıt sayılır |
| Bilinmeyen / diğer USB depolama | Reddet | **Yalnızca RustWard kararı — Windows engellemez** |
| Klavye, fare, yazıcı | Çalışmaya devam | Hiçbir zaman hedeflenmez |
| Dahili diskler | Çalışmaya devam | Her kuralın dışında tutulur |

Ayrıntı: [docs/DEVICE-POLICY.md](docs/DEVICE-POLICY.md),
[docs/WINDOWS-ENFORCEMENT.md](docs/WINDOWS-ENFORCEMENT.md).

## İlkeyi uygulamanın iki yolu

| Yol | Windows'u kim değiştirir | Varsayılan |
|---|---|---|
| Yönetici eliyle | Yönetici, RustWard'un hazırladığı denetim listesine göre `gpedit.msc` içinde uygular; RustWard sonra doğrular | Evet |
| Otomatik uygulama | Yöneticinin komutuyla RustWard hizmeti | **1.1.1'de kilitli.** Güvenlik bulgusu S-7 açıkken açılamaz; bkz. [docs/SECURITY-REVIEW-V1.1.md](docs/SECURITY-REVIEW-V1.1.md) |

## Durumlar

| Durum | Anlamı |
|---|---|
| Simülasyon | RustWard karar verir; Windows'ta kural yoktur |
| Hazırlandı / Yönetici bekleniyor | Değişiklik hazır; henüz Windows'ta değil |
| Uygulandı | Windows'ta kural var; beklenen ilkeyle eşitliği henüz doğrulanmadı |
| Doğrulama bekliyor | İlke geri okundu ve eşit; reddedilen bir aygıt bağlı olmadığı için engel gözlenmedi |
| **Engel doğrulandı** | İlke eşit **ve** Windows şu anda bağlı bir aygıtı reddediyor |
| Doğrulama başarısız | Windows beklenenden farklı ya da reddedilmesi gereken aygıt kullanılabiliyor |
| Geri alma bekliyor / Geri alındı | Geri alma başladı / Windows kayıtlı önceki durumla eşit |
| Bilinmiyor | Windows ilkesi okunamadı |

Yalnızca "Engel doğrulandı" yeşil gösterilir. Hizmetin bağlı olması,
kaydedilmiş bir politika ya da geçmişteki bir engel bu durumu üretmez.

## Kurulum

1. `RustWard-v1.1.1-x64-Setup.msi` dosyasının SHA-256 değerini
   `SHA256SUMS.txt` ile karşılaştırın.
2. MSI'yi yönetici olarak çalıştırın.
3. RustWard'u yönetici olarak başlatın ve ilk RustWard yönetici hesabını
   oluşturun.

EXE kurulum programı yoktur. Taşınabilir ZIP yalnızca inceleme ve çevrimdışı
taşıma içindir; hizmeti kuramaz. **Kaldırma işlemi uygulanmış Windows
ilkesini kaldırmaz; önce geri alın.** Ayrıntı:
[docs/INSTALLATION.md](docs/INSTALLATION.md).

## Geri alma (özet)

1. (1.1.1'de kullanılamaz: otomatik uygulama kilitlidir.)
2. Geçerli yol: `gpedit.msc` → Bilgisayar Yapılandırması → Yönetim
   Şablonları → Sistem → Aygıt Yükleme → Aygıt Yükleme Kısıtlamaları →
   RustWard kayıtlarını kaldırın ya da ilkeyi "Yapılandırılmadı" yapın →
   `gpupdate /target:computer /force` → aygıtı yeniden takın → RustWard'da
   **Geri almayı doğrula**.
3. Sanal makinede: testten önce alınan anlık görüntüye dönün.

Tam belge: [docs/ROLLBACK-GUIDE.md](docs/ROLLBACK-GUIDE.md).

## Derleme ve test

```cmd
BUILD-RUSTWARD.cmd
```

```sh
scripts/verify-all.sh
```

Sonuçlar (geçti / başarısız / atlandı / engellendi ayrımıyla):
[docs/TEST-RESULTS-V1.1.md](docs/TEST-RESULTS-V1.1.md).

## Belgeler

Belgeler İngilizcedir; bu dosya Türkçe özettir. Uygulama arayüzü Türkçe ve
İngilizce olarak tamdır.

| Belge | İçerik |
|---|---|
| [INSTALLATION](docs/INSTALLATION.md) | Kurulum, yükseltme, kaldırma |
| [ADMINISTRATOR-GUIDE](docs/ADMINISTRATOR-GUIDE.md) | Ekranlar, durumlar, iş akışları, denetim |
| [DEVICE-POLICY](docs/DEVICE-POLICY.md) | Politika, kimlik ve sınırları |
| [WINDOWS-ENFORCEMENT](docs/WINDOWS-ENFORCEMENT.md) | Windows mekanizması ve neyin kanıt sayıldığı |
| [ROLLBACK-GUIDE](docs/ROLLBACK-GUIDE.md) | Geri alma yolları |
| [SECURITY-REVIEW-V1.1](docs/SECURITY-REVIEW-V1.1.md) | Bulgular ve otomatik uygulama kararı |
| [KNOWN-LIMITATIONS](docs/KNOWN-LIMITATIONS.md) | Çalışmayan ya da doğrulanmamış konular |
| [TEST-RESULTS-V1.1](docs/TEST-RESULTS-V1.1.md) | Test kanıtları |
| [V1.1-COMPLETION-REPORT](docs/V1.1-COMPLETION-REPORT.md) | Yapılanlar ve kalanlar |

## Sürümler

| Etiket | Durum |
|---|---|
| `v1.0.0` | İlk sürüm. Değiştirilmedi, geri dönülebilir. |
| `v1.1.0` | Oturum, denetim ve bildirim özellikleri. Güvenlik incelemesindeki kusurları içerir. |
| 1.1.1 | Bu dal. Sürüm denetim listesi tamamlanmadan etiketlenmez. |
