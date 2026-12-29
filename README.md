# Security Assessment Agent v5.1

Windows üzerinde **yalnızca yetkili hedeflerde** güvenlik değerlendirmesi yapmak için Python/Tkinter masaüstü uygulaması.

## Özellikler
- Nmap TCP port/servis keşfi, Nuclei şablon kontrolleri, Docker ile OWASP ZAP pasif/aktif tarama
- Black Box, Gray Box, White Box ve birleşik mod seçimi (bazı modlar ek veri gerektirir)
- Safe, Deep ve yalnızca onaylı test/staging ortamlarında Active seviyesi
- Canlı durum, aşama bazlı yaklaşık ilerleme, süre sayacı ve durdurma
- Türkçe PDF, HTML, CSV ve JSON raporları; geçmiş bulgu karşılaştırması
- IIS için ayrı salt okunur PowerShell denetim betiği

## Gereksinimler
- Windows 10/11 veya Windows Server, Python 3 ve `py` launcher
- `pip install -r requirements.txt`
- İlgili taramalar için ayrıca Nmap, Nuclei ve Docker Desktop/Engine (ZAP imajı: `ghcr.io/zaproxy/zaproxy:stable`)
- Türkçe PDF için Windows Arial veya Segoe UI fontları

## Başlatma
1. Dosyaları aynı klasöre çıkarın.
2. `py -3 -m pip install -r requirements.txt` çalıştırın.
3. `BASLAT.bat` dosyasına çift tıklayın.
4. Hedef URL, test profili ve araçları seçin. Yalnızca izinli hedeflerde çalıştırın.

Çıktılar uygulamanın oluşturduğu `Projects/<proje>/Taramalar/<tarih>/` klasörüne kaydedilir. `Projects/` GitHub'a eklenmemelidir.

## Sınırlar
- Açık port tek başına güvenlik açığı değildir. Ön bulgular manuel doğrulama gerektirir.
- Geçmiş taramada görünmeyen bulgu otomatik olarak giderildi sayılmaz.
- Tüm API'lerin veya tüm zafiyetlerin keşfi garanti edilmez. UDP/SfB medya portları varsayılan kapsamda değildir.
- Windows üzerinde uçtan uca Nmap/Nuclei/ZAP testi bu yayın hazırlığında yapılmadı.
- Active tarama üretim sistemlerinde kullanılmamalıdır.

## Güvenli yayın
Gerçek hedef adresleri, kurumsal proje kayıtları, tarama çıktıları, parolalar, tokenlar veya müşteri verilerini yayımlamayın.

## License
Lisans henüz seçilmedi. Kodun yeniden kullanımı için uygun lisans ayrıca belirlenmelidir.
