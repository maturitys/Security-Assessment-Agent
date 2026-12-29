# Security Assessment Agent v5.1

Windows tabanlı, yalnızca yetkilendirilmiş hedefler için güvenlik değerlendirme aracı. Nmap, Nuclei ve Docker üzerinden OWASP ZAP kullanır. Türkçe PDF/HTML/CSV/JSON raporları oluşturur.

## 1. Gereksinimler ve kurulum (Windows)

### Python
- Resmi indirme: https://www.python.org/downloads/windows/
- Python 3 kurulumu sırasında Python/py komutlarının erişilebilir olduğundan emin olun. Yeni terminal açın.
- PowerShell: `py --version` veya `python --version`
- `py` bulunamazsa önce `python` komutunu deneyin. İkisi de yoksa Python'u kurup terminali yeniden açın.

### Python paketleri
Bu komutları **ZIP içeriğinin çıkarıldığı klasörde** PowerShell açarak, sırayla deneyin:

**Normal:**
`py -3 -m pip install -r requirements.txt`

**py bulunamadıysa:**
`python -m pip install -r requirements.txt`

**pip bulunamadıysa (py çalışıyorsa):**
`py -3 -m ensurepip --upgrade`
`py -3 -m pip install -r requirements.txt`

**pip bulunamadıysa (python çalışıyorsa):**
`python -m ensurepip --upgrade`
`python -m pip install -r requirements.txt`

**Paket yükleme izin hatasında:**
`py -3 -m pip install --user -r requirements.txt`

**Sanal ortam tercih edilirse (proje klasöründe):**
`py -3 -m venv .venv`
`.\.venv\Scripts\python.exe -m pip install -r requirements.txt`
`.\.venv\Scripts\python.exe Security_Agent_v5_1.py`

Kontrol: `py -3 -m pip show reportlab`
`tkinter` Python standart kütüphanesiyle gelir; `python -m tkinter` ile kontrol edebilirsiniz. PDF için Windows Arial/Segoe UI fontları gerekir.

### Nmap (TCP port/servis taraması)
1. https://nmap.org/download.html#windows adresinden Windows kurulumunu indirin.
2. Kurulumdan sonra `nmap --version` çalıştırın. PATH'te yoksa uygulama `C:\Program Files (x86)\Nmap\nmap.exe` ve `C:\Program Files\Nmap\nmap.exe` yollarını da kontrol eder.

### Nuclei (şablon tabanlı kontroller)
1. https://github.com/projectdiscovery/nuclei/releases adresinden Windows için uygun `nuclei.exe` ikilisini indirin.
2. `C:\Tools\Nuclei\nuclei.exe` yoluna yerleştirin veya PATH'e ekleyin.
3. Kontrol: `C:\Tools\Nuclei\nuclei.exe -version`
4. Şablonlar için: `C:\Tools\Nuclei\nuclei.exe -update-templates`
5. Nuclei Safe modunda çalıştırılmaz; Deep veya izinli Active profilde kullanılır.

### Docker ve OWASP ZAP
1. https://docs.docker.com/desktop/setup/install/windows-install/ adresinden Docker Desktop'ı kurun. WSL 2 ve sanallaştırma gereksinimlerini kontrol edin.
2. Docker Desktop'ı başlatın ve Linux container modunu kullanın.
3. `docker version` ve `docker info` komutlarıyla Engine bağlantısını doğrulayın.
4. ZAP imajını indirin: `docker pull ghcr.io/zaproxy/zaproxy:stable`
5. İmajı kontrol edin: `docker image inspect ghcr.io/zaproxy/zaproxy:stable`
6. Docker imajı indirilmiş olsa bile taramanın başarılı olacağı garanti değildir. Docker ağ erişimi ve klasör yazma izinlerini kontrol edin.

**Not:** Docker Desktop'ın kurumsal kullanımında lisans koşulları geçerli olabilir. Windows Server üzerinde Docker Desktop desteklenmez; uygun Docker Engine/Linux host çözümü değerlendirin.

## 2. Başlatma
- Dosyaları aynı klasöre çıkarın; `BASLAT.bat` dosyasına çift tıklayın.
- `BASLAT.bat` açılmazsa PowerShell'de `py -3 Security_Agent_v5_1.py` veya `python Security_Agent_v5_1.py` deneyin.
- Proje adı ve HTTP/HTTPS hedef URL girin. Araçları Kontrol Et düğmesine basın.
- Safe: düşük etkili web/Nmap/ZAP pasif; Deep: ek Nuclei; Active: yalnızca yazılı izinli staging/test ortamında.
- Çıktılar `Projects/<proje>/Taramalar/<tarih>/` klasöründedir.

## 3. Sorun giderme
- `No module named reportlab`: yukarıdaki pip komutlarını uygulamanın çalıştığı aynı Python ile tekrar çalıştırın.
- `py is not recognized`: `python` deneyin veya Python kurulumunu düzeltin.
- `pip is not recognized`: `pip` yerine `python -m pip` kullanın; gerekirse `ensurepip`.
- `Docker bulunamadı`: Docker Desktop'ı kurun/başlatın; `docker info` kontrol edin.
- `ZAP zaman aşımı`: `zap_calisma.log` ve konteyner bağlantılarını inceleyin; otomatik olarak güvenlik bulgusu saymayın.
- `Nmap/Nuclei bulunamadı`: yukarıdaki kurulum yollarını ve `Araçları Kontrol Et` ekranını kontrol edin.
- `Permission denied`: yönetici yetkisi yerine önce kullanıcıya yazılabilir klasör ve `--user` pip kurulumunu deneyin.

## 4. Güvenlik ve sınırlamalar
- Sadece yetkili hedeflerde tarama yapın. Active testler üretim sistemlerinde çalıştırılmamalıdır.
- Açık port zafiyet değildir; bulgular manuel doğrulama gerektirir.
- API keşfi sınırlıdır; tüm zafiyetleri bulma garantisi yoktur.
- `Projects/`, gerçek raporlar, token, parola ve müşteri bilgileri GitHub'a yüklenmemelidir.
- Windows üzerinde gerçek tarama ve ZAP entegrasyonu bu yayın hazırlığında uçtan uca doğrulanmamıştır.

## 5. Resmi kaynaklar
- Python Windows: https://docs.python.org/3/using/windows.html
- pip kurulumu: https://pip.pypa.io/en/stable/installation/
- Nmap: https://nmap.org/download.html
- Nuclei: https://docs.projectdiscovery.io/opensource/nuclei/install
- Docker Desktop: https://docs.docker.com/desktop/setup/install/windows-install/
- ZAP Docker: https://www.zaproxy.org/docs/docker/about/

## English summary
Windows security assessment application integrating Nmap, Nuclei and OWASP ZAP. For setup, install Python 3 and ReportLab (`py -3 -m pip install -r requirements.txt`), then install Nmap, Nuclei and Docker Desktop as described above. Run `BASLAT.bat`. Use only on authorized targets.
