# V51_VISUAL
# RAPOR_V50_DESIGN
# -*- coding: utf-8 -*-
"""Security Assessment Agent v5.1 - Windows, project based authorized assessments."""
import os,sys,re,json,csv,time,ssl,socket,shutil,subprocess,threading,queue,traceback,datetime,urllib.request,urllib.parse,urllib.error,html,uuid
from pathlib import Path
from collections import Counter
import tkinter as tk
from tkinter import ttk,messagebox,filedialog
ROOT=Path(__file__).resolve().parent
PROJECTS=ROOT/'Projects'
IMAGE='ghcr.io/zaproxy/zaproxy:stable'
LEVELS=['Safe','Deep','Active (Staging)']
SEVERITIES=['Kritik','Yüksek','Orta','Düşük','Bilgi']
# Explicitly scoped TCP profiles; Skype for Business media UDP ranges are intentionally not scanned by default.
PORT_GROUPS={
 'Web/IIS':[80,443,8080,8443,8000,8008,8888,9000,9443],
 'Windows/AD/RDP':[53,88,135,137,139,389,445,464,636,3268,3269,3389,5985,5986,9389],
 'Exchange':[25,110,143,443,465,587,993,995,2525,444],
 'Skype for Business':[5060,5061,5062,5063,4443,3478,8057,8058],
 'Database/Other':[21,22,23,69,111,161,389,636,1433,1434,1521,2049,2375,2376,3306,5432,5672,6379,8081,9200,9300,11211,27017]
}
PORT_PROFILES=['Kurumsal (IIS + Windows + Exchange + SfB)','Quick (Web)','Standard (Nmap Top 1000)','Deep (TCP 1-65535)','Custom']
def port_selection(profile,custom=''):
    if profile==PORT_PROFILES[0]:return sorted(set(sum(PORT_GROUPS.values(),[])))
    if profile==PORT_PROFILES[1]:return PORT_GROUPS['Web/IIS']
    if profile==PORT_PROFILES[2]:return None
    if profile==PORT_PROFILES[3]:return 'all'
    if profile==PORT_PROFILES[4]:
        result=set()
        for token in custom.split(','):
            token=token.strip()
            if not token:continue
            if '-' in token:
                a,b=token.split('-',1)
                if not a.isdecimal() or not b.isdecimal():raise ValueError('Geçersiz port aralığı: '+token)
                a,b=int(a),int(b)
                if a<1 or b>65535 or b<a:raise ValueError('Port aralığı 1-65535 olmalı')
                if b-a>2048:raise ValueError('Custom aralık en fazla 2049 port olabilir; Deep profilini seçin')
                result.update(range(a,b+1))
            elif token.isdecimal() and 1<=int(token)<=65535:result.add(int(token))
            else:raise ValueError('Geçersiz port: '+token)
        if not result:raise ValueError('Custom için port girin')
        return sorted(result)
    raise ValueError('Bilinmeyen port profili')

REFS={'HSTS':'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security','CSP':'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP','TLS':'https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings','CORS':'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS','IIS':'https://learn.microsoft.com/en-us/iis/manage/configuring-security/','ZAP':'https://www.zaproxy.org/docs/','API':'https://owasp.org/API-Security/'}
class Stopped(Exception):pass
class TimedOut(Exception):pass

def slug(s):return re.sub(r'[^A-Za-z0-9_-]','_',s.strip())[:70] or 'Proje'
def valid_url(u):
    try:
        x=urllib.parse.urlsplit(u.strip());return x.scheme in ('https','http') and bool(x.hostname) and not x.username and not x.password
    except Exception:return False

def tool(name):
    candidates=[shutil.which(name),shutil.which(name+'.exe')]
    if name=='nuclei':candidates += [r'C:\Tools\Nuclei\nuclei.exe',str(ROOT/'nuclei.exe'),str(Path.home()/'go/bin/nuclei.exe')]
    if name=='nmap':candidates += [r'C:\Program Files (x86)\Nmap\nmap.exe',r'C:\Program Files\Nmap\nmap.exe']
    if name=='docker':candidates += [r'C:\Program Files\Docker\Docker\resources\bin\docker.exe']
    return next((str(x) for x in candidates if x and Path(x).is_file()),None)

def finding(target,title,sev='Bilgi',evidence='',fix='',source='Web',state='Ön bulgu',reason='',risk='',link=''):
    return {'Hedef':target,'Bulgu':title,'Önem':sev,'Kanıt':str(evidence)[:2000],'Çözüm':fix,'Kaynak':source,'Durum':state,'Neden':reason,'Risk':risk,'Referans':link}

def classify(row):
    source=str(row.get('Kaynak','')).lower()
    title=str(row.get('Bulgu','')).lower()
    if source=='nmap' or 'port' in title:return 'Ağ ve servisler'
    if 'tls' in title or 'sertifika' in title:return 'TLS ve sertifikalar'
    if source=='iis' or 'windows' in title:return 'Sunucu yapılandırması'
    if 'api' in title or source=='gray':return 'API ve erişim'
    if source in ('nuclei','zap'):return 'Uygulama zafiyetleri'
    return 'Web güvenliği'

def identity(row):
    import hashlib
    # Stable across scans, independent of changing evidence and severity.
    target=str(row.get('Hedef','')).rstrip('/').lower()
    return hashlib.sha256((target+'|'+str(row.get('Kaynak','')).lower()+'|'+str(row.get('Bulgu','')).lower()).encode('utf-8')).hexdigest()[:20]

def compare_history(rows,folder,meta):
    previous=[]
    for f in sorted(folder.parent.glob('*/bulgular.json'),reverse=True):
        if f.parent==folder:continue
        try:
            old=json.loads(f.read_text(encoding='utf-8-sig'))
            if isinstance(old,list):previous=old;meta['previous_scan']=f.parent.name;break
        except (OSError,ValueError):continue
    oldmap={identity(r):r for r in previous if r.get('Durum')!='Test edilemedi'}
    current=set()
    for row in rows:
        row['Kategori']=classify(row)
        key=identity(row);current.add(key)
        row['Geçmiş Durum']='Test edilemedi' if row.get('Durum')=='Test edilemedi' else ('Devam ediyor' if key in oldmap else 'Yeni bulgu' if previous else 'İlk tarama')
    # Missing is not fixed unless coverage is explicitly verified; preserve for review.
    for key,old in oldmap.items():
        if key not in current:
            r=dict(old);r['Kategori']=classify(r);r['Geçmiş Durum']='Yeniden doğrulama gerekli';r['Durum']='Önceki bulgu - bu taramada doğrulanmadı'
            rows.append(r)
    meta['comparison']={x:sum(r.get('Geçmiş Durum')==x for r in rows) for x in ['Devam ediyor','Yeni bulgu','Yeniden doğrulama gerekli','Test edilemedi','İlk tarama']}
    return rows

def pdf_report(rows,folder,meta):
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Table,TableStyle,Spacer,KeepTogether,HRFlowable
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from xml.sax.saxutils import escape
    fonts=[(r'C:\Windows\Fonts\arial.ttf',r'C:\Windows\Fonts\arialbd.ttf'),(r'C:\Windows\Fonts\segoeui.ttf',r'C:\Windows\Fonts\segoeuib.ttf'),('/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf','/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf')]
    a,b=next(((a,b) for a,b in fonts if Path(a).is_file() and Path(b).is_file()),(None,None))
    if not a:raise RuntimeError('Türkçe karakter destekli font bulunamadı')
    pdfmetrics.registerFont(TTFont('BodyTR',a));pdfmetrics.registerFont(TTFont('BoldTR',b))
    navy=colors.HexColor('#17304F');blue=colors.HexColor('#1768A4')
    styles={n:ParagraphStyle(n,fontName='BoldTR' if n in ('title','head','label') else 'BodyTR',fontSize=size,leading=lead,textColor=navy if n in ('title','head') else blue if n=='label' else colors.HexColor('#33475B'),spaceAfter=6,splitLongWords=True) for n,size,lead in [('title',21,28),('head',13,18),('label',8.4,11.5),('body',9,12.3),('small',8,10.8)]}
    def P(v,style='body'):return Paragraph(escape(str(v if v is not None else '')).replace('\n','<br/>'),styles[style])
    width=A4[0]-90
    doc=SimpleDocTemplate(str(folder/'rapor.pdf'),pagesize=A4,leftMargin=45,rightMargin=45,topMargin=55,bottomMargin=50)
    story=[P('KURUMSAL GÜVENLİK DEĞERLENDİRMESİ','title'),P('Proje: '+meta['project']+' | '+meta['status']+' | '+meta['started'],'small'),Spacer(1,12),HRFlowable(width='100%',thickness=3,color=blue),Spacer(1,16),P('Yönetici özeti','head')]
    counts=Counter(x.get('Önem','Bilgi') for x in rows)
    colors_sev={'Kritik':'#B42338','Yüksek':'#B84B2D','Orta':'#A16A13','Düşük':'#287B61','Bilgi':'#376E9E'}
    cols=[]
    for sev in SEVERITIES:
        cell=Table([[P(counts[sev],'head')],[P(sev,'small')]],colWidths=[width/5-5],cornerRadii=[7,7,7,7]);cell.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),colors.HexColor({'Kritik':'#FAD7DC','Yüksek':'#FDE4E4','Orta':'#FFF0D5','Düşük':'#E0F4E9','Bilgi':'#E5F0FA'}.get(sev,'#EEF4F9'))),('ALIGN',(0,0),(-1,-1),'CENTER'),('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5)]));cols.append(cell)
    summary=Table([cols],colWidths=[width/5]*5,cornerRadii=[8,8,8,8]);summary.setStyle(TableStyle([('VALIGN',(0,0),(-1,-1),'MIDDLE'),('LEFTPADDING',(0,0),(-1,-1),1),('RIGHTPADDING',(0,0),(-1,-1),1)]));story += [summary,Spacer(1,13),P('ZAP durumu: '+meta.get('zap','Çalıştırılmadı'),'body'),P('Ön bulgular manuel doğrulama gerektirir. Test edilemeyen alanlar güvenli kabul edilmez.','small'),Spacer(1,15),P('Bulgu detayları','head')]
    story.append(Spacer(1,12))
    story.append(Paragraph('<a name="report_top"/>',styles['small']))
    story.append(P('Bulgular dizini - tıklayarak ayrıntıya gidin','head'))
    for i,r in enumerate(rows,1):
        label=f"{i:02d}  [{r.get('Önem','Bilgi')}]  {r.get('Bulgu','')}  |  {r.get('Geçmiş Durum','')}"
        shade={'Kritik':'#FAD7DC','Yüksek':'#FDE4E4','Orta':'#FFF0D5','Düşük':'#E0F4E9','Bilgi':'#E5F0FA'}.get(r.get('Önem','Bilgi'),'#E5F0FA')
        ink={'Kritik':'#9C1529','Yüksek':'#B42338','Orta':'#955600','Düşük':'#166044','Bilgi':'#155C8A'}.get(r.get('Önem','Bilgi'),'#155C8A')
        entry=Table([[Paragraph('<link href="#finding_'+str(i)+'" color="'+ink+'">'+escape(label)+'</link>',styles['small'])]],colWidths=[width],cornerRadii=[5,5,5,5])
        entry.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),colors.HexColor(shade)),('LEFTPADDING',(0,0),(-1,-1),10),('RIGHTPADDING',(0,0),(-1,-1),8),('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5)]))
        story.append(entry)
        story.append(Spacer(1,3))
    story.append(Spacer(1,14))
    story.append(P('Kapsam ve geçmiş karşılaştırması','head'))
    story.append(P('Kategoriler: '+', '.join(sorted(set(r.get('Kategori',classify(r)) for r in rows))),'small'))
    story.append(P('Önceki tarama: '+str(meta.get('previous_scan','Yok'))+' | '+', '.join(k+': '+str(v) for k,v in meta.get('comparison',{}).items()),'small'))
    story.append(P('Not: Önceki bulgunun yeni taramada görünmemesi, kapatıldığını kanıtlamaz. Kapsam ve test başarısı doğrulanmalıdır.','small'))
    for i,r in enumerate(rows,1):
        sev=r.get('Önem','Bilgi');color=colors.HexColor(colors_sev.get(sev,'#376E9E'))
        hdr=Table([[P(str(i)+'. '+r.get('Bulgu',''),'label'),Paragraph('<font color="'+('#B42338' if sev in ('Kritik','Yüksek') else colors_sev.get(sev,'#376E9E'))+'"><b>'+escape(sev)+'</b></font>',styles['label'])]],colWidths=[width-90,90]);hdr.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),colors.HexColor('#FDE8E9' if sev in ('Kritik','Yüksek') else '#EAF1F8')),('LINEBEFORE',(0,0),(0,0),5,color),('TOPPADDING',(0,0),(-1,-1),11),('BOTTOMPADDING',(0,0),(-1,-1),11)]))
        # Keep the colored header and its first detail row together. Use one
        # continuous table for all fields to avoid seams and broken backgrounds.
        detail=[]
        for label,key in [('Hedef','Hedef'),('Durum','Durum'),('Neden','Neden'),('Olası risk','Risk'),('Kanıt','Kanıt'),('Düzeltme','Çözüm'),('Kaynak','Kaynak')]:
            detail.append([P(label,'label'),P(r.get(key,''))])
        if r.get('Referans'):
            ref=str(r['Referans'])
            if ref.startswith(('https://','http://')):
                safe=escape(ref,{'"':'&quot;'})
                detail.append([P('Bağlantı','label'),Paragraph('<link href="'+safe+'" color="#1768A4">'+escape(ref)+'</link>',styles['small'])])
        tab=Table(detail,colWidths=[105,width-105],hAlign='LEFT',splitByRow=1)
        tab.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),colors.HexColor('#F7F9FC')),
            ('VALIGN',(0,0),(-1,-1),'TOP'),('LEFTPADDING',(0,0),(-1,-1),12),
            ('RIGHTPADDING',(0,0),(-1,-1),12),('TOPPADDING',(0,0),(-1,-1),5),
            ('BOTTOMPADDING',(0,0),(-1,-1),5),('LINEBELOW',(0,-1),(-1,-1),.5,colors.HexColor('#DCE5EE'))]))
        # A single enclosing table aligns the accent bar and body perfectly.
        card=Table([[hdr],[tab]],colWidths=[width],hAlign='LEFT',cornerRadii=[9,9,9,9])
        card.setStyle(TableStyle([('LEFTPADDING',(0,0),(-1,-1),0),('RIGHTPADDING',(0,0),(-1,-1),0),
            ('TOPPADDING',(0,0),(-1,-1),0),('BOTTOMPADDING',(0,0),(-1,-1),0)]))
        story.append(Spacer(1,7))
        story.append(Paragraph('<a name="finding_'+str(i)+'"/>',styles['small']))
        story.append(P('Sınıf: '+r.get('Kategori',classify(r))+' | Geçmiş: '+r.get('Geçmiş Durum','İlk tarama'),'small'))
        story.append(Paragraph('<link href="#report_top" color="#1768A4">&#8593; Başa dön / Bulgu dizini</link>',styles['small']))
        story.append(card)
    def footer(c,d):
        c.saveState();c.setFont('BodyTR',8);c.setFillColor(navy);c.line(45,40,A4[0]-45,40);c.drawString(45,26,'IIS Security Agent | Yetkili güvenlik değerlendirmesi');c.drawRightString(A4[0]-45,26,'Sayfa '+str(d.page));c.restoreState()
    doc.build(story,onFirstPage=footer,onLaterPages=footer)

def write_reports(rows,folder,meta):
    folder.mkdir(parents=True,exist_ok=True)
    (folder/'bulgular.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
    (folder/'tarama_durumu.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
    keys=['Hedef','Bulgu','Önem','Kategori','Geçmiş Durum','Kanıt','Çözüm','Kaynak','Durum','Neden','Risk','Referans']
    with (folder/'bulgular.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=keys,delimiter=';');w.writeheader();w.writerows(rows)
    css='body{font:15px Segoe UI,Arial;background:#edf3f8;color:#22384b;max-width:980px;margin:30px auto;padding:12px}article{background:white;border-left:5px solid #236ca3;padding:20px;margin:16px 0;border-radius:8px;box-shadow:0 2px 8px #ddd}p{overflow-wrap:anywhere}h1{color:#183b5a}'
    cards=[]
    for r in rows:cards.append('<article><h2>'+html.escape(r['Bulgu'])+' | '+html.escape(r['Önem'])+'</h2>'+''.join('<p><b>'+html.escape(k)+':</b> '+html.escape(str(v))+'</p>' for k,v in r.items())+'</article>')
    (folder/'rapor.html').write_text('<!doctype html><html lang="tr"><meta charset="utf-8"><style>'+css+'</style><h1>IIS Güvenlik Değerlendirmesi</h1><p>'+html.escape(meta['status'])+'</p>'+''.join(cards)+'</html>',encoding='utf-8')
    pdf_report(rows,folder,meta)

class App:
    def __init__(self,root):
        self.root=root;self.root.title('Security Assessment Agent v5.1 | ZAP süre ve hata yönetimi');root.geometry('1050x820');root.minsize(750,630)
        self.events=queue.Queue();self.stop_event=threading.Event();self.running=False;self.proc=None;self.container=None;self.started=0;self.zap_started=0;self.zap_limit=0;self.rows=[];self.folder=None;self.zap_status='Çalıştırılmadı';self.done_steps=0;self.total_steps=1;self.progress_percent=0
        PROJECTS.mkdir(parents=True,exist_ok=True)
        box=ttk.Frame(root,padding=12);box.pack(fill='both',expand=True)
        ttk.Label(box,text='Security Assessment Agent v5.1 | Proje Bazlı Tarama',font=('Segoe UI',16,'bold')).pack(anchor='w')
        line=ttk.Frame(box);line.pack(fill='x',pady=6);ttk.Label(line,text='Proje adı:').pack(side='left');self.project=tk.StringVar(value='Yeni-Proje');ttk.Entry(line,textvariable=self.project).pack(side='left',fill='x',expand=True,padx=6);ttk.Button(line,text='Yeni Proje',command=self.new_project).pack(side='left',padx=4);ttk.Button(line,text='Proje Aç',command=self.open_project).pack(side='left')
        ttk.Label(box,text='Hedef URL (satır başına bir)').pack(anchor='w');self.urls=tk.Text(box,height=4);self.urls.pack(fill='x')
        line=ttk.Frame(box);line.pack(fill='x',pady=6)
        self.mode=tk.StringVar(value='Black Box');self.level=tk.StringVar(value='Safe')
        ttk.Label(line,text='Test türü').pack(side='left');self.modes=ttk.Combobox(line,textvariable=self.mode,values=['Black Box','Gray Box','White Box','Birleşik'],width=15,state='readonly');self.modes.pack(side='left',padx=5)
        ttk.Label(line,text='Seviye').pack(side='left');self.levels=ttk.Combobox(line,textvariable=self.level,values=LEVELS,width=19,state='readonly');self.levels.pack(side='left',padx=5)
        self.use_nuc=tk.BooleanVar(value=True);self.use_nmap=tk.BooleanVar(value=True);self.use_zap=tk.BooleanVar(value=True)
        for text,var in [('Nuclei',self.use_nuc),('Nmap',self.use_nmap),('ZAP',self.use_zap)]:ttk.Checkbutton(line,text=text,variable=var).pack(side='left',padx=6)
        line=ttk.Frame(box);line.pack(fill='x',pady=5)
        ttk.Label(line,text='Nmap port profili:').pack(side='left')
        self.port_profile=tk.StringVar(value=PORT_PROFILES[0])
        ttk.Combobox(line,textvariable=self.port_profile,values=PORT_PROFILES,state='readonly',width=42).pack(side='left',padx=5)
        ttk.Label(line,text='Custom portlar:').pack(side='left')
        self.custom_ports=tk.StringVar()
        ttk.Entry(line,textvariable=self.custom_ports,width=25).pack(side='left',padx=5)
        line=ttk.Frame(box);line.pack(fill='x',pady=5);ttk.Label(line,text='ZAP süre limiti (dakika):').pack(side='left');self.timeout=tk.IntVar(value=15);ttk.Spinbox(line,from_=5,to=120,textvariable=self.timeout,width=6).pack(side='left',padx=6)
        ttk.Label(line,text='Safe: 10 | Deep: 15 | Active: 30 önerilir').pack(side='left',padx=8)
        self.help=tk.StringVar();ttk.Label(box,textvariable=self.help,wraplength=1000,foreground='#245f91').pack(anchor='w',pady=4)
        line=ttk.Frame(box);line.pack(fill='x',pady=5);ttk.Label(line,text='HTTP Basic kullanıcı adı (isteğe bağlı)').pack(side='left');self.user=tk.StringVar();ttk.Entry(line,textvariable=self.user,width=20).pack(side='left',padx=5);ttk.Label(line,text='Şifre').pack(side='left');self.password=tk.StringVar();ttk.Entry(line,textvariable=self.password,show='*',width=20).pack(side='left',padx=5)
        line=ttk.Frame(box);line.pack(fill='x',pady=5);ttk.Label(line,text='White Box IIS JSON (isteğe bağlı)').pack(side='left');self.iis=tk.StringVar();ttk.Entry(line,textvariable=self.iis).pack(side='left',fill='x',expand=True,padx=5);ttk.Button(line,text='Seç',command=lambda:self.iis.set(filedialog.askopenfilename(filetypes=[('JSON','*.json')]))).pack(side='left')
        self.auth=tk.BooleanVar(value=False);self.staging=tk.BooleanVar(value=False)
        ttk.Checkbutton(box,text='Bu hedeflerde güvenlik testi yapmaya yetkim var.',variable=self.auth).pack(anchor='w')
        ttk.Checkbutton(box,text='Active tarama yalnızca izinli staging/test ortamında yapılacak.',variable=self.staging).pack(anchor='w')
        line=ttk.Frame(box);line.pack(fill='x',pady=8);ttk.Button(line,text='Kaydet',command=self.save_project).pack(side='left');ttk.Button(line,text='Araçları Kontrol Et',command=self.check_tools).pack(side='left',padx=5)
        self.startbtn=ttk.Button(line,text='Taramayı Başlat + Raporla',command=self.start);self.startbtn.pack(side='left',padx=5)
        self.stopbtn=ttk.Button(line,text='■ Taramayı Durdur',command=self.stop,state='disabled');self.stopbtn.pack(side='left',padx=5)
        self.status=tk.StringVar(value='Hazır');self.timer=tk.StringVar(value='Toplam: 00:00:00');self.ztimer=tk.StringVar(value='ZAP: çalışmıyor')
        ttk.Label(box,textvariable=self.status,font=('Segoe UI',11,'bold')).pack(anchor='w')
        line=ttk.Frame(box);line.pack(fill='x');ttk.Label(line,textvariable=self.timer).pack(side='left');ttk.Label(line,textvariable=self.ztimer).pack(side='left',padx=25)
        self.progress_text=tk.StringVar(value='İlerleme: %0 | 0/0 aşama')
        ttk.Label(box,textvariable=self.progress_text,foreground='#1768A4').pack(anchor='w',pady=(6,1))
        self.progress=ttk.Progressbar(box,mode='determinate',maximum=100,value=0);self.progress.pack(fill='x',pady=6)
        self.log=tk.Text(box,height=14,wrap='word');self.log.pack(fill='both',expand=True)
        self.levels.bind('<<ComboboxSelected>>',lambda e:self.update_help());self.modes.bind('<<ComboboxSelected>>',lambda e:self.update_help());self.update_help();root.after(250,self.pump)
    def update_help(self):
        mode=self.mode.get();lev=self.level.get()
        self.help.set(('Black Box: yalnız URL yeterli. Gray Box: erişilebilir API keşfi yapılır, kimlik bilgisi isteğe bağlı. White Box: IIS JSON olmadan iç yapılandırma denetlenemez. Birleşik: erişilebilir kontroller çalışır. ')+('Active: aktif ZAP testleri yalnızca staging/test ortamında çalıştırılmalı.' if lev.startswith('Active') else 'Safe/Deep: ZAP pasif; Deep ayrıca Nuclei çalıştırır.'))
        if not self.running:self.timeout.set(30 if lev.startswith('Active') else 15 if lev=='Deep' else 10)
    def logline(self,s):self.events.put(('log',s))
    def statusline(self,s):self.events.put(('status',s))
    def stage_done(self,label):
        self.events.put(('step',label))
    def pump(self):
        try:
            while True:
                kind,value=self.events.get_nowait()
                if kind=='log':self.log.insert('end',datetime.datetime.now().strftime('%H:%M:%S')+' | '+value+'\n');self.log.see('end')
                elif kind=='status':self.status.set(value)
                elif kind=='step':
                    self.done_steps=min(self.total_steps,self.done_steps+1)
                    self.progress_percent=int(self.done_steps*100/self.total_steps)
                    self.progress.configure(value=self.progress_percent)
                    self.progress_text.set(f'Aşama ilerlemesi: %{self.progress_percent} | {self.done_steps}/{self.total_steps} tamamlandı')
                    self.log.insert('end','✓ '+value+' tamamlandı\n');self.log.see('end')
                elif kind=='done':
                    self.running=False;self.startbtn.config(state='normal');self.stopbtn.config(state='disabled')
                    result,report_dir=value;self.status.set(result+' | '+report_dir);self.password.set('')
                    if os.name=='nt' and Path(report_dir).is_dir():
                        try:os.startfile(report_dir)
                        except OSError as exc:self.log.insert('end','Rapor klasörü açılamadı: '+str(exc)+'\n')
        except queue.Empty:pass
        if self.running:
            elapsed=int(time.monotonic()-self.started);self.timer.set('Toplam: '+self.fmt(elapsed))
            if self.zap_started:
                passed=int(time.monotonic()-self.zap_started);remain=max(0,self.zap_limit-passed)
                self.ztimer.set('ZAP: '+self.fmt(passed)+' / Limit: '+self.fmt(self.zap_limit)+' / Kalan: '+self.fmt(remain))
        if self.running:
            if not hasattr(self,'smooth_stage_at'):self.smooth_stage_at=time.monotonic();self.smooth_step=-1
            if self.smooth_step!=self.done_steps:
                self.smooth_step=self.done_steps;self.smooth_stage_at=time.monotonic()
            elapsed_stage=time.monotonic()-self.smooth_stage_at
            # Visual interpolation approaches the next milestone but never claims completion.
            fraction=0.85*(1-pow(2.718281828,-elapsed_stage/35.0))
            visual=min(99.0,100.0*(self.done_steps+fraction)/max(1,self.total_steps))
            self.progress.configure(value=max(float(self.progress['value']),visual))
            self.status.set(self.status.get().rstrip('.')+'.'*(1+int(time.monotonic()*2)%3))
        self.root.after(250,self.pump)
    @staticmethod
    def fmt(n):return f'{n//3600:02d}:{(n%3600)//60:02d}:{n%60:02d}'
    def check_tools(self):
        for name in ['nuclei','nmap','docker']:self.logline(name+': '+str(tool(name) or 'BULUNAMADI'))
    def project_path(self):return PROJECTS/slug(self.project.get().strip())
    def save_project(self):
        p=self.project_path();p.mkdir(parents=True,exist_ok=True)
        data={'name':self.project.get(),'urls':[u.strip() for u in self.urls.get('1.0','end').splitlines() if valid_url(u.strip())],'mode':self.mode.get(),'level':self.level.get(),'nuclei':self.use_nuc.get(),'nmap':self.use_nmap.get(),'zap':self.use_zap.get(),'zap_timeout_minutes':self.timeout.get(),'port_profile':self.port_profile.get(),'custom_ports':self.custom_ports.get()}
        (p/'proje.json').write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8');self.logline('Proje kaydedildi: '+str(p));return p
    def new_project(self):
        if self.running:
            messagebox.showwarning('Tarama','Tarama devam ederken proje değiştirilemez.');return
        self.project.set('Yeni-Proje')
        self.urls.delete('1.0','end')
        self.mode.set('Black Box');self.level.set('Safe')
        self.use_nuc.set(True);self.use_nmap.set(True);self.use_zap.set(True)
        self.user.set('');self.password.set('');self.iis.set('')
        self.auth.set(False);self.staging.set(False)
        self.port_profile.set(PORT_PROFILES[0]);self.custom_ports.set('')
        self.update_help()
        self.logline('Yeni proje formu hazır. Hedef URL girip Kaydet düğmesine basın.')
    def open_project(self):
        if self.running:
            messagebox.showwarning('Tarama','Tarama devam ederken proje değiştirilemez.');return
        f=filedialog.askopenfilename(initialdir=str(PROJECTS),filetypes=[('Proje JSON','*.json')])
        if not f:return
        try:
            d=json.loads(Path(f).read_text(encoding='utf-8-sig'))
            if not isinstance(d,dict):raise ValueError('Proje JSON nesnesi bekleniyor')
            # Old versions used targets, target_urls, url and sometimes saved the URL as project name.
            raw=d.get('urls') or d.get('targets') or d.get('target_urls') or d.get('hedefler') or d.get('hedef_url') or d.get('url') or []
            if isinstance(raw,str):raw=[x.strip() for x in raw.replace(',','\n').splitlines() if x.strip()]
            if not isinstance(raw,list):raw=[]
            urls=[]
            for entry in raw:
                if isinstance(entry,dict):entry=entry.get('url') or entry.get('target') or ''
                entry=str(entry).strip()
                if entry and '://' not in entry:entry='https://'+entry
                if valid_url(entry) and entry not in urls:urls.append(entry)
            name=str(d.get('name') or d.get('project_name') or d.get('project') or Path(f).parent.name)
            if not urls and valid_url(name):urls=[name]
            # A previously saved project may contain only its name, not its target URL.
            if not urls:
                guess=str(d.get('domain') or d.get('host') or '').strip()
                if guess and '://' not in guess:guess='https://'+guess
                if valid_url(guess):urls=[guess]
            self.project.set(name)
            self.urls.delete('1.0','end');self.urls.insert('1.0','\n'.join(urls))
            self.mode.set(d.get('mode',d.get('test_type','Black Box')))
            self.level.set(d.get('level',d.get('scan_level','Safe')))
            self.use_nuc.set(d.get('nuclei',d.get('nuc',True)))
            self.use_nmap.set(d.get('nmap',True));self.use_zap.set(d.get('zap',True))
            self.update_help()
            self.timeout.set(d.get('zap_timeout_minutes',d.get('timeout_minutes',self.timeout.get())))
            self.port_profile.set(d.get('port_profile',PORT_PROFILES[0]));self.custom_ports.set(d.get('custom_ports',''))
            self.user.set('');self.password.set('');self.auth.set(False);self.staging.set(False)
            self.logline('Proje açıldı: '+f+' | Hedef sayısı: '+str(len(urls)))
            if not urls:
                messagebox.showwarning('Hedef URL bulunamadı','Proje dosyasında geçerli hedef URL kayıtlı değil. Hedef URL alanına adresi bir kez girip Kaydet düğmesine basın.')
        except Exception as e:messagebox.showerror('Proje açma hatası',str(e))
    def start(self):
        if self.running:return
        if not self.auth.get():messagebox.showerror('Yetki','Yetkili test onayı gerekli.');return
        if self.level.get().startswith('Active') and not self.staging.get():messagebox.showerror('Staging','Active yalnız staging/test ortamında kullanılmalı.');return
        urls=[x.strip() for x in self.urls.get('1.0','end').splitlines() if x.strip()]
        if not urls or len(urls)>20 or not all(valid_url(x) for x in urls):messagebox.showerror('Hedef','1-20 geçerli HTTP(S) URL girin.');return
        try:minutes=int(self.timeout.get())
        except Exception:minutes=15
        if not 5<=minutes<=120:messagebox.showerror('Süre','ZAP süresi 5-120 dakika olmalı.');return
        try:port_selection(self.port_profile.get(),self.custom_ports.get())
        except ValueError as e:messagebox.showerror('Nmap portları',str(e));return
        config={'port_profile':self.port_profile.get(),'custom_ports':self.custom_ports.get(),'urls':urls,'mode':self.mode.get(),'level':self.level.get(),'nuclei':self.use_nuc.get(),'nmap':self.use_nmap.get(),'zap':self.use_zap.get(),'timeout':minutes*60,'user':self.user.get(),'password':self.password.get(),'iis':self.iis.get()}
        project=self.save_project();self.running=True;self.stop_event.clear();self.rows=[];self.started=time.monotonic();self.zap_started=0;self.zap_limit=minutes*60;self.zap_status='Çalıştırılmadı';self.startbtn.config(state='disabled');self.stopbtn.config(state='normal');self.done_steps=0
        self.total_steps=len(urls)*(1+int(config['nmap'])+int(config['nuclei'] and config['level']!='Safe')+int(config['zap']))+int(config['mode'] in ('White Box','Birleşik'))+1
        self.progress_percent=0;self.progress.configure(value=0);self.smooth_step=-1;self.smooth_stage_at=time.monotonic()
        self.progress_text.set(f'İlerleme: %0 | 0/{self.total_steps} aşama')
        self.status.set('Tarama başladı')
        threading.Thread(target=self.worker,args=(config,project),daemon=True).start()
    def stop(self):
        if not self.running:return
        self.stop_event.set();self.status.set('Durduruluyor...');self.logline('STOP istendi; mevcut işlem sonlandırılıyor.');self.stopbtn.config(state='disabled')
    def guard(self):
        if self.stop_event.is_set():raise Stopped()
    def execute(self,cmd,timeout,folder,label,container_name=None):
        self.guard();self.logline(label+' başladı');start=time.monotonic();proc=None
        logpath=folder/(label+'_calisma.log');logpath.parent.mkdir(parents=True,exist_ok=True)
        try:
            with logpath.open('w',encoding='utf-8') as log:
                proc=subprocess.Popen(cmd,stdout=log,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
                self.proc=proc;self.container=container_name
                while proc.poll() is None:
                    if self.stop_event.is_set():raise Stopped()
                    if time.monotonic()-start>=timeout:raise TimedOut(label+' zaman aşımı ('+str(timeout)+' sn)')
                    time.sleep(.25)
                return proc.returncode
        except (Stopped,TimedOut):
            if container_name:self.remove_container(container_name)
            if proc and proc.poll() is None:
                if os.name=='nt':subprocess.run(['taskkill','/PID',str(proc.pid),'/T','/F'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
                else:proc.kill()
            raise
        finally:
            self.proc=None;self.container=None
    def remove_container(self,name):
        docker=tool('docker')
        if docker:
            try:subprocess.run([docker,'rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
            except Exception:pass
    def http(self,url,headers=None):
        self.guard();req=urllib.request.Request(url,headers={'User-Agent':'IIS-Agent-Authorized/4.4',**(headers or {})})
        try:
            with urllib.request.urlopen(req,timeout=8) as r:return r.status,dict(r.headers),r.read(200000)
        except urllib.error.HTTPError as e:return e.code,dict(e.headers),b''
    def web(self,url,folder,c):
        self.statusline('HTTP başlıkları ve sınırlı API keşfi: '+url);rows=[]
        headers={}
        if c['user'] and c['password']:
            import base64
            headers['Authorization']='Basic '+base64.b64encode((c['user']+':'+c['password']).encode()).decode()
        try:
            status,h,body=self.http(url,headers)
            for header,sev,fix,ref in [('Strict-Transport-Security','Orta','HTTPS üzerinde HSTS başlığını etkinleştirin.',REFS['HSTS']),('Content-Security-Policy','Düşük','Uygun CSP politikası oluşturup test edin.',REFS['CSP']),('X-Content-Type-Options','Düşük','X-Content-Type-Options: nosniff ekleyin.',REFS['IIS'])]:
                if header not in h:rows.append(finding(url,header+' eksik',sev,'HTTP '+str(status)+' yanıtında yok',fix,'Web',reason='Yanıt güvenlik başlığı göndermiyor.',risk='Tarayıcı güvenlik davranışı zayıflayabilir.',link=ref))
            text=body.decode('utf-8','replace');origin=urllib.parse.urlsplit(url)
            paths=set(re.findall(r'["\'](\/api\/[A-Za-z0-9_/?&=.-]{2,120})["\']',text))
            for path in sorted(paths)[:20]:
                self.guard()
                target=urllib.parse.urljoin(url,path)
                if urllib.parse.urlsplit(target).netloc!=origin.netloc:continue
                try:
                    code,_,_=self.http(target,headers)
                    if code>=500:rows.append(finding(target,'API 5xx yanıtı','Bilgi','HTTP '+str(code),'Sunucu loglarını inceleyin.','API','Manuel inceleme',link=REFS['API']))
                except Exception:pass
            (folder/'api_kesif.json').write_text(json.dumps({'aday_api_yollari':sorted(paths)[:20]},ensure_ascii=False,indent=2),encoding='utf-8')
        except Stopped:raise
        except Exception as e:rows.append(finding(url,'Web kontrolü yapılamadı','Bilgi',str(e),'DNS, TLS, proxy ve erişim izinlerini kontrol edin.','Web','Test edilemedi'))
        return rows
    def nmap_scan(self,url,folder,profile,custom):
        e=tool('nmap');host=urllib.parse.urlsplit(url).hostname
        if not e:return [finding(url,'Nmap bulunamadı',state='Test edilemedi')]
        selected=port_selection(profile,custom)
        if selected is None:port_args=['--top-ports','1000'];scope='Top 1000 TCP'
        elif selected=='all':port_args=['-p','1-65535'];scope='65535 TCP'
        else:port_args=['-p',','.join(map(str,selected))];scope=str(len(selected))+' TCP'
        self.logline('Nmap profili: '+profile+' | kapsam: '+scope)
        (folder/'nmap_kapsam.json').write_text(json.dumps({'profile':profile,'scope':scope,'ports':selected},ensure_ascii=False,indent=2),encoding='utf-8')
        out=folder/'nmap.xml'
        # Conservative TCP connect scan; no UDP/OS scripts or aggressive service probes by default.
        args=[e,'-sT','-Pn','-n',*port_args,'-sV','--version-light','--max-retries','1','--host-timeout','600s','-oX',str(out),host]
        rc=self.execute(args,660,folder,'nmap')
        rows=[]
        if out.exists():
            import xml.etree.ElementTree as ET
            try:
                for port in ET.parse(out).findall('.//port'):
                    state=port.find('state')
                    if state is None:continue
                    portnum=port.get('portid');status=state.get('state')
                    if status=='open':
                        rows.append(finding(url,'Açık port '+portnum,'Bilgi','TCP açık ('+profile+')','İş gereksinimini ve firewall erişim kapsamını doğrulayın.','Nmap',reason='TCP bağlantısı kabul edildi.',risk='Dışarıdan erişilen servis saldırı yüzeyidir; açık port tek başına zafiyet değildir.',link=REFS['IIS']))
            except Exception as ex:self.logline('Nmap XML okunamadı: '+str(ex))
        if rc!=0 and not rows:rows.append(finding(url,'Nmap taraması tamamlanamadı','Bilgi','Exit: '+str(rc),'nmap_calisma.log dosyasını kontrol edin.','Nmap','Test edilemedi'))
        return rows
    def nuclei_scan(self,url,folder):
        e=tool('nuclei')
        if not e:return [finding(url,'Nuclei bulunamadı',state='Test edilemedi')]
        out=folder/'nuclei.jsonl';self.execute([e,'-u',url,'-jsonl','-o',str(out),'-silent','-rate-limit','2','-concurrency','1','-timeout','7','-retries','0','-etags','dos,fuzz,bruteforce'],420,folder,'nuclei')
        rows=[]
        if out.exists():
            for line in out.read_text(encoding='utf-8',errors='replace').splitlines():
                try:
                    x=json.loads(line);info=x.get('info',{});sev={'critical':'Kritik','high':'Yüksek','medium':'Orta','low':'Düşük'}.get(info.get('severity','').lower(),'Bilgi')
                    rows.append(finding(url,'Nuclei: '+info.get('name','Bulgu'),sev,x.get('matched-at',''),info.get('remediation','Kanıtı doğrulayın; güncelleme uygulayın.'),'Nuclei',link='https://docs.projectdiscovery.io/opensource/nuclei/overview'))
                except Exception:pass
        return rows
    def zap_scan(self,url,folder,active,seconds):
        docker=tool('docker')
        if not docker:return [finding(url,'Docker bulunamadı',state='Test edilemedi',source='ZAP')]
        name='iisagent-zap-'+uuid.uuid4().hex[:12]
        out=folder/'zap_report.json';work=folder.resolve();self.zap_started=time.monotonic();self.zap_limit=seconds
        self.statusline('ZAP '+('Active' if active else 'Passive')+' başladı');self.zap_status='Çalışıyor';self.logline('ZAP konteyneri: '+name+' | süre limiti: '+str(seconds//60)+' dk')
        # Docker Desktop Windows host bind mount; output is written directly to project target folder.
        command=[docker,'run','--rm','--name',name,'-v',str(work)+':/zap/wrk:rw',IMAGE,
                 'zap-full-scan.py' if active else 'zap-baseline.py','-t',url,'-J','zap_report.json','-I']
        if not active:command += ['-m','3']
        try:
            rc=self.execute(command,seconds,folder,'zap',name)
            self.logline('ZAP çıkış kodu: '+str(rc))
            if not out.exists():
                self.zap_status='Rapor yok (exit '+str(rc)+')'
                return [finding(url,'ZAP raporu oluşturulamadı','Bilgi','Çıkış kodu '+str(rc)+'; zap_calisma.log dosyasına bakın.','Docker volume yazma iznini, ZAP script çıktısını ve hedef erişimini inceleyin.','ZAP','Test edilemedi')]
            try:
                data=json.loads(out.read_text(encoding='utf-8-sig'));rows=[]
                for site in data.get('site',[]):
                    for alert in site.get('alerts',[]):
                        sev={'3':'Yüksek','2':'Orta','1':'Düşük'}.get(str(alert.get('riskcode')),'Bilgi')
                        rows.append(finding(url,'ZAP: '+str(alert.get('name','Bulgu')),sev,'Eşleşme: '+str(alert.get('count','?')),re.sub('<[^>]+>',' ',str(alert.get('solution','Bulguyu doğrulayın.'))),'ZAP',reason=re.sub('<[^>]+>',' ',str(alert.get('desc','ZAP tarafından bildirildi.'))),risk='Bulguyu ve etkiyi manuel doğrulayın.',link=REFS['ZAP']))
                self.zap_status='Tamamlandı' if rc in (0,1,2) else 'Çıktı var, işlem hatası: '+str(rc)
                return rows
            except Exception as e:
                self.zap_status='JSON okunamadı';return [finding(url,'ZAP JSON okunamadı','Bilgi',str(e),'ZAP JSON çıktısını kontrol edin.','ZAP','Test edilemedi')]
        except TimedOut as e:
            self.zap_status='Zaman aşımı';self.logline('ZAP ZAMAN AŞIMI: '+str(e));self.statusline('Kısmen tamamlandı: ZAP zaman aşımı')
            return [finding(url,'ZAP zaman aşımı','Bilgi',str(e),'Tarama limitini ve hedef yanıtlarını kontrol edin; gerekirse sadece staging ortamında daha uzun süre tanımlayın.','ZAP','Test edilemedi')]
        finally:
            self.zap_started=0
            self.remove_container(name)
    def worker(self,c,project):
        folder=project/'Taramalar'/datetime.datetime.now().strftime('%Y-%m-%d_%H-%M-%S');folder.mkdir(parents=True,exist_ok=True);self.folder=folder
        meta={'project':project.name,'started':datetime.datetime.now().isoformat(timespec='seconds'),'status':'Çalışıyor','zap':'Çalıştırılmadı'};rows=[]
        try:
            for idx,url in enumerate(c['urls'],1):
                self.guard();sub=folder/('hedef_'+str(idx));sub.mkdir(exist_ok=True);self.logline(str(idx)+'/'+str(len(c['urls']))+': '+url)
                rows+=self.web(url,sub,c);self.guard();self.stage_done('HTTP / API - '+str(idx))
                if c['nmap']:self.statusline('Nmap: '+url);rows+=self.nmap_scan(url,sub,c['port_profile'],c['custom_ports']);self.guard();self.stage_done('Nmap - '+str(idx))
                if c['nuclei'] and c['level']!='Safe':self.statusline('Nuclei: '+url);rows+=self.nuclei_scan(url,sub);self.guard();self.stage_done('Nuclei - '+str(idx))
                if c['zap']:rows+=self.zap_scan(url,sub,c['level'].startswith('Active'),c['timeout']);self.guard();self.stage_done('ZAP - '+str(idx))
            if c['mode'] in ('White Box','Birleşik'):
                if c['iis'] and Path(c['iis']).is_file():
                    try:
                        data=json.loads(Path(c['iis']).read_text(encoding='utf-8-sig'))
                        for f in data.get('findings',[]):rows.append(finding('IIS',f.get('title','IIS kontrolü'),f.get('severity','Bilgi'),f.get('evidence',''),f.get('recommendation',''),'White Box'))
                    except Exception as e:rows.append(finding('IIS','IIS JSON okunamadı',evidence=str(e),state='Test edilemedi'))
                else:rows.append(finding('IIS','Sunucu içi denetim yapılmadı',evidence='IIS JSON seçilmedi',state='Test edilemedi'))
            if c['mode'] in ('White Box','Birleşik'):self.stage_done('White Box')
            meta['status']='Kısmen tamamlandı' if any(x['Durum']=='Test edilemedi' for x in rows) else 'Tamamlandı'
        except Stopped:meta['status']='Durduruldu';self.logline('Tarama kullanıcı tarafından durduruldu.')
        except Exception as e:
            meta['status']='Hata / Kısmen tamamlandı';(folder/'hata.log').write_text(traceback.format_exc(),encoding='utf-8');self.logline('HATA: '+str(e))
        finally:
            compare_history(rows,folder,meta)
            rows.sort(key=lambda r: (SEVERITIES.index(r.get('Önem','Bilgi')) if r.get('Önem','Bilgi') in SEVERITIES else 5, r.get('Kategori',''), r.get('Bulgu','')))
            meta['zap']=self.zap_status;meta['finished']=datetime.datetime.now().isoformat(timespec='seconds');meta['count']=len(rows)
            try:write_reports(rows,folder,meta);self.logline('Raporlar: '+str(folder));self.stage_done('Raporlama')
            except Exception as e:self.logline('Rapor hatası: '+str(e));(folder/'rapor_hata.log').write_text(traceback.format_exc(),encoding='utf-8')
            self.events.put(('done',(meta['status'],str(folder))))
if __name__=='__main__':
    try:root=tk.Tk();App(root);root.mainloop()
    except Exception:
        (ROOT/'agent_hata.log').write_text(traceback.format_exc(),encoding='utf-8');raise
