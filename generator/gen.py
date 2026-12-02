import json, csv, random
from datetime import datetime, timedelta, timezone
random.seed(1147)
VN = timezone(timedelta(hours=7))
def L(s):  # local time "DD HH:MM:SS"
    d,t = s.split()
    mon = 11 if d=="30" else 12
    h,m,sec = map(int,t.split(":"))
    return datetime(2026,mon,int(d),h,m,sec,random.randint(0,999)*1000,tzinfo=VN)
def Z(dt): return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.")+f"{dt.microsecond//1000:03d}Z"
def sec_(x): return timedelta(seconds=x)
START, END = L("30 18:00:00"), L("01 07:00:00")
S,Y,R,F = [],[],[],[]
SEC="Security"
def ev(lst,t,host,eid,ch=SEC,**d):
    lst.append((t,dict(TimeCreated=Z(t),Computer=host+".corp.lab.local",Channel=ch,EventID=eid,**d)))
def lid(): return "0x%x"%random.randint(0x200000,0x9fffff)
IP={"DC01":"10.10.10.10","FS01":"10.10.10.20","APP02":"10.10.20.30","JUMP01":"10.10.20.15"}
users={"nv.an":"WS-KD-01","tt.binh":"WS-KD-02","lq.cuong":"WS-KD-04","pm.dung":"WS-NS-01","ht.ha":"WS-NS-02",
"vd.khoa":"WS-IT-01","ntm.linh":"WS-KT-01","bq.minh":"WS-KT-02","dt.nga":"WS-KT-03","tv.phuc":"WS-KD-05","lh.quan":"WS-IT-02","nt.thao":"WS-KT-04"}
wsip={w:f"10.10.30.{20+i}" for i,w in enumerate(users.values())}

def l4624(t,host,user,ltype,ip,ws,pkg,proc,i=None,dom="CORP"):
    i=i or lid()
    ev(S,t,host,4624,TargetUserName=user,TargetDomainName=dom,TargetLogonId=i,LogonType=ltype,IpAddress=ip,IpPort="0",WorkstationName=ws,AuthenticationPackageName=pkg,LogonProcessName=proc)
    return i
def l4634(t,host,user,i,ltype,dom="CORP"):
    ev(S,t,host,4634,TargetUserName=user,TargetDomainName=dom,TargetLogonId=i,LogonType=ltype)
def l4625(t,host,user,dom,ip,ws,st,sub,ltype=3):
    ev(S,t,host,4625,TargetUserName=user,TargetDomainName=dom,LogonType=ltype,Status=st,SubStatus=sub,IpAddress=ip,IpPort="0",WorkstationName=ws,AuthenticationPackageName="NTLM",LogonProcessName="NtLmSsp ")
def l4776(t,host,user,ws,st):
    ev(S,t,host,4776,PackageName="MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",TargetUserName=user,Workstation=ws,Status=st)
ST={"bad":("0xc000006d","0xc000006a"),"nouser":("0xc000006d","0xc0000064"),"disabled":("0xc000006e","0xc0000072"),"locked":("0xc0000234","0x0")}
def fail(t,host,user,dom,ip,ws,why,validator):
    code={"bad":"0xc000006a","nouser":"0xc0000064","disabled":"0xc0000072","locked":"0xc0000234"}[why]
    l4776(t,validator,user,ws,code)
    l4625(t+timedelta(milliseconds=random.randint(5,40)),host,user,dom,ip,ws,*ST[why])
def fw(t,src,dst,nat,dport,action,sent,recv,dur):
    F.append((t,[t.strftime("%Y-%m-%dT%H:%M:%S+07:00"),"FW-EDGE",action,"tcp",src,random.randint(49152,65500),dst,nat,dport,sent,recv,dur]))
def fwrdp(t,src,sent=None,recv=None,dur=None,action="allow"):
    fw(t,src,"203.0.113.25",IP["JUMP01"],3389,action,sent or random.randint(2800,4200),recv or random.randint(2100,3300),dur if dur is not None else random.randint(1,3))

# ---- baseline: file/DC activity
def kerb(t,user,ip,svc=None):
    if svc is None:
        ev(S,t,"DC01",4768,TargetUserName=user,TargetDomainName="CORP",IpAddress="::ffff:"+ip,Status="0x0",PreAuthType="2",TicketEncryptionType="0x12")
    else:
        ev(S,t,"DC01",4769,TargetUserName=user+"@CORP.LAB.LOCAL",ServiceName=svc,IpAddress="::ffff:"+ip,Status="0x0",TicketEncryptionType="0x12")
def share(t,user,ip,name,i):
    ev(S,t,"FS01",5140,SubjectUserName=user,SubjectDomainName="CORP",SubjectLogonId=i,IpAddress=ip,ShareName="\\\\*\\"+name)
dept={"KD":"Sales$","NS":"HR$","KT":"Finance$","IT":"IT$"}
def fileuse(t,user):
    w=users[user]; ip=wsip[w]
    kerb(t,user,ip); kerb(t+sec_(1),user,ip,"FS01$")
    i=l4624(t+sec_(2),"FS01",user,3,ip,"-","Kerberos","Kerberos")
    share(t+sec_(3),user,ip,dept[w.split("-")[1]],i)
    l4634(t+sec_(random.randint(40,600)),"FS01",user,i,3)
for u in users:
    for _ in range(random.randint(2,5)):
        fileuse(L("30 18:00:00")+sec_(random.randint(30,3000)),u)
fileuse(L("30 18:12:40"),"dt.nga")
for u in ["vd.khoa","lh.quan"]:
    for _ in range(3): fileuse(L("30 20:00:00")+sec_(random.randint(0,3*3600)),u)
for u in ["ht.ha","nv.an","bq.minh","tv.phuc"]:
    fileuse(L("01 06:30:00")+sec_(random.randint(0,1500)),u)
t=START+sec_(100)
while t<END-sec_(100):
    h=random.choice(["FS01","APP02","JUMP01"])
    kerb(t,h+"$",IP[h]); kerb(t+sec_(1),h+"$",IP[h],"DC01$")
    i=l4624(t+sec_(2),"DC01",h+"$",3,IP[h],"-","Kerberos","Kerberos")
    l4634(t+sec_(5),"DC01",h+"$",i,3)
    t+=sec_(random.randint(150,420))

# ---- benign user typo (morning)
t=L("01 06:41:12")
for k in range(2): fail(t+sec_(k*9),"FS01","ht.ha","CORP",wsip["WS-NS-02"],"WS-NS-02","bad","DC01")
kerb(t+sec_(31),"ht.ha",wsip["WS-NS-02"])

# ---- stale service credential on APP02 after password rotation
t=L("30 18:00:00")+sec_(15)
while t<L("30 21:00:00"):
    t+=timedelta(minutes=30)
    i=l4624(t,"FS01","svc_backup",3,IP["APP02"],"APP02","NTLM","NtLmSsp "); l4776(t,"DC01","svc_backup","APP02","0x0"); l4634(t+sec_(48),"FS01","svc_backup",i,3)
t=L("30 21:30:15")
while t<END-sec_(300):
    for k in range(5):
        fail(t+sec_(k*2),"FS01","svc_backup","CORP",IP["APP02"],"APP02","bad","DC01")
    ev(S,t+sec_(9),"DC01",4740,TargetUserName="svc_backup",TargetDomainName="APP02",SubjectUserName="DC01$")
    for k in range(3):
        fail(t+sec_(12+k*2),"FS01","svc_backup","CORP",IP["APP02"],"APP02","locked","DC01")
    t+=timedelta(minutes=30)

# ---- on-call IT admin from home
def rdp_ok(t,user,ip,ws,sid,dur,sent,recv):
    fwrdp(t-sec_(2),ip,sent,recv,dur)
    l4776(t,"DC01",user,ws,"0x0")
    n=l4624(t,"JUMP01",user,3,ip,ws,"NTLM","NtLmSsp ")
    ev(R,t+sec_(1),"JUMP01",1149,"Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",User=user,Domain="CORP",SourceNetworkAddress=ip)
    kerb(t+sec_(2),user,IP["JUMP01"])
    i=l4624(t+sec_(3),"JUMP01",user,10,ip,"JUMP01","Negotiate","User32 ")
    ev(R,t+sec_(5),"JUMP01",21,"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",User="CORP\\"+user,SessionID=sid,SourceNetworkAddress=ip)
    l4634(t+sec_(6),"JUMP01",user,n,3)
    return i
def proc(t,user,i,image,cmd,parent,pcmd,pid,ppid,il="Medium",host="JUMP01"):
    ev(Y,t,host,1,"Microsoft-Windows-Sysmon/Operational",UtcTime=Z(t),User="CORP\\"+user,LogonId=i,IntegrityLevel=il,ProcessId=pid,Image=image,CommandLine=cmd,ParentProcessId=ppid,ParentImage=parent,ParentCommandLine=pcmd)
W="C:\\Windows\\System32\\"; EXP="C:\\Windows\\explorer.exe"; PS=W+"WindowsPowerShell\\v1.0\\powershell.exe"
def shell(t,user,i,pid):
    proc(t,user,i,W+"userinit.exe",W+"userinit.exe",W+"winlogon.exe","winlogon.exe",pid,pid-212)
    proc(t+sec_(1),user,i,EXP,EXP,W+"userinit.exe",W+"userinit.exe",pid+148,pid)
    return pid+148

HOME="198.51.100.14"
i0=rdp_ok(L("30 19:05:22"),"vd.khoa",HOME,"KHOA-LAPTOP",2,1260,2411800,18822110)
ev(S,L("30 19:05:25"),"JUMP01",4672,SubjectUserName="vd.khoa",SubjectDomainName="CORP",SubjectLogonId=i0)
e=shell(L("30 19:05:28"),"vd.khoa",i0,3120)
proc(L("30 19:08:03"),"vd.khoa",i0,W+"mmc.exe",'"'+W+'mmc.exe" '+W+"services.msc",EXP,EXP,4412,e,"High")
l4634(L("30 19:26:20"),"JUMP01","vd.khoa",i0,10)
ev(R,L("30 19:26:20"),"JUMP01",23,"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",User="CORP\\vd.khoa",SessionID=2)
for k,off in enumerate([0,19]):
    fwrdp(L("30 23:47:02")+sec_(off),HOME)
    fail(L("30 23:47:03")+sec_(off),"JUMP01","vd.khoa","CORP",HOME,"KHOA-LAPTOP","bad","DC01")
i1=rdp_ok(L("30 23:47:58"),"vd.khoa",HOME,"KHOA-LAPTOP",3,1515,3012455,22190332)
ev(S,L("30 23:48:01"),"JUMP01",4672,SubjectUserName="vd.khoa",SubjectDomainName="CORP",SubjectLogonId=i1)
e=shell(L("30 23:48:05"),"vd.khoa",i1,5008)
proc(L("30 23:50:41"),"vd.khoa",i1,PS,'powershell.exe',EXP,EXP,6120,e,"High")
proc(L("30 23:52:10"),"vd.khoa",i1,W+"iisreset.exe","iisreset /status",PS,"powershell.exe",6388,6120,"High")
l4634(L("01 00:13:10"),"JUMP01","vd.khoa",i1,10)
ev(R,L("01 00:13:10"),"JUMP01",23,"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",User="CORP\\vd.khoa",SessionID=3)

# ---- low-and-slow source
SPRAY="192.0.2.146"; AWS="DESKTOP-R8K2P1F"
targets=[("nv.an","bad"),("tt.binh","bad"),("lq.cuong","bad"),("pm.dung","bad"),("th.long","disabled"),("ht.ha","bad"),
("ntm.linh","bad"),("bq.minh","bad"),("ketoan","nouser"),("dt.nga","OK"),("tv.phuc","bad"),("nt.thao","bad"),("lh.quan","bad"),("vd.khoa","bad")]
t=L("01 00:52:07"); spray_ok=None
for u,why in targets:
    if why=="OK":
        fwrdp(t-sec_(1),SPRAY)
        l4776(t,"DC01",u,AWS,"0x0")
        n=l4624(t,"JUMP01",u,3,SPRAY,AWS,"NTLM","NtLmSsp "); l4634(t+sec_(1),"JUMP01",u,n,3); spray_ok=t
    else:
        fwrdp(t-sec_(1),SPRAY)
        fail(t,"JUMP01",u,"CORP",SPRAY,AWS,why,"DC01")
    t+=sec_(random.randint(335,395))

# ---- loud source (triggers alert)
LOUD="198.51.100.77"
names=["administrator"]*9+["admin"]*6+["user","test","guest","sa","backup","scanner","support","demo","remote","office"]*2
t=L("01 02:10:04")
while t<L("01 02:21:30"):
    u=random.choice(names)
    why="disabled" if u in("administrator","guest") else "nouser"
    fwrdp(t-sec_(1),LOUD,random.randint(1900,2600),random.randint(1500,2200),1)
    fail(t,"JUMP01",u,"-",LOUD,"-",why,"JUMP01")
    t+=timedelta(milliseconds=random.randint(1900,4200))

# ---- hands-on session
SRC2="203.0.113.188"
i2=rdp_ok(L("01 03:34:17"),"dt.nga",SRC2,AWS,4,1392,1984220,15730981)
e=shell(L("01 03:34:24"),"dt.nga",i2,7340)
CMD=W+"cmd.exe"; C='"'+CMD+'" '
proc(L("01 03:36:02"),"dt.nga",i2,CMD,C,EXP,EXP,7812,e)
for tm,img,c,pid in [("01 03:36:19","whoami.exe","whoami  /groups",7904),("01 03:36:51","ipconfig.exe","ipconfig  /all",7960),
 ("01 03:37:40","nltest.exe","nltest  /dclist:corp.lab.local",8044),("01 03:38:22","net.exe",'net  group "Domain Admins" /domain',8120),
 ("01 03:39:05","net.exe","net  view \\\\FS01",8196)]:
    proc(L(tm),"dt.nga",i2,W+img,c,CMD,C,pid,7812)
t=L("01 03:41:12")
kerb(t,"dt.nga",IP["JUMP01"],"FS01$")
n=l4624(t+sec_(1),"FS01","dt.nga",3,IP["JUMP01"],"-","Kerberos","Kerberos")
share(t+sec_(2),"dt.nga",IP["JUMP01"],"IPC$",n)
share(t+sec_(41),"dt.nga",IP["JUMP01"],"Finance$",n)
l4634(L("01 03:52:30"),"FS01","dt.nga",n,3)
ps1="C:\\Users\\dt.nga\\AppData\\Roaming\\Microsoft\\OneDrive\\odsync.ps1"
ev(Y,L("01 03:49:36"),"JUMP01",11,"Microsoft-Windows-Sysmon/Operational",UtcTime=Z(L("01 03:49:36")),User="CORP\\dt.nga",ProcessId=7812,Image=CMD,TargetFilename=ps1)
tr=f'schtasks  /create /tn "OneDrive Sync Helper" /tr "powershell.exe -nop -w hidden -ep bypass -File {ps1}" /sc daily /st 09:00'
proc(L("01 03:50:48"),"dt.nga",i2,W+"schtasks.exe",tr,CMD,C,8512,7812)
ev(S,L("01 03:50:49"),"JUMP01",4698,SubjectUserName="dt.nga",SubjectDomainName="CORP",SubjectLogonId=i2,TaskName="\\OneDrive Sync Helper",
 TaskContent=f"<Triggers><CalendarTrigger><StartBoundary>2026-12-01T09:00:00</StartBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers><Actions><Exec><Command>powershell.exe</Command><Arguments>-nop -w hidden -ep bypass -File {ps1}</Arguments></Exec></Actions>")
ev(R,L("01 03:57:27"),"JUMP01",24,"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",User="CORP\\dt.nga",SessionID=4,SourceNetworkAddress=SRC2)

# benign system processes
t=START+sec_(200)
while t<END-sec_(60):
    img,c,p=random.choice([(W+"taskhostw.exe","taskhostw.exe",W+"svchost.exe"),(W+"wbem\\WmiPrvSE.exe",W+"wbem\\wmiprvse.exe -secured -Embedding",W+"svchost.exe"),(W+"backgroundTaskHost.exe","backgroundTaskHost.exe -ServerName:App.AppX",W+"svchost.exe")])
    ev(Y,t,"JUMP01",1,"Microsoft-Windows-Sysmon/Operational",UtcTime=Z(t),User="NT AUTHORITY\\SYSTEM",LogonId="0x3e7",IntegrityLevel="System",ProcessId=random.randrange(1000,9900,4),Image=img,CommandLine=c,ParentProcessId=864,ParentImage=p,ParentCommandLine=p+" -k netsvcs")
    t+=sec_(random.randint(500,1400))

def dump(name,lst):
    lst.sort(key=lambda x:x[0]); rec={}
    with open("../data/"+name,"w") as f:
        for _,d in lst:
            k=(d["Computer"],d["Channel"]); rec[k]=rec.get(k,random.randint(20000,900000))+random.randint(1,6)
            d={**dict(list(d.items())[:4]),"EventRecordID":rec[k],**dict(list(d.items())[4:])}
            f.write(json.dumps(d)+"\n")
dump("windows_security.jsonl",S); dump("sysmon_JUMP01.jsonl",Y); dump("rdp_JUMP01.jsonl",R)
F.sort(key=lambda x:x[0])
with open("../data/firewall_edge.csv","w",newline="") as f:
    w=csv.writer(f); w.writerow("timestamp device action proto src_ip src_port dst_ip nat_ip dst_port bytes_from_src bytes_to_src duration_sec".split()); w.writerows(r for _,r in F)

open("../ticket/ALERT_SOC-2026-1201-017.md","w").write('''# [MÔ PHỎNG] Ticket SOC-2026-1201-017
> Bài lab huấn luyện. Công ty, máy, tài khoản và toàn bộ log là dữ liệu tổng hợp.

## Alert
| Trường | Giá trị |
|---|---|
| Rule | AUTH-BF-001: >= 30 sự kiện 4625 từ cùng 1 IP trong 5 phút, trên máy mở ra Internet |
| Severity | Medium |
| Thời điểm bắn | 2026-12-01 02:15:00 (UTC+7) |
| Host | JUMP01.corp.lab.local |
| Source IP | 198.51.100.77 |
| Trạng thái | New, nhận xử lý lúc 07:05 (UTC+7) |

Ghi chú của L1 ca đêm: "RDP bị scan từ Internet như mọi hôm. Svc_backup cũng đang lockout liên tục, chắc cùng một đợt tấn công. Đề xuất block IP rồi đóng."

## Môi trường
| Máy | IP | Vai trò |
|---|---|---|
| DC01 | 10.10.10.10 | Domain Controller (domain CORP / corp.lab.local) |
| FS01 | 10.10.10.20 | File server: Sales$, HR$, Finance$, IT$ |
| APP02 | 10.10.20.30 | Application server, chạy job backup định kỳ sang FS01 |
| JUMP01 | 10.10.20.15 | Máy RDP cho làm việc từ xa, NAT từ 203.0.113.25:3389, bật NLA, không MFA |
| Workstation | 10.10.30.0/24 | WS-<phòng>-<số> (KD, NS, KT = kế toán, IT) |

- Được phép RDP vào JUMP01 từ ngoài: nhóm IT và phòng kế toán. Không có danh sách IP nhà của nhân viên.
- Quản trị viên: vd.khoa, lh.quan (IT). Tài khoản dịch vụ: svc_backup.
- Lockout policy: 5 lần sai trong 15 phút, khóa 15 phút.

## Lịch thay đổi và trực
- CHG-1130-02 (30/11, 21:00-21:30): đổi mật khẩu định kỳ các tài khoản dịch vụ. Người thực hiện: lh.quan.
- Lịch on-call đêm 30/11: vd.khoa.

## Dữ liệu
Khoảng thời gian: 30/11 18:00 đến 01/12 07:00 (UTC+7).

| File | Nội dung | Múi giờ |
|---|---|---|
| windows_security.jsonl | Security log của DC01, FS01, JUMP01 (đã lọc theo Event ID) | UTC |
| sysmon_JUMP01.jsonl | Sysmon EID 1, 11 (đã lọc) | UTC |
| rdp_JUMP01.jsonl | TerminalServices Operational | UTC |
| firewall_edge.csv | Kết nối inbound tới cổng 3389 | UTC+7 |

## Giới hạn quan sát
- Không có Security/Sysmon của APP02 và các workstation.
- Không có PowerShell 4104, Sysmon network (EID 3), log proxy/DNS, log outbound của firewall.
- FS01 chỉ ghi 5140 (truy cập share), không có 5145 (truy cập từng file).
- Không có threat intel. IP "bên ngoài" trong lab thuộc dải dành cho tài liệu, nên đừng tra reputation.

## Phiếu triage (bạn điền)
1. Kết luận cho đúng alert này (IP 198.51.100.77): TP / FP / Benign TP? Có đăng nhập thành công không? Bằng chứng?
2. Ghi chú của L1 đúng/sai ở đâu?
3. Còn hoạt động đáng ngờ nào khác? Lập timeline (UTC+7), mỗi dòng: thời gian | nguồn log + Event ID | trường quan trọng | ý nghĩa
4. Phạm vi: tài khoản, máy, dữ liệu nào bị ảnh hưởng? Tách rõ "đã xác nhận" / "nghi ngờ" / "chưa đủ log"
5. Severity đề xuất, MITRE technique, có escalate không, và 3 hành động đầu tiên theo thứ tự ưu tiên
''')
