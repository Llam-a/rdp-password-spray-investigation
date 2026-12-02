import json,csv,collections as C
from datetime import datetime,timedelta
def load(n): return [json.loads(l) for l in open("../data/"+n)]
S,Y,R=load("windows_security.jsonl"),load("sysmon_JUMP01.jsonl"),load("rdp_JUMP01.jsonl")
P=lambda e:datetime.strptime(e["TimeCreated"],"%Y-%m-%dT%H:%M:%S.%fZ")+timedelta(hours=7)
f=[e for e in S if e["EventID"]==4625]
by=C.defaultdict(list)
for e in f: by[e["IpAddress"]].append(e)
for ip,l in by.items():
    ts=sorted(map(P,l)); m=max(sum(1 for x in ts if a<=x<a+timedelta(minutes=5)) for a in ts)
    print(ip,len(l),"max5m",m,ts[0].strftime("%H:%M:%S"),ts[-1].strftime("%H:%M:%S"),C.Counter(e["SubStatus"] for e in l))
a=sorted(P(e) for e in by["198.51.100.77"]); print("30th loud event at",a[29].time())
ids={e["TargetLogonId"] for e in S if e["EventID"]==4624}
for e in S+Y:
    i=e.get("SubjectLogonId") or e.get("LogonId")
    if i and i!="0x3e7": assert i in ids,e
print("4625",len(f),"4776 fail",sum(e["EventID"]==4776 and e["Status"]!="0x0" for e in S))
print("success from external:",[(P(e).strftime("%H:%M:%S"),e["TargetUserName"],e["IpAddress"],e["LogonType"]) for e in S if e["EventID"]==4624 and not e["IpAddress"].startswith("10.")])
print("counts",len(S),len(Y),len(R),len(list(csv.reader(open("../data/firewall_edge.csv"))))-1, C.Counter(e["EventID"] for e in S))
