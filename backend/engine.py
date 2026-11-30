from __future__ import annotations
import csv, io, math, re, ipaddress
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from .dsa import Graph, HashMap, Trie, merge_sort

DEFAULT_SETTINGS = {"rapid_ip_threshold": 5, "frequency_per_minute": 30, "subdomain_threshold": 8,
 "domain_length_threshold": 45, "weights": {"rapid_ip":25,"structure":15,"subdomains":20,"frequency":20,"tunneling":30},
 "risk_medium":30,"risk_high":60}
REQUIRED = {"device_id","timestamp","domain","ip_address","query_type"}
MULTI_SUFFIXES = {"co.uk","org.uk","com.au","net.au","co.in","com.br","co.jp","co.nz"}

class DatasetError(ValueError): pass

def parse_time(value):
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

def valid_domain(domain):
    d = domain.rstrip('.').lower()
    return len(d) <= 253 and bool(d) and '.' in d and all(0 < len(x) <= 63 and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', x) for x in d.split('.'))

def root_domain(domain):
    labels = domain.split('.'); suffix2 = '.'.join(labels[-2:])
    return '.'.join(labels[-3:]) if suffix2 in MULTI_SUFFIXES and len(labels) >= 3 else suffix2

def validate_csv(content):
    reader = csv.DictReader(io.StringIO(content)); fields = {x.strip().lower() for x in (reader.fieldnames or [])}
    missing = REQUIRED - fields
    if missing: raise DatasetError('Missing required columns: ' + ', '.join(sorted(missing)))
    rows=[]; errors=[]; seen=set()
    for line, row in enumerate(reader, 2):
        try:
            r={k.strip().lower():(v or '').strip() for k,v in row.items() if k}
            if not all(r.get(k) for k in REQUIRED): raise ValueError('Required field is empty')
            dt=parse_time(r['timestamp']); domain=r['domain'].lower().rstrip('.')
            if not valid_domain(domain): raise ValueError('Invalid domain')
            ipaddress.ip_address(r['ip_address'])
            key=(r['device_id'],dt.isoformat(),domain,r['ip_address'],r['query_type'].upper())
            if key in seen: continue
            seen.add(key); rows.append({"device_id":r['device_id'],"timestamp":dt.isoformat(),"domain":domain,"ip_address":r['ip_address'],"query_type":r['query_type'].upper(),"response_code":r.get('response_code','NOERROR') or 'NOERROR'})
        except Exception as exc: errors.append({"row":line,"reason":str(exc)})
    if not rows and not errors: raise DatasetError('The CSV contains no data rows.')
    return rows, errors

def sample_rows():
    now=datetime.now(timezone.utc).replace(second=0,microsecond=0); rows=[]
    def add(device, minute, domain, ip, q='A'):
        rows.append({"device_id":device,"timestamp":(now-timedelta(minutes=minute)).isoformat(),"domain":domain,"ip_address":ip,"query_type":q,"response_code":"NOERROR"})
    normal=['google.com','microsoft.com','wikipedia.org','github.com','cloudflare.com','example.edu','openai.com','python.org']
    for i in range(120): add(f'WS-{i%12+1:02}',i%90,normal[i%8],f'142.250.{i%20}.{i%200+1}', ['A','AAAA','A','HTTPS'][i%4])
    for i in range(8): add(f'WS-{i%4+1:02}',i*2,'cdn.rotate-example.net',f'198.51.100.{i+1}')
    for i in range(12): add(f'WS-{i%3+1:02}',i%2,f'node{i}.many-subdomains.test','203.0.113.11')
    for i in range(40): add('WS-09',0,'api.burst-demo.net','192.0.2.40')
    for i in range(18): add('WS-11',0,f'{("a1b2c3d4e5f6" if i%2 else "f9e8d7c6b5a4") * 3}{i:02}.tunnel-lab.test','192.0.2.88','TXT' if i%2==0 else 'A')
    return rows

def analyse(rows, settings=None):
    s={**DEFAULT_SETTINGS,**(settings or {})}; s['weights']={**DEFAULT_SETTINGS['weights'],**((settings or {}).get('weights',{}))}
    by=defaultdict(list); devices=defaultdict(int); ips=defaultdict(set); roots=defaultdict(set); ip_domains=defaultdict(set)
    graph=Graph(); trie=Trie(); hm=HashMap()
    for row_index, r in enumerate(rows):
        d=r['domain']; by[d].append(r); devices[r['device_id']]+=1; ips[d].add(r['ip_address']); ip_domains[r['ip_address']].add(d); trie.insert(d)
        roots[root_domain(d)].add(d)
        request_id=f"request:{row_index+1}"
        graph.add_edge('device:'+r['device_id'],request_id)
        graph.add_edge(request_id,'domain:'+d)
        graph.add_edge('domain:'+d,'ip:'+r['ip_address'])
    root_rows=defaultdict(list)
    for record in rows: root_rows[root_domain(record['domain'])].append(record)
    domains=[]; timeline=Counter(); qtypes=Counter()
    for d,rs in by.items():
        ts=sorted(parse_time(r['timestamp']) for r in rs); per_min=Counter(t.replace(second=0,microsecond=0) for t in ts); peak=max(per_min.values(),default=0)
        unique=len(ips[d]); root=root_domain(d); subs=max(0,len(roots[root])-1); labels=d.split('.'); longest=max(map(len,labels)); digits=sum(c.isdigit() for c in d); digit_ratio=digits/max(1,len(d)); compact=d.replace('.','')
        entropy=sum(-(n/len(compact))*math.log2(n/len(compact)) for n in Counter(compact).values())
        signals=[]
        if unique>=s['rapid_ip_threshold'] and len(ts)>1 and (ts[-1]-ts[0]).total_seconds()<=3600: signals.append(('rapid_ip',f'{unique} distinct IPs observed within one hour'))
        if len(d)>=s['domain_length_threshold'] or longest>30 or digit_ratio>.28 or entropy>4.1 and digit_ratio>.18: signals.append(('structure',f'Unusual label structure: {len(d)} characters, longest label {longest}, digit ratio {digit_ratio:.0%}'))
        if subs>=s['subdomain_threshold']: signals.append(('subdomains',f'{subs} sibling domains share the registrable-domain suffix'))
        if peak>=s['frequency_per_minute']: signals.append(('frequency',f'Peak of {peak} requests in one minute'))
        long_count=sum(max(map(len,r['domain'].split('.')))>=30 for r in rs)
        root_records=root_rows[root]; root_minutes=Counter(parse_time(r['timestamp']).replace(second=0,microsecond=0) for r in root_records)
        root_long=sum(max(map(len,r['domain'].split('.')))>=30 for r in root_records)
        prefixes={r['domain'].split('.')[0] for r in root_records}
        if root_long>=3 and max(root_minutes.values(),default=0)>=max(5,s['frequency_per_minute']//3) and len(prefixes)>=3:
            signals.append(('tunneling',f'{root_long} long-label queries with burst activity and varied subdomains across {root}; investigate possible tunnelling'))
        score=min(100,sum(s['weights'].get(k,0) for k,_ in signals)); risk='High' if score>=s['risk_high'] else 'Medium' if score>=s['risk_medium'] else 'Low'
        obj={"domain":d,"requests":len(rs),"unique_ips":unique,"subdomains":subs,"devices":len({r['device_id'] for r in rs}),"risk_score":score,"risk":risk,"signals":[{"rule":k,"evidence":v} for k,v in signals],"explanation":"; ".join(v for _,v in signals) or 'No configured detection rule was triggered.',"action":"Review resolver logs and endpoint context" if risk=='High' else "Compare against expected application behavior" if risk=='Medium' else "Continue routine monitoring","peak_per_minute":peak,"last_seen":max(ts).isoformat(),"root_domain":root,"labels":len(labels)}
        domains.append(obj); hm.set(d,obj)
        for t in ts: timeline[t.replace(second=0,microsecond=0).isoformat()]+=1
        for r in rs: qtypes[r['query_type']]+=1
    return {"rows":rows,"domains":merge_sort(domains,key=lambda x:(-x['risk_score'],-x['requests'],x['domain'])),"devices":dict(devices),"ips":dict(ips),"ip_domains":dict(ip_domains),"graph":graph,"trie":trie,"hashmap":hm,"timeline":dict(sorted(timeline.items())),"qtypes":dict(qtypes),"settings":s}

class Store:
    def __init__(self): self.rows=sample_rows(); self.name='Synthetic demonstration dataset'; self.errors=[]; self.history=[]; self.settings={**DEFAULT_SETTINGS,"weights":dict(DEFAULT_SETTINGS['weights'])}; self.rebuild()
    def rebuild(self): self.analysis=analyse(self.rows,self.settings)
    def replace(self,rows,name,errors):
        self.rows=rows; self.name=name; self.errors=errors; self.history.insert(0,{"name":name,"records":len(rows),"invalid":len(errors),"at":datetime.now(timezone.utc).isoformat()}); self.rebuild()
    def reset(self): self.rows=sample_rows(); self.name='Synthetic demonstration dataset'; self.errors=[]; self.rebuild()
