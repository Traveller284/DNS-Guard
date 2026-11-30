from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from email.parser import BytesParser
from email.policy import default
import csv, io, json, os, sys
from backend.engine import Store, validate_csv, DatasetError

ROOT=Path(__file__).resolve().parent; store=Store()
def clean(value):
    if isinstance(value,set): return sorted(value)
    if isinstance(value,dict): return {str(k):clean(v) for k,v in value.items()}
    if isinstance(value,(list,tuple)): return [clean(v) for v in value]
    return value

class Handler(SimpleHTTPRequestHandler):
    def __init__(self,*args,**kwargs): super().__init__(*args,directory=str(ROOT/'frontend'),**kwargs)
    def log_message(self,*args): pass
    def send_json(self,obj,status=200):
        data=json.dumps(clean(obj)).encode(); self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        u=urlparse(self.path); p=u.path; a=store.analysis
        if p=='/api/summary':
            ds=a['domains']; self.send_json({"dataset":store.name,"records":len(store.rows),"domains":len(ds),"devices":len(a['devices']),"ips":len(a['ip_domains']),"suspicious":sum(d['risk']!='Low' for d in ds),"high":sum(d['risk']=='High' for d in ds),"risk_distribution":{r:sum(d['risk']==r for d in ds) for r in ['Low','Medium','High']},"timeline":a['timeline'],"top_domains":ds[:6],"active_devices":sorted([{"device":k,"requests":v} for k,v in a['devices'].items()],key=lambda x:-x['requests'])[:6],"alerts":[{"domain":d['domain'],"risk":d['risk'],"score":d['risk_score'],"timestamp":d['last_seen'],"reason":d['explanation']} for d in ds if d['risk']!='Low'][:8],"query_types":a['qtypes']})
        elif p=='/api/domains':
            q=parse_qs(u.query); needle=q.get('q',[''])[0].lower(); risk=q.get('risk',['All'])[0]
            self.send_json([d for d in a['domains'] if needle in d['domain'] and (risk=='All' or d['risk']==risk)])
        elif p=='/api/graph':
            nodes=[]; edge_weights={}; g=a['graph']; domains={d['domain']:d for d in a['domains']}
            ip_counts={}
            for record in store.rows:
                key=('domain:'+record['domain'],'ip:'+record['ip_address'])
                ip_counts[key]=ip_counts.get(key,0)+1
            for vertex,neighbors in g.adj.items():
                typ,key=vertex.split(':',1)
                if typ=='device':
                    nodes.append({"id":vertex,"label":key,"type":"device","size":16,"connections":len(neighbors)})
                    for request in neighbors:
                        domain=next((item for item in g.adj.get(request,()) if item.startswith('domain:')),None)
                        if domain: edge_weights[(vertex,domain)]=edge_weights.get((vertex,domain),0)+1
                elif typ=='ip': nodes.append({"id":vertex,"label":key,"type":"ip","size":9,"connections":len(neighbors)})
                elif typ=='domain':
                    d=domains[key]
                    nodes.append({"id":vertex,"label":key,"type":"domain","size":14,"risk":d['risk'],"score":d['risk_score'],"requests":d['requests']})
                    for neighbor in neighbors:
                        if neighbor.startswith('ip:'): edge_weights[(vertex,neighbor)]=ip_counts.get((vertex,neighbor),1)
            edges=[{"source":source,"target":target,"weight":weight} for (source,target),weight in edge_weights.items()]
            self.send_json({"nodes":nodes,"edges":edges})
        elif p=='/api/settings': self.send_json(store.settings)
        elif p=='/api/dataset': self.send_json({"name":store.name,"records":len(store.rows),"invalid":store.errors,"history":store.history,"synthetic":store.name.startswith('Synthetic')})
        elif p=='/api/sample.csv':
            from backend.engine import sample_rows
            buff=io.StringIO(); fields=['device_id','timestamp','domain','ip_address','query_type','response_code']; writer=csv.DictWriter(buff,fieldnames=fields); writer.writeheader(); writer.writerows(sample_rows()); data=buff.getvalue().encode()
            self.send_response(200); self.send_header('Content-Type','text/csv'); self.send_header('Content-Disposition','attachment; filename="dns_guard_sample.csv"'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
        elif p.startswith('/api/'): self.send_json({"error":"Not found"},404)
        else: super().do_GET()
    def do_POST(self):
        content_length=int(self.headers.get('Content-Length',0))
        if content_length > 5 * 1024 * 1024:
            self.send_json({"error":"Upload is too large. Maximum CSV size is 5 MB."},413); return
        body=self.rfile.read(content_length)
        try:
            if self.path=='/api/upload':
                content_type=self.headers.get('Content-Type',''); message=BytesParser(policy=default).parsebytes(b'Content-Type: '+content_type.encode()+b'\r\nMIME-Version: 1.0\r\n\r\n'+body)
                part=next((p for p in message.iter_parts() if p.get_filename()),None)
                if part is None: raise DatasetError('Choose a CSV file to upload.')
                rows,errors=validate_csv(part.get_payload(decode=True).decode('utf-8-sig')); store.replace(rows,part.get_filename(),errors); self.send_json({"ok":True,"records":len(rows),"invalid":len(errors),"errors":errors[:30]})
            elif self.path=='/api/reset': store.reset(); self.send_json({"ok":True,"records":len(store.rows)})
            elif self.path=='/api/settings':
                data=json.loads(body); store.settings.update({k:v for k,v in data.items() if k!='weights'}); store.settings['weights'].update(data.get('weights',{})); store.rebuild(); self.send_json({"ok":True,"settings":store.settings})
            elif self.path=='/api/dsa':
                data=json.loads(body); op=data.get('op'); a=store.analysis; g=a['graph']
                if op in ('bfs','dfs'):
                    start=data.get('start',''); start=start if ':' in start else 'domain:'+start; result=g.bfs(start) if op=='bfs' else g.dfs(start); self.send_json({"result":result,"complexity":"O(V + E)"})
                elif op=='hash':
                    key=data.get('key','').lower(); value=a['hashmap'].get(key); self.send_json({"found":value is not None,"result":value,"bucket":a['hashmap']._index(key),"capacity":len(a['hashmap'].buckets),"complexity":"Average O(1), worst O(n)"})
                elif op=='trie':
                    prefix=data.get('prefix','').lower(); self.send_json({"matches":a['trie'].starts_with(prefix),"exact":a['trie'].search(prefix),"complexity":"O(p + k)"})
                elif op=='sort':
                    from backend.dsa import merge_sort
                    criterion=data.get('criterion','risk_score'); result=merge_sort(a['domains'],key=lambda x:x.get(criterion,0)); result.reverse() if data.get('order','desc')=='desc' else None; self.send_json({"before":a['domains'][:15],"result":result[:15],"complexity":"O(n log n)"})
                else: self.send_json({"error":"Unknown operation"},400)
            else: self.send_json({"error":"Not found"},404)
        except (DatasetError,UnicodeDecodeError) as exc: self.send_json({"error":str(exc)},400)
        except Exception as exc: self.send_json({"error":str(exc)},400)

if __name__=='__main__':
    port=int(os.environ.get('PORT', sys.argv[1] if len(sys.argv)>1 else 8000))
    host=os.environ.get('HOST','0.0.0.0')
    print(f'DNS Guard listening on {host}:{port}')
    ThreadingHTTPServer((host,port),Handler).serve_forever()


