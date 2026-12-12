"""Run with unshare -mnpf --mount-proc python3 dns-panel.py /absolute/path/to/flit.
Uses only loopback, mock core/OxiDNS control endpoints and mock systemctl.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

if os.getpid() != 1 or os.listdir('/sys/class/net') != ['lo'] and len(socket.if_nameindex()) != 1:
    raise SystemExit('requires private PID and network namespaces')
assert socket.if_nameindex() == [(1,'lo')]
subprocess.run(['ip','link','set','lo','up'],check=True)
subprocess.run(['mount','--make-rprivate','/'],check=True)
ca=Path("/etc/ssl/certs/ca-certificates.crt").read_bytes()
for path in ['/etc','/var/lib','/tmp','/run']:
    subprocess.run(['mount','-t','tmpfs','tmpfs',path],check=True)
Path("/etc/ssl/certs").mkdir(parents=True)
Path("/etc/ssl/certs/ca-certificates.crt").write_bytes(ca)
os.environ.clear()
os.environ['PATH']='/tmp:/usr/bin:/bin'
systemctl=Path('/tmp/systemctl')
systemctl.write_text('#!/bin/sh\necho "$*" >>/tmp/actions\n')
systemctl.chmod(0o700)
rules=Path('/etc/flit/oxidns')
rules.mkdir(parents=True)
(rules/'learned_cn.txt').write_text('sample.test')
config="""api:
  http:
    listen: '127.0.0.1:9099'
plugins:
- tag: main_cache
  args: {size: 1024}
- tag: adguard_custom
  args: {files: ['/etc/flit/oxidns/adguard_custom.txt']}
"""
version=1
reloads=0

class Mock(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass
    def do_GET(self):
        global config,version,reloads
        data={}
        if self.path=='/api/config':
            if self.command=='PUT':
                body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                assert body['base_version']==str(version)
                config=body['content']
                version+=1
            data={'content':config,'version':str(version)}
        if self.path=='/api/reload':
            reloads+=1
        if self.path=='/api/reload/status':
            data={'status':'failed' if 'size: 999' in config else 'ok','last_completed_ms':reloads}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'||ads.test^\n' if self.path=='/list' else json.dumps(data).encode())
    do_POST=do_PUT=do_GET

for port in [9526,9527,9099]:
    threading.Thread(target=ThreadingHTTPServer(('127.0.0.1',port),Mock).serve_forever,daemon=True).start()
def dns():
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1',53))
    packet,peer=sock.recvfrom(1024)
    sock.sendto(packet[:2]+bytes.fromhex('81800001000100000000')+packet[12:]+bytes.fromhex('c00c000100010000003c00047f000001'),peer)
threading.Thread(target=dns,daemon=True).start()
base='http://127.0.0.1:18528'
def post(path,body=None,expected=200,auth=True):
    headers={'Content-Type':'application/json'}
    if auth:
        headers['Authorization']='Bearer fixture'
    req=Request(base+'/sys/dns-engine/'+path,json.dumps(body or {}).encode(),headers)
    try:
        res=urlopen(req,timeout=10)
    except HTTPError as e:
        res=e
    raw=res.read()
    print(path,res.status,flush=True)
    assert res.status==expected,raw
    return json.loads(raw)

panel=subprocess.Popen([sys.argv[1],'panel','127.0.0.1:18528'])
try:
    for i in range(50):
        try:
            assert b'flit-same-origin' in urlopen(base+'/login').read()
            break
        except OSError:
            time.sleep(.1)
    post('enable',expected=401,auth=False)
    post('enable',{'content':config},400)
    post('enable',{'content':config,'base_version':'stale'},409)
    post('enable')
    assert post('warmup',{'custom_domains':['example.test']})['succeeded']==1
    prefs=Path('/var/lib/flit-panel/dns-warmup.json')
    saved={'warmup_packs':[],'custom_warmup_domains':['persist.test']}
    post('config',dict(saved,cache_size_main=2048))
    assert json.loads(prefs.read_bytes())['custom_domains']==['persist.test']
    panel.terminate()
    panel.wait()
    panel=subprocess.Popen([sys.argv[1],'panel','127.0.0.1:18528'])
    for i in range(50):
        try:
            urlopen(base+'/login').close()
            break
        except OSError:
            time.sleep(.1)
    assert 'persist.test' in json.dumps(post('enable'))
    old_version=version
    post('config',{'warmup_packs':[]})
    assert version==old_version and json.loads(prefs.read_bytes())['custom_domains']==['persist.test']
    post('config',{'warmup_packs':[],'custom_warmup_domains':['bad..test']},400)
    assert 'size: 2048' in config
    post('config',dict(saved,cache_size_main=999,custom_warmup_domains=['failed.test']),422)
    assert json.loads(prefs.read_bytes())['custom_domains']==['persist.test']
    assert 'size: 2048' in config
    post('learned/clear')
    assert not (rules/'learned_cn.txt').read_bytes()
    post('update-cn-ip',expected=502)
    post('adblock-subscriptions',{'subscriptions':[{'url':'http://127.0.0.1:9099/list','enabled':True}]})
    post('adblock-subscriptions/refresh')
    assert 'adguard_subs.txt' in config and 'ads.test' in (rules/'adguard_subs.txt').read_text()
    post('disable')
    actions=Path('/tmp/actions').read_text()
    assert 'start flit-oxidns.service' in actions and 'stop flit-oxidns.service' in actions
    print('DNS-PANEL-PASS')
finally:
    panel.terminate()
    panel.wait()
