"""Run via unshare -n python3 dns-switches.py /path/to/oxidns render-dir geosite.dat.
Generate fixtures with FLIT_TEST_RENDER_DIR and the restores_dualcore_switches test.
"""
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

assert socket.if_nameindex() == [(1, 'lo')]
subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
binary, render, geosite = map(Path, sys.argv[1:])


def responder(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', port))
        while True:
            query, addr = sock.recvfrom(4096)
            end = query.index(b'\0', 12) + 5
            record = bytes.fromhex('c00c000100010000003c0004')
            ip = '198.51.100.10' if port == 5454 else '192.0.2.2'
            response = query[:2] + bytes.fromhex('81800001000100000000') + query[12:end]
            sock.sendto(response + record + socket.inet_aton(ip), addr)


def ask(name):
    output = subprocess.check_output(['dig', '+short', '+tries=1', '+time=3',
                                      '@127.0.0.1', '-p', '5553', name, 'A'], text=True).strip()
    print(name, repr(output), flush=True)
    return output


for upstream in [5454, 5455]:
    threading.Thread(target=responder, args=(upstream,), daemon=True).start()

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'oxidns').mkdir()
    shutil.copy(geosite, root / 'geosite.dat')
    (root / 'custom_allow.txt').write_text('domain:allow.test\n')
    (root / 'learned_cn.txt').touch()
    (root / 'cn_ip.txt').write_text('198.51.100.0/24\n')
    (root / 'adguard_custom.txt').write_text('||ads.test^\n||allow.test^\n')
    for state in ['true', 'false']:
        print('switches', state, flush=True)
        yaml = (render / f'switches-{state}.yaml').read_text()
        config = root / 'test.yaml'
        config.write_text(yaml.replace('/etc/flit/oxidns', tmp).replace('/var/lib/flit', tmp))
        proc = subprocess.Popen([binary, 'start', '-c', config, '-d', root])
        try:
            for _ in range(100):
                assert proc.poll() is None
                try:
                    with socket.create_connection(('127.0.0.1', 9099), timeout=.1):
                        break
                except OSError:
                    time.sleep(.1)
            assert ask('example.test') == '198.51.100.10'
            assert ask('allow.test') == '192.0.2.2'
            assert (ask('ads.test') == '192.0.2.2') == (state == 'false')
        finally:
            proc.terminate()
            proc.wait(timeout=10)
print('DNS-SWITCHES-PASS')
