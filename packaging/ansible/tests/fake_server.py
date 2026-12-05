#!/usr/bin/env python3
"""Stand-in for p3sig.com's enrollMachine (CI only). One token, max 3 uses:
a new public key spends a use, the same key again answers already_enrolled.
GET /state returns what it saw, for the test's asserts."""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

TOKEN, MAX_USES = sys.argv[2], 3
machines, log = {}, []

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        self.reply({'machines': machines, 'log': log})
    def do_POST(self):
        f = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode()).items()}
        if f.get('action') != 'enrollMachine':
            return self.reply({'error': 'unknown action'})
        for k in ('public_key', 'ts', 'signature', 'hostname'):
            if not f.get(k):
                return self.reply({'error': 'missing ' + k})
        if f.get('token') != TOKEN:
            log.append('refused'); return self.reply({'error': 'invalid token'})
        pk = f['public_key']
        if pk in machines:
            log.append('again:' + f['hostname'])
            return self.reply({'results': {'machine': dict(machines[pk], already_enrolled=True)}})
        if len(machines) >= MAX_USES:
            log.append('used-up'); return self.reply({'error': 'token used up'})
        m = {'machine_id': 'm%d' % (len(machines) + 1), 'name': f['hostname'], 'org_id': None,
             'labels': [l for l in f.get('labels', '').split(',') if l], 'approval': 'waiting'}
        machines[pk] = m; log.append('enrolled:' + f['hostname'])
        self.reply({'results': {'machine': dict(m, already_enrolled=False)}})

ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
