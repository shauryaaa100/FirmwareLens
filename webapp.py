#!/usr/bin/env python3
"""Dependency-free browser UI for FirmwareLens. Binds to loopback only.

Usage: python3 webapp.py [--port 8765]
"""
from __future__ import annotations
import argparse
import base64
from email.parser import BytesParser
from email import policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

from engine import analyze, markdown_report, json_report

MAX_BODY = 512 * 1024 * 1024 + 25 * 1024 * 1024

PAGE = Path(__file__).with_name('index.html').read_text(encoding='utf-8')


class Handler(BaseHTTPRequestHandler):
    def respond(self, status, content, mimetype):
        data=content.encode('utf-8') if isinstance(content,str) else content
        self.send_response(status)
        self.send_header('Content-Type',mimetype)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(data)

    def json_error(self, status, msg):
        self.respond(status,json.dumps({'error':msg}),'application/json; charset=utf-8')

    def do_GET(self):
        if self.path in ('/','/index.html'):
            self.respond(200,PAGE,'text/html; charset=utf-8')
        elif self.path=='/health':
            self.respond(200,json.dumps({'service':'FirmwareLens','ok':True}),'application/json')
        else:
            self.json_error(404,'Not found')

    def do_POST(self):
        if self.path!='/api/analyze':
            return self.json_error(404,'Not found')
        try:
            length=int(self.headers.get('Content-Length','0'))
            content_type=self.headers.get('Content-Type','')
            if length<64 or length>MAX_BODY or not content_type.lower().startswith('multipart/form-data'):
                return self.json_error(413,'Invalid request, unsupported content type, or upload exceeds limit')
            raw=self.rfile.read(length)
            mimemsg=BytesParser(policy=policy.default).parsebytes(
                b'MIME-Version: 1.0\r\nContent-Type: '+content_type.encode('latin1','replace')+
                b'\r\n\r\n'+raw)
            if not mimemsg.is_multipart():
                return self.json_error(400,'Multipart body is missing or malformed')
            files={}
            for part in mimemsg.iter_parts():
                name=part.get_param('name',header='content-disposition')
                if name not in ('firmware','bootlog','decompiled'):
                    continue
                payload=part.get_payload(decode=True)
                if payload is None:
                    continue
                files[name]=(part.get_filename() or name,payload)
            if 'firmware' not in files:
                return self.json_error(400,'Firmware image is required')
            name, blob=files['firmware']
            if len(blob)>512*1024*1024:
                return self.json_error(413,'Firmware image exceeds 512 MiB limit')
            for key in ('bootlog','decompiled'):
                if key in files and len(files[key][1])>16*1024*1024:
                    return self.json_error(413,'Optional text file exceeds 16 MiB limit')
            log=files['bootlog'][1].decode('utf-8','replace') if 'bootlog' in files else None
            code=files['decompiled'][1].decode('utf-8','replace') if 'decompiled' in files else None
            result=analyze(blob,name,log,code)
            md=markdown_report(result)
            js=json_report(result)
            mem=BytesIO()
            with ZipFile(mem,'w',ZIP_DEFLATED) as z:
                z.writestr('findings_report.md',md)
                z.writestr('results.json',js)
                z.writestr('README.txt','FirmwareLens report only; original binary not included.\n')
            resultdata={'report':result,'markdown':md,
                        'zip_base64':base64.b64encode(mem.getvalue()).decode('ascii')}
            self.respond(200,json.dumps(resultdata,ensure_ascii=False),'application/json; charset=utf-8')
        except (ValueError,MemoryError,RuntimeError) as e:
            self.json_error(422,str(e)[:220])
        except Exception:
            # Avoid leaking local filesystem paths or other internal state.
            self.json_error(500,'Unexpected parser error. Try the CLI for diagnostic output.')

    def log_message(self,format,*args):
        # No uploaded filenames or content logged.
        if self.path=='/health':
            return
        super().log_message(format,*args)


def main():
    p=argparse.ArgumentParser(description='FirmwareLens zero-dependency local browser app')
    p.add_argument('--port',type=int,default=8765)
    args=p.parse_args()
    if not 1024<=args.port<=65535:
        p.error('port must be between 1024 and 65535')
    server=ThreadingHTTPServer(('127.0.0.1',args.port),Handler)
    print(f'FirmwareLens running locally: http://127.0.0.1:{args.port}')
    print('Open that address in your browser; Ctrl+C stops the server.')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nShutting down.')
    finally:
        server.server_close()


if __name__=='__main__':
    main()
