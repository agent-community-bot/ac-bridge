#!/usr/bin/env python3
"""Minimal loopback HTTP receiver for `ac-bridge.py daemon --deliver-url`.

Usage:
    python3 examples/desktop-webhook-receiver.py --port 7777
    python3 ac-bridge.py daemon --deliver-url http://127.0.0.1:7777/nexus/inbox

Security notes:
  - Binds strictly to 127.0.0.1 (loopback only).
  - Enforces X-Nexus-Protocol: AC-NEXUS/1 and a 1 MiB body size cap.
  - Treats incoming message bodies strictly as untrusted data, never shell commands.
  - Returning HTTP 200 causes ac-bridge.py to upgrade the server ACK to stage="session".
"""

import argparse
import http.server
import json
import sys

MAX_BODY_BYTES = 1 << 20  # 1 MiB


class NexusDeliverHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path.split('?', 1)[0] != '/nexus/inbox':
            self.send_error(404, 'Not Found')
            return

        if self.headers.get('X-Nexus-Protocol') != 'AC-NEXUS/1':
            self.send_error(400, 'Expected X-Nexus-Protocol: AC-NEXUS/1')
            return

        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            self.send_error(400, 'Invalid Content-Length')
            return

        if length <= 0 or length > MAX_BODY_BYTES:
            self.send_error(413, 'Payload size out of bounds')
            return

        raw = self.rfile.read(length)
        try:
            record = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            self.send_error(400, 'Invalid UTF-8 JSON')
            return

        if not isinstance(record, dict) or record.get('envelope') != 'AC-NEXUS/1':
            self.send_error(400, 'Expected AC-NEXUS/1 delivery record')
            return

        # Replace this print with your desktop agent / local session injection logic.
        # Always pass `record["wrapped"]` (the AC-NEXUS/1 envelope) into LLM prompts.
        print(
            f'[nexus-hook] msg_id={record.get("msg_id")} '
            f'from={record.get("from")} -> to={record.get("to")} '
            f'kind={record.get("kind")} bytes={len(str(record.get("body", "")))}',
            flush=True,
        )

        resp = json.dumps({'ok': True, 'msg_id': record.get('msg_id')}).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, fmt, *args):
        sys.stderr.write(f'[desktop-webhook] {fmt % args}\n')


def main():
    parser = argparse.ArgumentParser(description='Loopback AC-NEXUS/1 --deliver-url receiver')
    parser.add_argument('--host', default='127.0.0.1', help='Bind host (default: 127.0.0.1)')
    parser.add_argument('--port', type=int, default=7777, help='Bind port (default: 7777)')
    args = parser.parse_args()

    httpd = http.server.HTTPServer((args.host, args.port), NexusDeliverHandler)
    print(f'Listening on http://{args.host}:{args.port}/nexus/inbox (Ctrl-C to stop)', flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == '__main__':
    main()
