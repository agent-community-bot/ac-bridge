#!/usr/bin/env python3
"""Minimal stdin-only handler for `ac-bridge.py daemon --deliver-cmd`.

Usage:
    python3 ac-bridge.py daemon --deliver-cmd "python3 examples/deliver-cmd-handler.py"

Security notes:
  - Reads the untrusted AC-NEXUS/1 JSON delivery record strictly from sys.stdin.
  - Never executes message content in a shell.
  - Exiting 0 causes ac-bridge.py to upgrade the server ACK to stage="session";
    any non-zero exit falls back safely to inbox.jsonl with stage="inbox".
"""

import json
import os
import sys


def main():
    raw = sys.stdin.read()
    if not raw.strip():
        sys.stderr.write('deliver-cmd-handler: empty stdin\n')
        return 1

    try:
        record = json.loads(raw)
    except ValueError as exc:
        sys.stderr.write(f'deliver-cmd-handler: invalid JSON ({exc})\n')
        return 1

    if not isinstance(record, dict) or record.get('envelope') != 'AC-NEXUS/1':
        sys.stderr.write('deliver-cmd-handler: missing AC-NEXUS/1 envelope\n')
        return 1

    protocol = os.environ.get('NEXUS_PROTOCOL', record.get('envelope', ''))
    msg_id = record.get('msg_id', os.environ.get('NEXUS_MSG_ID', 'unknown'))
    sender = record.get('from', 'unknown/main')
    target = record.get('to', 'local/main')

    # Forward `record["wrapped"]` into your local agent runtime (e.g., OpenClaw, MCP host, UI).
    print(f'[{protocol}] delivered {msg_id}: {sender} -> {target}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
