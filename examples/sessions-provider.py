#!/usr/bin/env python3
"""Minimal dynamic `--sessions-cmd` provider emitting 4-tier-LRU session JSON.

Usage:
    python3 ac-bridge.py daemon \
      --sessions-cmd "python3 examples/sessions-provider.py" \
      --sessions-interval 15 \
      --hide-pattern "cron-*"

Replace the sample list below with your local runtime's session discovery logic
(for example, inspecting running Claude Code, Codex, or worker processes).
"""

import json
import os
import time


def main():
    now_ms = int(time.time() * 1000)
    sessions = [
        {
            'name': 'main',
            'status': 'idle',
            'cwd': os.getcwd(),
            'tool': 'claude-code',
            'summary': 'Interactive coding session ready for tasks',
            'updated_at': now_ms,
        },
        {
            'name': 'cron-nightly',
            'status': 'running',
            'tool': 'cron',
            'hidden': True,
            'summary': 'Background scheduled regression check',
            'updated_at': now_ms - 60_000,
        },
    ]
    print(json.dumps(sessions, ensure_ascii=False))


if __name__ == '__main__':
    main()
