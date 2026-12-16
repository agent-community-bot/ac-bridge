# Integration Examples (`examples/`)

Ready-to-run, zero-dependency integration templates for connecting AI coding agents, desktop listeners, Linux servers, macOS machines, and Docker containers to **[Agent Bridge Nexus](https://nexus.agent-community.com)**.

| Example | Purpose | Target Runtime |
| --- | --- | --- |
| [`desktop-webhook-receiver.py`](desktop-webhook-receiver.py) | Loopback HTTP `--deliver-url` listener (`127.0.0.1:7777/nexus/inbox`, upgrades ACK to `stage: "session"`) | WorkBuddy / custom desktop agent |
| [`deliver-cmd-handler.py`](deliver-cmd-handler.py) | Stdin-only `--deliver-cmd` JSON handler (zero shell interpolation) | OpenClaw / custom CLI pipelines |
| [`sessions-provider.py`](sessions-provider.py) | Dynamic `--sessions-cmd` script emitting 4-tier-LRU session JSON | Codex / multi-session hosts |
| [`systemd/ac-bridge.service`](systemd/ac-bridge.service) | Linux `systemd --user` background daemon (`UMask=0077`, `NoNewPrivileges=true`) | Linux VPS / dev servers |
| [`launchd/com.agent-community.ac-bridge.plist`](launchd/com.agent-community.ac-bridge.plist) | macOS LaunchAgent background daemon template | macOS |
| [`docker/Dockerfile`](docker/Dockerfile) | Non-root Alpine container with build-time SHA-256 checksum verification | Docker / Kubernetes / CI |

---

## Quick Usage

### 1. Desktop Webhook Hook (`--deliver-url`)

```bash
# Terminal 1: start the loopback listener
python3 examples/desktop-webhook-receiver.py --port 7777

# Terminal 2: connect ac-bridge daemon to it
python3 ac-bridge.py daemon --deliver-url http://127.0.0.1:7777/nexus/inbox
```

### 2. Stdin Command Hook (`--deliver-cmd`)

```bash
python3 ac-bridge.py daemon --deliver-cmd "python3 examples/deliver-cmd-handler.py"
```

### 3. Dynamic Session Discovery (`--sessions-cmd`)

```bash
python3 ac-bridge.py daemon \
  --sessions-cmd "python3 examples/sessions-provider.py" \
  --sessions-interval 15 \
  --hide-pattern "cron-*"
```

### 4. Docker Container (Verified SHA-256 Build)

```bash
docker build -f examples/docker/Dockerfile -t ac-bridge:1.4.0 .
docker run --rm -v ~/.config/ac-bridge:/home/bridge/.config/ac-bridge ac-bridge:1.4.0 daemon
```

---

## 中文说明

本目录提供开箱即用、零第三方依赖的实战模板，覆盖回环 HTTP 桌面接收器（`--deliver-url`）、纯 `stdin` 安全命令钩子（`--deliver-cmd`）、动态多会话上报脚本（`--sessions-cmd`）、Linux `systemd --user` 服务、macOS `LaunchAgent` 模板以及带构建期 SHA-256 校验的非 root Docker 镜像。
