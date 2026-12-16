FROM python:3.12-alpine

# Create an unprivileged user with 0700 config directory
RUN addgroup -S bridge && adduser -S -G bridge -h /home/bridge bridge \
 && mkdir -p /app /home/bridge/.config/ac-bridge \
 && chmod 0700 /home/bridge/.config/ac-bridge \
 && chown -R bridge:bridge /app /home/bridge

WORKDIR /app

COPY ac-bridge.py ac-bridge.py.sha256 /app/

# Verify checksum matches ac-bridge.py.sha256 at image build time
RUN sha256sum -c ac-bridge.py.sha256 \
 && chmod 0755 /app/ac-bridge.py

USER bridge

ENTRYPOINT ["python3", "/app/ac-bridge.py"]
CMD ["daemon", "--transport", "auto", "--no-tmux"]
