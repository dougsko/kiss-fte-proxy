# KISS FTE Proxy

A Python proxy that bridges a TCP KISS upstream (default `127.0.0.1:8001`) to a Direwolf/TNC KISS port (default `127.0.0.1:8002`). It applies **observation-based FTE encoding** (format-transforming encryption) to payloads and wraps them in plausible cover traffic (BBS/APRS, HTTP, Telnet) over AX.25 UI frames.

## Features

- **KISS ↔ TCP bridging** — transparent frame forwarding
- **FTE always enabled** — payload bits encoded into observed protocol vocabularies (from `samples/*.json`)
- **Multiple cover protocols** — BBS/APRS (`bbs`), HTTP (`http`), Telnet (`telnet`), or rotating (`rotate`)
- **Automatic chunking/reassembly** — FTE capacity per chunk: HTTP 15 B, Telnet 6 B, BBS 5 B; 255-chunk max per frame
- **AX.25 UI framing + KISS escape/unescape** — correct FEND/FESC handling
- **Optional ChaCha20 encryption** — `--encrypt --key PASSPHRASE` or `CHACHA20_KEY` env var

## Quick Start (Python)

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Plain FTE (BBS cover)
python3 kiss-bbs-fte.py

# Different cover protocol
python3 kiss-bbs-fte.py --cover http --max-cover-msg 200
```

Configure via environment variables or CLI flags:
```
APP_HOST=127.0.0.1  APP_PORT=8001
TNC_HOST=127.0.0.1  TNC_PORT=8002
SRC_CALL=NODE1-1    DST_CALL=BBS-1
COVER_PROTO=bbs     MAX_COVER_MSG=200
BBS_NARRATOR=bbs7plus  (or aprs)
```

## Run via Container

```bash
podman pull ghcr.io/dougsko/kiss-fte-proxy:latest

# Host networking (typical: Direwolf on host)
podman run --rm --network host \
  -e APP_HOST=127.0.0.1 -e APP_PORT=8001 \
  -e TNC_HOST=127.0.0.1 -e TNC_PORT=8002 \
  -e SRC_CALL=NODEA-1 -e DST_CALL=NODEB-1 \
  ghcr.io/dougsko/kiss-fte-proxy:latest
```

## Run via Quadlet (systemd)

```bash
mkdir -p ~/.config/containers/systemd/
cp quadlet/kiss-fte-proxy.container ~/.config/containers/systemd/
mkdir -p /etc/kiss-fte-proxy/
cp quadlet/kiss-fte-proxy.env.example /etc/kiss-fte-proxy/kiss-fte-proxy.env
systemctl --user daemon-reload
systemctl --user enable --now kiss-fte-proxy.service
```

## Requirements

- Python 3.8+
- `pip install -r requirements.txt` (cryptography)