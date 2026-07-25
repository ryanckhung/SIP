# SIP Server

Lightweight LAN SIP registrar in Python. Handles REGISTER, INVITE (proxy & B2BUA), BYE, CANCEL, OPTIONS.

## Usage
python3 sip_server.py --port 5061 --host 192.168.68.56

## Features
- Zero dependencies (stdlib only)
- Phone-to-phone proxy mode (RTP flows direct)
- External B2BUA mode (responses routed through server)
- AOR normalization
- No authentication (LAN-only design)

## Configure SIP Phones
- Registrar: <server-ip>
- Port: 5061
- Transport: UDP
- Username: any (e.g. 101, 102)
- Password: blank

