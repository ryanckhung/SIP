#!/usr/bin/env python3
"""
SIP Registrar — lightweight LAN SIP server.
Handles REGISTER, OPTIONS, INVITE (basic relay), BYE, CANCEL.
UDP port 5060. Stores registrations in-memory.

Usage: python3 sip_server.py [--port 5060] [--host 0.0.0.0]
"""
import socket
import re
import time
import threading
import argparse
from dataclasses import dataclass, field
from typing import Optional

# ─── SIP parsing ────────────────────────────────────────────────────────

def parse_sip(msg: bytes) -> dict:
    """Parse a SIP message into a dict. Minimal but RFC-compliant enough."""
    text = msg.decode("utf-8", errors="replace")
    lines = text.split("\r\n")

    result = {
        "raw": text,
        "headers": {},
        "body": "",
    }

    if not lines:
        return result

    # Request line or status line
    first = lines[0]
    parts = first.split(" ")
    if len(parts) >= 3 and parts[2].startswith("SIP"):
        result["method"] = parts[0]
        result["request_uri"] = parts[1]
        result["sip_version"] = parts[2]
    elif len(parts) >= 2 and parts[0].startswith("SIP"):
        result["status_code"] = parts[1]

    # Headers
    i = 1
    while i < len(lines):
        line = lines[i]
        if line == "":
            i += 1
            break

        # Header continuation (folded line)
        while i + 1 < len(lines) and lines[i + 1].startswith((" ", "\t")):
            i += 1
            line += " " + lines[i].lstrip()

        if ":" in line:
            key, _, value = line.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if key in result["headers"]:
                if isinstance(result["headers"][key], list):
                    result["headers"][key].append(value)
                else:
                    result["headers"][key] = [result["headers"][key], value]
            else:
                result["headers"][key] = value
        i += 1

    # Body
    if i < len(lines):
        result["body"] = "\r\n".join(lines[i:])

    # Extract Call-ID, From, To, CSeq
    result["call_id"] = result["headers"].get("call-id", "")
    result["cseq"] = result["headers"].get("cseq", "")

    # From: "Display" <sip:user@host>;tag=xxx
    from_hdr = result["headers"].get("from", "")
    result["from_uri"] = _extract_uri(from_hdr)
    result["from_tag"] = _extract_param(from_hdr, "tag")

    # To: "Display" <sip:user@host>;tag=xxx
    to_hdr = result["headers"].get("to", "")
    result["to_uri"] = _extract_uri(to_hdr)
    result["to_tag"] = _extract_param(to_hdr, "tag")

    # Contact
    contact = result["headers"].get("contact", "")
    if isinstance(contact, list):
        contact = contact[0]
    result["contact_uri"] = _extract_uri(contact)
    result["contact_addr"] = None
    if result["contact_uri"]:
        result["contact_addr"] = _uri_to_addr(result["contact_uri"])

    # Via
    via = result["headers"].get("via", "")
    if via:
        if isinstance(via, list):
            via = via[0]
        result["via_branch"] = _extract_param(via, "branch")
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)(?::(\d+))?", via)
        if m:
            result["via_addr"] = (m.group(1), int(m.group(2) or 5060))

    # Expires
    expires = result["headers"].get("expires", "")
    try:
        result["expires"] = int(expires)
    except (ValueError, TypeError):
        result["expires"] = 3600

    # Content-Length
    cl = result["headers"].get("content-length", "0")
    try:
        result["content_length"] = int(cl)
    except (ValueError, TypeError):
        result["content_length"] = 0

    return result


def _extract_uri(header: str) -> str:
    """Extract sip:user@host from a header like '"Bob" <sip:bob@host>'."""
    m = re.search(r"<([^>]+)>", header)
    if m:
        return m.group(1)
    # No angle brackets — the whole thing might be the URI
    if header.startswith("sip:") or header.startswith("sips:"):
        return header.split(";")[0].strip()
    return header.strip()


def _normalize_aor(uri: str) -> str:
    """Normalize SIP AOR: strip port and URI params for consistent lookups.
    sip:101@example.com:5061;transport=UDP -> sip:101@example.com
    sip:101@host.local -> sip:101@host.local
    """
    if not uri:
        return uri
    # Strip sip:/sips: prefix
    scheme = ""
    if uri.startswith("sips:"):
        scheme = "sips:"
        rest = uri[5:]
    elif uri.startswith("sip:"):
        scheme = "sip:"
        rest = uri[4:]
    else:
        rest = uri

    # Strip URI params (after ;)
    if ";" in rest:
        rest = rest.split(";")[0]

    # Strip port (:5060, :5061, etc.)
    userhost = rest
    if "@" in rest:
        user, hostport = rest.split("@", 1)
        # Strip port from host
        if ":" in hostport and not hostport.startswith("["):
            host = hostport.rsplit(":", 1)[0]
        else:
            host = hostport
        userhost = f"{user}@{host}"
    else:
        # No @ — just strip port from the whole thing
        if ":" in rest and not rest.startswith("["):
            userhost = rest.rsplit(":", 1)[0]

    return scheme + userhost


def _extract_param(header: str, param: str) -> str:
    """Extract a parameter like tag=xxx from a header."""
    m = re.search(rf"{param}=([^;>\s]+)", header, re.IGNORECASE)
    return m.group(1) if m else ""


def _uri_to_addr(uri: str) -> Optional[tuple]:
    """Convert sip:user@host:port to (host, port) tuple."""
    m = re.match(r"sips?:([^@]+)@([^:;]+)(?::(\d+))?", uri)
    if m:
        host = m.group(2)
        port = int(m.group(3) or 5060)
        return (host, port)
    return None


# ─── Registration store ─────────────────────────────────────────────────

@dataclass
class Registration:
    aor: str           # Address of Record: sip:user@domain
    contact: str       # Contact URI
    contact_addr: tuple  # (host, port)
    call_id: str
    cseq: int
    expires: int
    registered_at: float
    user_agent: str = ""


class Registrar:
    def __init__(self):
        self._lock = threading.Lock()
        self._registrations: dict[str, Registration] = {}  # keyed by AOR

    def register(self, aor: str, contact: str, contact_addr: tuple,
                 call_id: str, cseq: int, expires: int,
                 user_agent: str = "") -> int:
        """Register or refresh. Returns actual expiry seconds."""
        with self._lock:
            if expires == 0:
                # De-register
                self._registrations.pop(aor, None)
                return 0
            self._registrations[aor] = Registration(
                aor=aor,
                contact=contact,
                contact_addr=contact_addr,
                call_id=call_id,
                cseq=cseq,
                expires=expires,
                registered_at=time.time(),
                user_agent=user_agent,
            )
            return expires

    def lookup(self, aor: str) -> Optional[Registration]:
        with self._lock:
            reg = self._registrations.get(aor)
            if reg and time.time() - reg.registered_at > reg.expires:
                del self._registrations[aor]
                return None
            return reg

    def list_all(self) -> list[Registration]:
        with self._lock:
            now = time.time()
            expired = [a for a, r in self._registrations.items()
                       if now - r.registered_at > r.expires]
            for a in expired:
                del self._registrations[a]
            return list(self._registrations.values())


# ─── SIP response builder ───────────────────────────────────────────────

def build_response(method: str, status: int, parsed: dict,
                   extra_headers: dict = None,
                   contact: str = None,
                   expires: int = None) -> bytes:
    """Build a SIP response message."""
    reasons = {
        100: "Trying", 180: "Ringing",
        200: "OK", 401: "Unauthorized",
        404: "Not Found", 405: "Method Not Allowed",
        480: "Temporarily Unavailable", 486: "Busy Here",
        487: "Request Terminated", 500: "Server Internal Error",
        501: "Not Implemented", 603: "Decline",
    }
    reason = reasons.get(status, "OK")

    # Build Via stack — echo back all Via headers
    via_hdr = parsed["headers"].get("via", "")
    if isinstance(via_hdr, list):
        via_lines = "\r\n".join(f"Via: {v}" for v in via_hdr)
    else:
        via_lines = f"Via: {via_hdr}"

    lines = [
        f"SIP/2.0 {status} {reason}",
        via_lines,
    ]

    # From / To
    from_hdr = parsed["headers"].get("from", "")
    to_hdr = parsed["headers"].get("to", "")
    lines.append(f"From: {from_hdr}")
    # Add tag to To if not present
    if "tag=" not in to_hdr.lower():
        to_tag = f"tag={int(time.time() * 1000) % 1000000}"
        if ">" in to_hdr:
            to_hdr = to_hdr.replace(">", f";{to_tag}>")
        else:
            to_hdr = f"{to_hdr};{to_tag}"
    lines.append(f"To: {to_hdr}")
    lines.append(f"Call-ID: {parsed['call_id']}")
    lines.append(f"CSeq: {parsed['cseq']}")

    # Contact
    if contact:
        lines.append(f"Contact: <{contact}>")
    if expires is not None:
        lines.append(f"Expires: {expires}")

    # Extra headers
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")

    lines.extend(["Server: SIP-Registrar/1.0", "Content-Length: 0", "", ""])
    return "\r\n".join(lines).encode("utf-8")


# ─── Server ─────────────────────────────────────────────────────────────

class SIPServer:
    def __init__(self, host: str = "0.0.0.0", port: int = 5060):
        self.host = host
        self.port = port
        self.domain = socket.gethostname()
        self.registrar = Registrar()
        self.sock: Optional[socket.socket] = None

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.sock.bind((self.host, self.port))
        print(f"[SIP] Listening on UDP {self.host}:{self.port}")
        print(f"[SIP] Domain: {self.domain}")
        print(f"[SIP] Ready — phones can register to sip:<user>@{self.domain}")

        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
                threading.Thread(target=self._handle, args=(data, addr),
                                 daemon=True).start()
            except KeyboardInterrupt:
                break
            except Exception as e:
                print(f"[SIP] recv error: {e}")

    def _handle(self, data: bytes, addr: tuple):
        try:
            parsed = parse_sip(data)
            method = parsed.get("method", "")

            # Handle SIP responses (1xx, 2xx, 3xx, 4xx, 5xx, 6xx)
            if not method:
                self._relay_response(parsed, addr, data)
                return

            if method == "REGISTER":
                self._handle_register(parsed, addr)
            elif method == "OPTIONS":
                self._handle_options(parsed, addr)
            elif method == "INVITE":
                self._handle_invite(parsed, addr)
            elif method == "BYE":
                self._handle_relay_bye(parsed, addr)
            elif method == "CANCEL":
                self._handle_cancel(parsed, addr)
            elif method == "ACK":
                self._handle_ack(parsed, addr)
            else:
                resp = build_response(method, 501, parsed)
                self.sock.sendto(resp, addr)
                print(f"[SIP] {method} -> 501 Not Implemented from {addr}")
        except Exception as e:
            print(f"[SIP] Error handling {addr}: {e}")
            import traceback; traceback.print_exc()

    def _handle_register(self, parsed: dict, addr: tuple):
        aor = _normalize_aor(parsed["to_uri"])
        contact_uri = parsed.get("contact_uri", "")
        contact_addr = parsed.get("contact_addr")
        if contact_addr:
            # Override with actual source address (NAT-safe)
            contact_addr = (addr[0], contact_addr[1])
        else:
            contact_addr = addr
        expires = parsed.get("expires", 3600)
        call_id = parsed["call_id"]
        cseq_str = parsed["cseq"].split()[0] if parsed["cseq"] else "0"
        try:
            cseq = int(cseq_str)
        except ValueError:
            cseq = 0
        ua = parsed["headers"].get("user-agent", "")

        actual_expires = self.registrar.register(
            aor, contact_uri, contact_addr, call_id, cseq, expires, ua
        )

        verb = "de-register" if expires == 0 else "register"
        print(f"[SIP] {verb.upper()}: {aor} -> {contact_addr} (expires={actual_expires}s) [{ua}]")

        contact_hdr = f"<{aor}>;expires={actual_expires}" if actual_expires else None
        resp = build_response("REGISTER", 200, parsed,
                              contact=contact_hdr,
                              expires=actual_expires)
        self.sock.sendto(resp, addr)

    def _handle_options(self, parsed: dict, addr: tuple):
        resp = build_response("OPTIONS", 200, parsed, extra_headers={
            "Allow": "INVITE, ACK, CANCEL, BYE, REGISTER, OPTIONS, NOTIFY",
            "Accept": "application/sdp",
        })
        self.sock.sendto(resp, addr)
        print(f"[SIP] OPTIONS -> 200 OK from {addr}")

    def _is_registered(self, addr: tuple) -> bool:
        """Check if an IP:port belongs to any registered phone."""
        for reg in self.registrar.list_all():
            if reg.contact_addr and reg.contact_addr[0] == addr[0]:
                return True
        return False

    def _handle_invite(self, parsed: dict, addr: tuple):
        """Relay INVITE to the registered contact of the callee.
        Uses stateless proxy for phone-to-phone LAN calls (RTP flows directly).
        Uses B2BUA for external callers (responses route through server)."""
        to_uri = _normalize_aor(parsed["to_uri"])
        reg = self.registrar.lookup(to_uri)
        if not reg:
            resp = build_response("INVITE", 404, parsed)
            self.sock.sendto(resp, addr)
            print(f"[SIP] INVITE {to_uri} -> 404 Not Found from {addr}")
            return

        caller_is_phone = self._is_registered(addr)
        mode = "proxy" if caller_is_phone else "B2BUA"
        print(f"[SIP] INVITE {parsed.get('from_uri','?')} -> {to_uri} "
              f"(relay to {reg.contact_addr}, {mode})")

        # Send 100 Trying to caller
        trying = build_response("INVITE", 100, parsed)
        self.sock.sendto(trying, addr)

        # Store call state for relay
        call_id = parsed["call_id"]
        self._calls = getattr(self, "_calls", {})
        self._calls[call_id] = {
            "caller_addr": addr,
            "callee_addr": reg.contact_addr,
            "b2bua": not caller_is_phone,
        }

        if caller_is_phone:
            # Stateless proxy: forward raw INVITE untouched.
            # Responses come back to us (Zoiper replies to source addr),
            # but we relay them to caller via _relay_response.
            self.sock.sendto(parsed["raw"].encode("utf-8"), reg.contact_addr)
        else:
            # B2BUA: insert server Via so responses route through us
            raw = parsed["raw"]
            server_via = f"SIP/2.0/UDP {self.host}:{self.port};branch=z9hG4bK-srv-{call_id[-8:]}"
            lines = raw.split("\r\n")
            new_lines = [lines[0]]
            new_lines.append(f"Via: {server_via}")
            for line in lines[1:]:
                if line.lower().startswith("via:"):
                    continue
                new_lines.append(line)
            modified = "\r\n".join(new_lines)
            self.sock.sendto(modified.encode("utf-8"), reg.contact_addr)

    def _relay_response(self, parsed: dict, addr: tuple, raw: bytes):
        """Relay SIP responses (180 Ringing, 200 OK, etc.) back to the caller."""
        call_id = parsed.get("call_id", "")
        calls = getattr(self, "_calls", {})
        call = calls.get(call_id)
        if not call:
            print(f"[SIP] Response for unknown call {call_id}: {parsed.get('status_code','?')}")
            return

        status = parsed.get("status_code", "?")
        print(f"[SIP] Relay {status} to caller {call['caller_addr']}")

        # Rebuild response: strip our server Via, keep original Via
        text = raw.decode("utf-8", errors="replace")
        lines = text.split("\r\n")
        new_lines = [lines[0]]  # Status line
        for line in lines[1:]:
            if line.lower().startswith("via:") and "srv-" in line:
                continue  # strip server Via
            new_lines.append(line)
        modified = "\r\n".join(new_lines)

        self.sock.sendto(modified.encode("utf-8"), call["caller_addr"])

        # Keep call alive after 200 OK — wait for BYE to clean up
        # (don't delete — retransmissions need the state)

    def _handle_ack(self, parsed: dict, addr: tuple):
        """Relay ACK between parties."""
        call_id = parsed.get("call_id", "")
        calls = getattr(self, "_calls", {})
        call = calls.get(call_id)
        if call:
            # Determine direction: ACK from caller -> callee or vice versa
            if addr == call.get("caller_addr"):
                print(f"[SIP] ACK caller -> callee")
                # Rebuild with server Via
                raw = parsed["raw"]
                server_via = f"SIP/2.0/UDP {self.host}:{self.port};branch=z9hG4bK-srv-ack-{call_id[-8:]}"
                lines = raw.split("\r\n")
                new_lines = [lines[0]]
                new_lines.append(f"Via: {server_via}")
                for line in lines[1:]:
                    if line.lower().startswith("via:"):
                        continue
                    new_lines.append(line)
                modified = "\r\n".join(new_lines)
                self.sock.sendto(modified.encode("utf-8"), call["callee_addr"])
            else:
                print(f"[SIP] ACK callee -> caller")
                raw = parsed["raw"]
                lines = raw.split("\r\n")
                new_lines = [lines[0]]
                for line in lines[1:]:
                    if line.lower().startswith("via:") and "srv-" in line:
                        continue
                    new_lines.append(line)
                modified = "\r\n".join(new_lines)
                self.sock.sendto(modified.encode("utf-8"), call["caller_addr"])

    def _handle_relay_bye(self, parsed: dict, addr: tuple):
        """Relay BYE to the other party (B2BUA) and clean up call state."""
        call_id = parsed.get("call_id", "")
        calls = getattr(self, "_calls", {})
        call = calls.pop(call_id, None)

        if call:
            # Determine which way to relay
            if addr == call.get("caller_addr"):
                target = call.get("callee_addr")
                print(f"[SIP] BYE caller -> callee {target}")
            else:
                target = call.get("caller_addr")
                print(f"[SIP] BYE callee -> caller {target}")
            if target:
                # Rebuild BYE with server Via so response routes through us
                raw = parsed["raw"]
                server_via = f"SIP/2.0/UDP {self.host}:{self.port};branch=z9hG4bK-srv-bye-{call_id[-8:]}"
                lines = raw.split("\r\n")
                new_lines = [lines[0]]
                new_lines.append(f"Via: {server_via}")
                for line in lines[1:]:
                    if line.lower().startswith("via:"):
                        continue
                    new_lines.append(line)
                modified = "\r\n".join(new_lines)
                self.sock.sendto(modified.encode("utf-8"), target)

        resp = build_response("BYE", 200, parsed)
        self.sock.sendto(resp, addr)

    def _handle_cancel(self, parsed: dict, addr: tuple):
        to_uri = _normalize_aor(parsed["to_uri"])
        reg = self.registrar.lookup(to_uri)
        if reg:
            self.sock.sendto(parsed["raw"].encode("utf-8"), reg.contact_addr)
        resp = build_response("CANCEL", 200, parsed)
        self.sock.sendto(resp, addr)


# ─── CLI ────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SIP Registrar")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5060)
    args = parser.parse_args()

    server = SIPServer(host=args.host, port=args.port)
    try:
        server.start()
    except KeyboardInterrupt:
        print("\n[SIP] Shutting down.")
    except PermissionError:
        print("ERROR: Port 5060 requires root (privileged port). Use --port 5061 or sudo.")
        import sys; sys.exit(1)


if __name__ == "__main__":
    main()
