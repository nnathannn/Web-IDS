#!/usr/bin/env python3

import argparse
import hashlib
import threading
import time
import hmac
import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from collections import defaultdict, deque
from pathlib import Path
from datetime import datetime, timezone

from scapy.all import IP, TCP, Raw, sniff

class PassiveStore:
    def __init__(self, ttl=300):
        self.ttl = ttl
        self.lock = threading.Lock()
        self.data = {}

    def put(self, key, fingerprint):
        with self.lock:
            self.data[key] = (time.time(), fingerprint)
            for k in [k for k, (t, _) in self.data.items() if time.time() - t > self.ttl]:
                del self.data[k]

    def get(self, key):
        with self.lock:
            v = self.data.get(key)

            if v is None:
                return None

            timestamp, fingerprint = v
            if time.time() - timestamp > self.ttl:
                del self.data[key]
                return None

            return fingerprint

passive = PassiveStore()

MALICIOUS_DB_FILE = Path(__file__).with_name("malicious_ja4.json")

def load_malicious_ja4():
    try:
        with MALICIOUS_DB_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)

        fingerprints = {}
        for entry in data.get("malicious_fingerprints", []):
            fingerprint = entry.get("ja4")

            if not fingerprint:
                continue

            fingerprints[fingerprint] = {
                "source": entry.get("source", "unknown"),
                "description": entry.get("description", "")
            }

        print(
            f"[IDS] Loaded {len(fingerprints)} malicious JA4 fingerprints",
            flush=True
        )
        return fingerprints
    except FileNotFoundError:
        print("[IDS] Malicious JA4 database not found", flush=True)
        return {}
    except (json.JSONDecodeError, OSError) as e:
        print(f"[IDS] Failed to load malicious JA4 database: {e}", flush=True)
        return {}

MALICIOUS_JA4 = load_malicious_ja4()

malicious_ja4_alerted = set()
MALICIOUS_JA4_LOCK = threading.Lock()

def check_malicious_ja4(fingerprint, ip, port):
    ja4_value = fingerprint.get("ja4")

    if not ja4_value:
        return

    match = MALICIOUS_JA4.get(ja4_value)

    if not match:
        return

    alert_key = (ip, ja4_value)

    with MALICIOUS_JA4_LOCK:
        if alert_key in malicious_ja4_alerted:
            return

        malicious_ja4_alerted.add(alert_key)

    log_event(
        event_type="MALICIOUS_JA4_DETECTED",
        ip=ip,
        port=port,
        details={
            "ja4": ja4_value,
            "matched_source": match["source"],
            "description": match["description"],
            "severity": "HIGH"
        }
    )

TLS_WINDOW = 20

TLS_THRESHOLDS = {
    20: "SUSPICIOUS",
    50: "HIGH_ACTIVITY",
    100: "POTENTIALLY_MALICIOUS"
}

tls_connections = defaultdict(deque)
tls_alerted = defaultdict(set)
TLS_LOCK = threading.Lock()

LOG_FILE = Path(__file__).with_name("ids_logs.jsonl")
LOG_LOCK = threading.Lock()

def log_event(event_type, ip, port, details=None):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "source_ip": ip,
        "source_port": port,
        "details": details or {}
    }

    with LOG_LOCK:
        with LOG_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(event) + "\n")

    print(
        f"[IDS ALERT] {event_type} | IP={ip} | Port={port}",
        flush=True
    )

def detect_tls_connection_rate(ip, port):
    now = time.time()

    with TLS_LOCK:
        attempts = tls_connections[ip]

        # Remove connections older than 60 seconds
        while attempts and now - attempts[0] > TLS_WINDOW:
            attempts.popleft()

        # Record the new ClientHello
        attempts.append(now)

        count = len(attempts)

        # Check each threshold
        triggered = []

        for threshold, severity in TLS_THRESHOLDS.items():
            if count >= threshold and threshold not in tls_alerted[ip]:
                tls_alerted[ip].add(threshold)
                triggered.append((threshold, severity))

        # Reset thresholds once activity drops below them
        for threshold in list(tls_alerted[ip]):
            if count < threshold:
                tls_alerted[ip].discard(threshold)

    # Log outside the lock
    for threshold, severity in triggered:
        log_event(
            event_type=f"TLS_CONNECTION_RATE_{severity}",
            ip=ip,
            port=port,
            details={
                "tls_connections": count,
                "threshold": threshold,
                "window_seconds": TLS_WINDOW,
                "severity": severity
            }
        )

    return count

class FingerprintHandler(BaseHTTPRequestHandler):
    api_token = None

    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/health":
            self.send_json(200, {
                "status": "ok",
                "service": "IDS"
            })
            return
        
        supplied_token = self.headers.get("X-IDS-Token", "")

        if not hmac.compare_digest(supplied_token, self.api_token):
            self.send_json(401, {"error": "Unauthorized"})
            return

       

        if parsed.path != "/fingerprint":
            self.send_json(404, {"error": "Endpoint not found"})
            return

        params = parse_qs(parsed.query)

        # Require IP and port parameters
        if "ip" not in params or "port" not in params:
            self.send_json(400, {"error": "Missing ip or port"})
            return

        ip = params["ip"][0]

        try:
            ip = str(ipaddress.ip_address(ip))
            port = int(params["port"][0])

            if not 1 <= port <= 65535:
                raise ValueError

        except ValueError:
            self.send_json(400, {"error": "Invalid IP or port"})
            return

        fingerprint = passive.get((ip, port))

        if fingerprint is None:
            self.send_json(404, {
                "found": False,
                "error": "Fingerprint not found"
            })
            return

        self.send_json(200, {
            "found": True,
            "fingerprint": fingerprint
        })

    def log_message(self, format, *args):
        print("[IDS API]", format % args)


pending = {}
pending_times = {}

PENDING_TTL = 10
MAX_PENDING_SIZE = 65536

def on_packet(packet):
    now = time.time()

    expired = [
        key for key, timestamp in pending_times.items()
        if now - timestamp > PENDING_TTL
    ]

    for key in expired:
        pending.pop(key, None)
        pending_times.pop(key, None)

    if not (IP in packet and TCP in packet and Raw in packet):
        return

    ip = packet[IP].src
    key = (ip, packet[TCP].sport)
    data = bytes(packet[Raw].load)

    if key in pending:
        buf = pending[key] + data

    elif (
        len(data) > 5
        and data[0] == 0x16
        and data[1] == 3
        and data[5] == 1
    ):
        buf = data

    else:
        return

    # Prevent excessively large buffers
    if len(buf) > MAX_PENDING_SIZE:
        pending.pop(key, None)
        pending_times.pop(key, None)
        return

    # Wait until the complete TLS record arrives
    if len(buf) < 5 or len(buf) < 5 + u16(buf, 3):
        pending[key] = buf
        pending_times[key] = now
        return

    pending.pop(key, None)
    pending_times.pop(key, None)

    ch = client_parse_hello(buf)

    if ch:
        fingerprint = dict(
            ja4=ja4(ch),
            alpn=ch["alpn"],
            grease=any(is_grease(c) for c in ch["ciphers"]),
            n_ciphers=len(ch["ciphers"])
        )

        check_malicious_ja4(
            fingerprint,
            ip,
            packet[TCP].sport
        )

        passive.put(key, fingerprint)
        detect_tls_connection_rate(ip, packet[TCP].sport)

        print(
            f"[IDS] ClientHello detected | "
            f"IP={ip} | "
            f"Source Port={packet[TCP].sport} | "
            f"JA4={fingerprint['ja4']} | "
            f"ALPN={fingerprint['alpn']} | "
            f"Ciphers={fingerprint['n_ciphers']}"
        )

def is_grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)

def u16(b, p):
    return int.from_bytes(b[p:p + 2], "big")

def client_parse_hello(payload: bytes):
    try:
        # min length of payload is 44 bytes
        # byte 0 of payload is TLS Content Type, 0x16 = Handshake
        # byte 5 of payload is handshake type, 0x01 = ClientHello
        if len(payload) < 44 or payload[0] != 0x16 or payload[5] != 0x01:
            return None

        # since 0 index, msg version start at byte 10, so get val from pos 9
        version = u16(payload, 9)
        p = 43 # random bytes ends at byte 42, so byte 43 is when Session ID Len starts
        p += 1 + payload[p]

        # payload[p] starts at Session ID Len, adding 1 skips it. Then we skip session ID to get Cipher Suite Length
        if p + 2 > len(payload):
            return None

        cipher_suite_len = u16(payload, p)

        if cipher_suite_len == 0 or cipher_suite_len % 2 != 0:
            return None

        if p + 2 + cipher_suite_len > len(payload):
            return None

        # move past cipher suite length
        p += 2

        # gets all offered ciphers, goes up by 2 since each cipher is 2 bytes long
        ciphers = [u16(payload, p + i) for i in range(0, cipher_suite_len, 2)]

        p += cipher_suite_len # skip past the ciphers portion of package
        p += 1 + payload[p] # skip to the extensions len

        extensions_len = u16(payload, p)
        p += 2 # move past extensions_len to get to first extension

        # p + extensions_len is when packet should end, but have a safeguard for in case packet got truncated
        if p + extensions_len > len(payload):
            return None

        end = p + extensions_len

        extensions, curves, ec_formats, alpn, sigalgs, versions = [], [], [], [], [], []
        sni = False

        while p + 4 <= end:
            # read the 2 byte extension type, and the 2 byte length for that extension
            etype, elen = u16(payload, p), u16(payload, p + 2)

            # extract the extension data
            data = payload[p + 4: p + 4 + elen]

            # move past extension to next extension
            p += 4 + elen

            # save extension type
            extensions.append(etype)

            if etype == 0:
                sni = True
            elif etype == 10 and len(data) >= 2:
                curves = [u16(data, i) for i in range(2, 2 + u16(data, 0), 2)]
            elif etype == 11 and data:
                ec_formats = list(data[1:1 + data[0]])
            elif etype == 13 and len(data) >= 2:
                sigalgs = [u16(data, i) for i in range(2, 2 + u16(data, 0), 2)]
            elif etype == 16 and len(data) >= 3:
                q, limit = 2, 2 + u16(data, 0)
                while q < limit:
                    n = data[q]
                    alpn.append(data[q + 1:q + 1 + n].decode("latin1"))
                    q += 1 + n
            elif etype == 43 and data:
                versions = [u16(data, i) for i in range(1, 1 + data[0], 2)]

        return dict(version = version, ciphers = ciphers, extensions = extensions, curves = curves, ec_formats = ec_formats, alpn = alpn, sigalgs = sigalgs, versions = versions, sni = sni)
    except (IndexError, ValueError):
        return None

def ja4(client_hello) -> str:
    no_grease = lambda xs: [x for x in xs if not is_grease(x)]
    ciphers = no_grease(client_hello["ciphers"])
    extensions = no_grease(client_hello["extensions"])
    versions = no_grease(client_hello["versions"])

    v = max(versions) if versions else client_hello["version"]
    v_map = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}

    alpn = client_hello["alpn"][0] if client_hello["alpn"] else ""
    alpn_code = (alpn[0] + alpn[-1]) if alpn else "00"

    a = "t%s%s%02d%02d%s" % (v_map.get(v, "00"), 
                             "d" if client_hello["sni"] else "i", 
                             min(len(ciphers), 99), 
                             min(len(extensions), 99), 
                             alpn_code)

    encoding = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12]

    b = encoding(",".join("%04x" % cipher for cipher in sorted(ciphers)))

    c_extensions = ",".join("%04x" % ext for ext in sorted(extensions) if ext not in (0, 16))
    sig = ",".join("%04x" % sigalg for sigalg in no_grease(client_hello["sigalgs"]))
    c = encoding(c_extensions + ("_" + sig if sig else ""))

    return f"{a}_{b}_{c}"


def start_sniffer(iface):
    print(f"[sniffer] Listening on {iface}")

    sniff(
        iface=iface,
        filter="tcp",
        prn=on_packet,
        store=False
    )


def start_api(host, port, token):
    FingerprintHandler.api_token = token

    server = ThreadingHTTPServer((host, port), FingerprintHandler)

    print(f"[API] Listening on {host}:{port}")
    server.serve_forever()


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--iface", required=True)
    parser.add_argument("--api-host", default="127.0.0.1")
    parser.add_argument("--api-port", type=int, default=8765)
    parser.add_argument("--api-token", required=True)

    args = parser.parse_args()

    # Run packet sniffing in a background thread
    sniffer = threading.Thread(
        target=start_sniffer,
        args=(args.iface,),
        daemon=True
    )
    sniffer.start()

    # Run the API in the main thread
    start_api(args.api_host, args.api_port, args.api_token)


if __name__ == "__main__":
    main()