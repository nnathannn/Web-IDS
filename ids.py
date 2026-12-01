#!/usr/bin/env python3

import argparse
import hashlib
import threading
import time
import json
from collections import defaultdict, deque
from pathlib import Path
from datetime import datetime, timezone

from scapy.all import IP, TCP, Raw, sniff

# gets the path for "DB" with the stored malicious JA4 fingerprints
MALICIOUS_DB_FILE = Path(__file__).with_name("malicious_ja4.json")

 # opens "DB" and gets malicious JA4 fingerprints so that we can compare to each read fingerprint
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

# tracks malicious JA4 fingerprints that have already triggered an alert from our attacks
malicious_ja4_alerted = set()
MALICIOUS_JA4_LOCK = threading.Lock()

# compares received fingerprint to list of known malicious fingerprints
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

# sets 20s rolling window for flooding
TLS_WINDOW = 20

# thresholds for number of packets read
TLS_THRESHOLDS = {
    20: "SUSPICIOUS",
    40: "HIGH_ACTIVITY",
    60: "POTENTIALLY_MALICIOUS"
}

# stores ClientHello timestamps per IP for connection-rate detection
tls_connections = defaultdict(deque)

# tracks which thresholds reached per
tls_alerted = defaultdict(set)
TLS_LOCK = threading.Lock()

LOG_FILE = Path(__file__).with_name("ids_logs.jsonl")
LOG_LOCK = threading.Lock()

# function for writing to log for an event based off type, ip, port, severity, etc
def log_event(event_type, ip, port, details=None):
    event = {
        "timestamp": datetime.now().isoformat(),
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

# check if TLS versions from ClientHello are outdated
# gets versions field from ch, if none exist default to version
# compare to outdated versions and logs if no moderns are included
def detect_tls_version(ch, ip, port):
    versions = ch.get("versions", [])

    if not versions:
        legacy_version = ch.get("version")
        if legacy_version is not None:
            versions = [legacy_version]

    if not versions:
        return

    outdated_versions = {
        0x0300: "SSL 3.0",
        0x0301: "TLS 1.0",
        0x0302: "TLS 1.1"    
    }

    offered_outdated = [
        outdated_versions[v]
        for v in versions
        if v in outdated_versions
    ]

    modern_versions = {0x0303, 0x0304}
    if offered_outdated and not any(v in modern_versions for v in versions):
        log_event(
            event_type="OUTDATED_TLS_VERSION",
            ip=ip,
            port=port,
            details={
                "offered_versions": [
                    outdated_versions.get(v, hex(v))
                    for v in versions
                ],
                "outdated_versions": offered_outdated,
                "severity": "MEDIUM"
            }
        )

# get cipher count from ch, and logs if count is <= 2
def detect_low_cipher_count(ch, ip, port):
    cipher_count = len(ch.get("ciphers", []))

    if cipher_count <= 2:
        log_event(
            event_type=f"LOW_TLS_CIPHER_COUNT",
            ip=ip,
            port=port,
            details={
                "cipher_count": cipher_count,
                "threshold": 2,
                "severity": "LOW"
            }
        )

# rolling window of TLS_WINDOW = 20s, removing timestamps that are outside of the range
# if a certain amount of packets read, logs with severity threshold
def detect_tls_connection_rate(ip, port):
    now = time.time()

    with TLS_LOCK:
        attempts = tls_connections[ip]

        # remove timestamps older than TLS_WINDOW seconds
        while attempts and now - attempts[0] > TLS_WINDOW:
            attempts.popleft()

        # record the new ClientHello
        attempts.append(now)

        count = len(attempts)

        # check each threshold
        triggered = []

        for threshold, severity in TLS_THRESHOLDS.items():
            if count >= threshold and threshold not in tls_alerted[ip]:
                tls_alerted[ip].add(threshold)
                triggered.append((threshold, severity))

        # reset thresholds once activity drops below them
        for threshold in list(tls_alerted[ip]):
            if count < threshold:
                tls_alerted[ip].discard(threshold)

    # log if reach threshold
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

# temp stores ch data until all bytes arrived
pending = {}

# records arrival to remove stale data
pending_times = {}

# max time to retain incomplete data
PENDING_TTL = 10

# prevent excessive memory consumption
MAX_PENDING_SIZE = 65536

# process received packets to send so it can be parsed, and turned to JA4 fingerprint
def on_packet(packet):
    now = time.time()

    # removes expired
    expired = [
        key for key, timestamp in pending_times.items()
        if now - timestamp > PENDING_TTL
    ]

    for key in expired:
        pending.pop(key, None)
        pending_times.pop(key, None)

    # ignore packets that don't have necessary info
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

    # prevent excessively large buffers
    if len(buf) > MAX_PENDING_SIZE:
        pending.pop(key, None)
        pending_times.pop(key, None)
        return

    # wait until the complete TLS record arrives
    if len(buf) < 5 or len(buf) < 5 + u16(buf, 3):
        pending[key] = buf
        pending_times[key] = now
        return

    pending.pop(key, None)
    pending_times.pop(key, None)

    # gets parsed ch from ClientHello
    ch = client_parse_hello(buf)

    # generate fingerprint
    if ch:
        fingerprint = dict(
            ja4=ja4(ch),
            alpn=ch["alpn"],
            grease=any(is_grease(c) for c in ch["ciphers"]),
            n_ciphers=len(ch["ciphers"])
        )

        # does additional checks to see if packet valid
        check_malicious_ja4(fingerprint, ip, packet[TCP].sport)
        detect_tls_connection_rate(ip, packet[TCP].sport)
        detect_tls_version(ch, ip, packet[TCP].sport)
        detect_low_cipher_count(ch, ip, packet[TCP].sport)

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

        p += cipher_suite_len

        # Skip compression methods
        if p >= len(payload):
            return None

        p += 1 + payload[p]

        # Extensions are optional in TLS ClientHello
        if p == len(payload):
            extensions_len = 0
        else:
            if p + 2 > len(payload):
                return None

            extensions_len = u16(payload, p)
            p += 2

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

            # extract info from different types of TLS extensions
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

# generate JA4 fingerprint, follows stands algorithm for JA4 creation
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


# passive sniffer listening on interface for tcp
def start_sniffer(iface):
    print(f"[sniffer] Listening on {iface}")

    sniff(
        iface=iface,
        filter="tcp",
        prn=on_packet,
        store=False
    )

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--iface", required=True)
    args = parser.parse_args()
    start_sniffer(args.iface)

if __name__ == "__main__":
    main()