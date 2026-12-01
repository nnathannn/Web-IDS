import socket
import struct
import random

def create_client_hello():
    client_random = bytes(random.getrandbits(8) for _ in range(32))
    session_id = b""
    ciphers = struct.pack("!H", 0x002F)

    compression = b"\x01\x00"

    body = (
        struct.pack("!H", 0x0303)
        + client_random
        + bytes([len(session_id)]) + session_id
        + struct.pack("!H", len(ciphers)) + ciphers
        + compression
    )

    handshake = b"\x01" + len(body).to_bytes(3, "big") + body

    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake

try:
    with socket.create_connection(("127.0.0.1", 8080)) as sock:
        sock.sendall(create_client_hello())
        print("Sent ClientHello with only one cipher suite")

except Exception as e:
    print("Connection failed:", e)