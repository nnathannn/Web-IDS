
#!/usr/bin/env python3

import argparse
import socket
import ssl
import time

# to show TLS_CONNECTION_RATE_SUSPICIOUS: run python3 mallory/tls_flood.py --count 25 
# to show TLS_CONNECTION_RATE_HIGH_ACTIVITY: run python3 mallory/tls_flood.py --count 55 
# to show TLS_CONNECTION_RATE_POTENTIALLY_MALICIOUS: run python3 mallory/tls_flood.py --count 105

def main():
    parser = argparse.ArgumentParser(
        description="Generate multiple TLS connections for IDS testing"
    )

    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--interval", type=float, default=0.01)

    args = parser.parse_args()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    successful = 0

    print(f"Target: {args.host}:{args.port}")
    print(f"Connections: {args.count}")
    print(f"Interval: {args.interval}s")
    print()

    for i in range(args.count):
        try:
            with socket.create_connection(
                (args.host, args.port),
                timeout=5
            ) as sock:
                with context.wrap_socket(
                    sock,
                    server_hostname="localhost"
                ) as tls_sock:
                    successful += 1

                    print(
                        f"[{i + 1}/{args.count}] "
                        f"TLS connection established | "
                        f"Version={tls_sock.version()}"
                    )

        except (OSError, ssl.SSLError) as e:
            print(f"[{i + 1}/{args.count}] Connection failed: {e}")

        time.sleep(args.interval)

    print()
    print(f"Completed: {successful}/{args.count} TLS connections")


if __name__ == "__main__":
    main()
