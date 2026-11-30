
import json
import re
import requests
import urllib3
from pathlib import Path

BASE_URL = "https://localhost:8080"
USERNAME = "alice"

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Load Alice's previously established active fingerprint.
users_path = Path(__file__).resolve().parent.parent / "server" / "users.json"

with users_path.open(encoding="utf-8") as f:
    users = json.load(f)

active_fingerprint = users[USERNAME]["fingerprint"]

if active_fingerprint is None:
    raise RuntimeError("Alice does not have an active fingerprint baseline.")

# Use the exact same User-Agent as Alice's Chrome baseline.
user_agent = active_fingerprint["ua"]

session = requests.Session()
session.verify = False

headers = {
    "User-Agent": user_agent
}

# Log in as Alice.
response = session.post(
    f"{BASE_URL}/login",
    data={
        "username": USERNAME,
        "password": users[USERNAME]["password"]
    },
    headers=headers,
    allow_redirects=True
)

print("Login status:", response.status_code)

# The redirect should take us to /secure, which contains the nonce.
match = re.search(
    r'window\.__NONCE__\s*=\s*"([^"]+)"',
    response.text
)

if not match:
    raise RuntimeError("Could not find nonce in /secure response.")

nonce = match.group(1)

# Reuse Alice's original active fingerprint, adding the new nonce.
payload = dict(active_fingerprint)
payload["nonce"] = nonce

# Send the fingerprint directly, without executing JavaScript.
response = session.post(
    f"{BASE_URL}/fp",
    json=payload,
    headers=headers
)

print("Fingerprint POST status:", response.status_code)
print("Server response:", response.text)
