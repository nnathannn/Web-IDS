
import json
import re
import requests
import urllib3
from pathlib import Path

# should result in passive fingerprint mismatch

BASE_URL = "https://localhost:8080"
USERNAME = "alice"

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

users_path = Path(__file__).resolve().parent.parent / "server" / "users.json"

with users_path.open(encoding="utf-8") as f:
    users = json.load(f)

active_fingerprint = users[USERNAME]["fingerprint"]

if active_fingerprint is None:
    raise RuntimeError("Alice does not have an active fingerprint baseline.")

user_agent = active_fingerprint["ua"]

session = requests.Session()
session.verify = False

headers = {
    "User-Agent": user_agent
}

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

match = re.search(
    r'window\.__NONCE__\s*=\s*"([^"]+)"',
    response.text
)

if not match:
    raise RuntimeError("Could not find nonce in /secure response.")

nonce = match.group(1)

payload = dict(active_fingerprint)
payload["nonce"] = nonce

response = session.post(
    f"{BASE_URL}/fp",
    json=payload,
    headers=headers
)

print("Fingerprint POST status:", response.status_code)
print("Server response:", response.text)
