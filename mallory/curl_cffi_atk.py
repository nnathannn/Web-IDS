import re
from curl_cffi import requests

BASE = "https://localhost:8080"
USERNAME = "alice"
PASSWORD = "alice"

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

def main():
    s = requests.Session(
        impersonate="chrome131",
        verify=False,
        headers={"User-Agent": UA},
    )

    r = s.post(f"{BASE}/login", data={"username": USERNAME, "password": PASSWORD})
    if r.status_code != 200:
        raise SystemExit(f"Login failed: {r.status_code} {r.text[:100]}")

    m = re.search(r'window\.__NONCE__\s*=\s*"([0-9a-f]+)"', r.text)
    if not m:
        raise SystemExit("No nonce found; did the challenge page load?")
    nonce = m.group(1)

    payload = {
        "nonce": nonce,
        "ua": UA,
        "platform": "Windows",
        "lang": "en-US",
        "tz": "America/Toronto",
        "screen": {"w": 1920, "h": 1080, "dpr": 1, "depth": 24},
        "cores": 8,
        "touch": 0,
        "webdriver": False,
    }

    r = s.post(f"{BASE}/fp", json=payload)
    verdict = r.json().get("verdict")
    print("Verdict:", verdict)

    r = s.get(f"{BASE}/secure")
    print(r.status_code)
    print(r.text)
    print("Server should detect fingerprint mismatch")

if __name__ == "__main__":
    main()