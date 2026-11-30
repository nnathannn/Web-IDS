from curl_cffi import requests


BASE_URL = "https://localhost:8080"
USERNAME = "alice"
PASSWORD = "alice"


def main():
    session = requests.Session(verify=False)
    response = session.post(
        f"{BASE_URL}/login",
        data={"username": USERNAME, "password": PASSWORD},
        allow_redirects=True,
    )

    print(f"Server response: HTTP {response.status_code} {response.url}")
    if response.status_code != 200:
        raise SystemExit("Login failed.")

    print("Login succeeded and the secure page was returned.")
    print("Not sending POST /fp... wait for server timer")


if __name__ == "__main__":
    main()
