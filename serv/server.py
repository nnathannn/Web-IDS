import ssl, json, secrets, time
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs
from datetime import datetime
from libinjection import is_sql_injection, is_xss
from pathlib import Path
import sys

PORT = 443
NONCE_TTL = 10
FP_POST_TIMEOUT = 10

USERS_FILE = Path(__file__).with_name("users.json")

SERVER_LOG_FILE = Path(__file__).with_name("server_logs.jsonl")
# protects server log against concurrent access
SERVER_LOG_LOCK = threading.Lock()

def log_server_event(event_type, ip, username, details=None):
    event = {
        "timestamp": datetime.now().isoformat(),
        "event_type": event_type,
        "source_ip": ip,
        "username": username,
        "details": details or {}
    }

    with SERVER_LOG_LOCK:
        with SERVER_LOG_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(event) + "\n")

    print(
        f"[SERVER ALERT] {event_type} | IP={ip} | User={username}",
        file=sys.stderr,
        flush=True
    )

# loads users.json into memory (USERS dictionary)
def load_users():
    if USERS_FILE.exists():
        # loads file if exists
        with USERS_FILE.open(encoding="utf-8") as users_file:
            contents = users_file.read()
        users = json.loads(contents) if contents.strip() else {}
    else:
        # creates new dictionary otherwise
        users = {}

    if not isinstance(users, dict):
        raise ValueError("users.json must contain a JSON object")

    # default users
    if not users:
        users = {
            "alice": {
                "password": "alice",
                "fingerprint": None,
                "last_seen_fingerprint": None,
                "known_ip": None,
                "last_seen_ip": None,
            },
            "alex": {
                "password": "alex",
                "fingerprint": None,
                "last_seen_fingerprint": None,
                "known_ip": None,
                "last_seen_ip": None,
            },
        }
        # write to json file
        with USERS_FILE.open("w", encoding="utf-8") as users_file:
            json.dump(users, users_file, indent=2)
            users_file.write("\n")

    return users


USERS = load_users() # users dictionary
SESSIONS = {} # session dictionary
# protects session dictionary against concurrent access
SESSIONS_LOCK = threading.Lock()


# runs after FP post timeout; reports suspicious activity to log
def report_missing_fingerprint(session_id, nonce, client_address):
    with SESSIONS_LOCK:
        session = SESSIONS.get(session_id)
        if (
            not session
            or session.get("nonce") != nonce
            or session.get("fp_request_received")
        ):
            return
        session["fp_timer"] = None
        username = session["user"]

    print(
        f"Suspicious activity from IP {client_address} for user {username}: "
        f"no /fp POST received within {FP_POST_TIMEOUT} seconds",
        file=sys.stderr,
        flush=True,
    )


# save USERS to json file
def save_users():
    with USERS_FILE.open("w", encoding="utf-8") as users_file:
        json.dump(USERS, users_file, indent=2)
        users_file.write("\n")


LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
  <style>
    body {
      background-image: url('/background_neutral.jpeg');
      background-size: contain;
      background-position: center;
      background-repeat: no-repeat;
      background-attachment: fixed;
      min-height: 100vh;
    }
  </style>
</head>
<body>
  <h2>Login</h2>
  <form method="POST" action="/login">
    <input name="username" placeholder="Username" required /><br><br>
    <input name="password" type="password" placeholder="Password" required /><br><br>
    <button type="submit">Log In</button>
  </form>
</body>
</html>
"""

SECURE_HTML = """
<!DOCTYPE html>
<html>
<head>
  <style>
    body {
      background-image: url('/background_secure.jpeg');
      background-size: contain;
      background-position: center;
      background-repeat: no-repeat;
      background-attachment: fixed;
      min-height: 100vh;
    }
  </style>
</head>
<body>
  <h2>Secure Area</h2>
  <p>Welcome!</p>
  <a href="/logout">Log Out</a>
  <script>window.__NONCE__ = "{nonce}";</script>
  <script src="/collector.js"></script>
</body>
</html>
"""

SQLI_FLAGS = {
    "k": "keyword",
    "U": "UNION",
    "E": "expression keyword (SELECT, etc.)",
    "B": "group keyword",
    "t": "SQL type",
    "f": "function",
    "n": "bareword/name",
    "1": "number",
    "v": "variable",
    "s": "string",
    "o": "operator",
    "&": "logic operator (AND/OR)",
    "c": "comment",
    "A": "collate",
    "T": "T-SQL keyword",
    "(": "left paren",
    ")": "right paren",
    "{": "left brace",
    "}": "right brace",
    ".": "dot",
    ",": "comma",
    ":": "colon",
    ";": "semicolon",
    "X": "known-bad token",
    "F": "known-bad function",
    "?": "unknown",
    "\\": "backslash",
}

XSS_FLAGS = {
    0: "input contains HTML/script injection",
    1: "input looks like an injected attribute",
    2: "input looks like a single-quote breakout",
    3: "input looks like a double-quote breakout",
    4: "input looks like a backtick breakout",
}


class Server(BaseHTTPRequestHandler):
    def get_session_id(self):
        if "Cookie" in self.headers:
            cookie = SimpleCookie()
            cookie.load(self.headers["Cookie"])
            if "session_id" in cookie:
                return cookie["session_id"].value
        return None

    def session(self):
        with SESSIONS_LOCK:
            return SESSIONS.get(self.get_session_id())

    def is_authenticated(self):
        return self.session() is not None

    def send_json(self, obj, status=200):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    # serves /secure, sets nonce and timer
    def serve_secure(self):
        session_id = self.get_session_id()
        with SESSIONS_LOCK:
            session = SESSIONS.get(session_id)
            # user should be logged in before accessing /secure
            if session:
                old_timer = session.get("fp_timer")
                # generate nonce for collector.js
                nonce = secrets.token_hex(16)
                session["nonce"] = nonce
                session["nonce_exp"] = time.time() + NONCE_TTL
                session["fp_request_received"] = False
                # set timer for FP POST timeout
                timer = threading.Timer(
                    FP_POST_TIMEOUT,
                    report_missing_fingerprint,
                    args=(session_id, nonce, self.client_address),
                )
                timer.daemon = True
                session["fp_timer"] = timer
            else:
                old_timer = None

        # redirect to /login if not logged in
        if not session:
            return self.redirect("/login")
        # if there was an old timer still active cancel it
        if old_timer:
            old_timer.cancel()
        # serve secure page
        self.send_html(SECURE_HTML.replace("{nonce}", nonce))
        timer.start()

    def redirect(self, location, cookie_header=None):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        if cookie_header:
            self.send_header("Set-Cookie", cookie_header)
        self.end_headers()

    def send_html(self, html, status=200):
        data = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/login":
            self.send_html(LOGIN_HTML)
        elif self.path in (
            "/background_neutral.jpeg",
            "/background_secure.jpeg"
        ):
            image_name = self.path.lstrip("/")
            image_path = Path(__file__).with_name(image_name)

            if image_path.exists():
                data = image_path.read_bytes()

                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_error(404)
        elif self.path == "/collector.js":
            # sends collector.js
            with open("collector.js", "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif self.path == "/logout":
            # cleans up session and log out
            with SESSIONS_LOCK:
                session = SESSIONS.pop(self.get_session_id(), None)
                timer = session.get("fp_timer") if session else None
            if timer:
                timer.cancel()
            self.redirect("/login", "session_id=; Max-Age=0; Path=/; HttpOnly; Secure")
        elif self.path in ("/", "/secure"):
            self.serve_secure()
        else:
            self.send_html("<h1>404 Not Found</h1>", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)

        if self.path == "/login":
            client_ip = self.client_address[0]
            params = parse_qs(raw.decode("utf-8"))
            username = params.get("username", [""])[0]
            password = params.get("password", [""])[0]

            # checks for injection attacks
            is_sqli_user = is_sql_injection(username)
            is_sqli_pswd = is_sql_injection(password)
            is_xss_user = is_xss(username)
            is_xss_pswd = is_xss(password)
            if is_sqli_user["is_sqli"]:
                fingerprint = is_sqli_user["fingerprint"]
                fp_details = []
                for ch in fingerprint:
                    fp_details.append(f"{ch}: {SQLI_FLAGS.get(ch, 'unknown')}")
                fp_details_str = " | ".join(fp_details)
                log_server_event(
                    event_type="SQLI_ATTEMPT",
                    ip=client_ip,
                    username=username or "unknown",
                    details={
                        "field": "username",
                        "fingerprints": fingerprint,
                        "fp_details": fp_details_str,
                        "severity": "HIGH"
                    }
                )
            if is_sqli_pswd["is_sqli"]:
                fingerprint = is_sqli_pswd["fingerprint"]
                fp_details = []
                for ch in fingerprint:
                    fp_details.append(f"{ch}: {SQLI_FLAGS.get(ch, 'unknown')}")
                log_server_event(
                    event_type="SQLI_ATTEMPT",
                    ip=client_ip,
                    username=username or "unknown",
                    details={
                        "field": "password",
                        "fingerprints": fingerprint,
                        "fp_details": fp_details_str,
                        "severity": "HIGH"
                    }
                )
            if is_xss_user["is_xss"]:
                log_server_event(
                    event_type="XSS_ATTEMPT",
                    ip=client_ip,
                    username=username or "unknown",
                    details={
                        "field": "username",
                        "reason": XSS_FLAGS[is_xss_user["flag"]],
                        "severity": "HIGH"
                    }
                )
            if is_xss_pswd["is_xss"]:
                log_server_event(
                    event_type="XSS_ATTEMPT",
                    ip=client_ip,
                    username=username or "unknown",
                    details={
                        "field": "password",
                        "reason": XSS_FLAGS[is_xss_pswd["flag"]],
                        "severity": "HIGH"
                    }
                )

            # authenticate user
            user = USERS.get(username)
            if user and user.get("password") == password:
                known_ip = user.get("known_ip")

                if known_ip is None:
                    # assigns known IP on first login
                    user["known_ip"] = client_ip
                elif known_ip != client_ip:
                    # reports IP mismatch with known IP
                    log_server_event(
                        event_type="IP_MISMATCH",
                        ip=client_ip,
                        username=username,
                        details={
                            "known_ip": known_ip,
                            "observed_ip": client_ip,
                            "severity": "MEDIUM"
                        }
                    )

                user["last_seen_ip"] = client_ip
                # updates users.json
                save_users()

                # generate session cookie
                token = secrets.token_hex(16)
                with SESSIONS_LOCK:
                    SESSIONS[token] = {
                        "user": username,
                        "nonce": None,
                        "nonce_exp": 0,
                        "fp_request_received": False,
                        "fp_timer": None,
                    }
                cookie = f"session_id={token}; Path=/; HttpOnly; Secure; SameSite=Lax"
                self.redirect("/secure", cookie)
            else:
                self.send_html(
                    "<p>Invalid credentials. <a href='/login'>Try again</a></p>",
                    status=401,
                )

        # receive JS FP POST
        elif self.path == "/fp":
            s = self.session()
            if s:
                with SESSIONS_LOCK:
                    timer = s.get("fp_timer")
                    s["fp_timer"] = None
                    s["fp_request_received"] = True
                if timer:
                    # cancel timeout timer
                    timer.cancel()

            verdict, payload = self.evaluate(raw)
            alerts = [] if verdict == "ALLOW" else [verdict]

            # valid payload
            if (
                s
                and isinstance(payload, dict)
                and verdict in ("ALLOW", "AUTOMATION", "UA_MISMATCH")
            ):
                fingerprint = {
                    key: value for key, value in payload.items() if key != "nonce"
                }
                user = USERS[s["user"]]
                known_fingerprint = user.get("fingerprint")
                if known_fingerprint is None:
                    # assigns known fingerprint on first login
                    user["fingerprint"] = fingerprint
                elif known_fingerprint != fingerprint:
                    alerts.append("FINGERPRINT_MISMATCH")
                    # logs fingerprint mismatch
                    log_server_event(
                        event_type="FINGERPRINT_MISMATCH",
                        ip=self.client_address[0],
                        username=s["user"],
                        details={
                            "severity": "MEDIUM",
                            "description": (
                                "Browser fingerprint differs from "
                                "user's known fingerprint"
                            ),
                            "known_fingerprint": known_fingerprint,
                            "observed_fingerprint": fingerprint
                        }
                    )

                    if verdict == "ALLOW":
                        verdict = "FINGERPRINT_MISMATCH"

                user["last_seen_fingerprint"] = fingerprint
                save_users()

            if alerts:
                # prints all alerts
                username = s["user"] if s else "unknown"
                print(
                    f"Suspicious fingerprint from IP {self.client_address} "
                    f"for user {username}: "
                    f"{', '.join(alerts)}",
                    file=sys.stderr,
                    flush=True,
                )
            self.send_json({"verdict": verdict})

    # evaluate JS POST payload, returns the payload and verdict
    def evaluate(self, raw):
        # sanity checks
        s = self.session()
        if not s:
            return "NO_SESSION_FOUND", None
        try:
            payload = json.loads(raw)
        except ValueError:
            return "BAD_REQUEST", None
        if not isinstance(payload, dict):
            return "BAD_REQUEST", None

        expected, exp = s["nonce"], s["nonce_exp"]
        s["nonce"], s["nonce_exp"] = None, 0
        sent = payload.get("nonce")

        # verify nonce
        if not expected or time.time() > exp:
            return "EXPIRED_NONCE", payload
        if not isinstance(sent, str) or not secrets.compare_digest(
            sent.encode("utf-8"), expected.encode("utf-8")
        ):
            return "BAD_NONCE", payload
        if payload.get("webdriver") is True:
            # detects automation (e.g., selenium)
            return "AUTOMATION", payload
        if payload.get("ua") != self.headers.get("User-Agent"):
            # detects mismatch between UA in payload and UA in HTTP header
            return "UA_MISMATCH", payload
        return "ALLOW", payload

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certfile="cert.pem", keyfile="key.pem")

server = HTTPServer(("", PORT), Server)
print(f"Serving on port {PORT}")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
