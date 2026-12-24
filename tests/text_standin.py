"""A stand-in for Sendblue, for tests and for the film: it sends signed
webhooks, keeps the pictures people sent, and writes down what we send back.
Nothing here reaches the real company."""

import datetime
import hashlib
import hmac
import ipaddress
import json
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

LINE = "+15125550100"
OWNER = "+16135550123"
SECRET = "standin-webhook-secret"
KEYS = {"sb-api-key-id": "standin-id", "sb-api-secret-key": "standin-key"}


def _certificate(folder):
    """Its own https, since pictures are only taken over that."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "standin")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    path = folder / "standin.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return path


class Sendblue:
    """`with Sendblue(folder) as them:` runs it. `them.sent` is what we said."""

    def __init__(self, folder):
        self.sent, self.typed, self.files, self.refuse = [], [], {}, []
        self.redirect, self.fetched = "", []
        them = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, status, body=b"{}", **headers):
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key.replace("_", "-"), value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if any(self.headers.get(k) != v for k, v in KEYS.items()):
                    return self._reply(401)
                if self.path == "/api/send-typing-indicator":
                    them.typed.append(body)
                    return self._reply(200)
                if them.refuse:
                    status, said = them.refuse.pop(0)
                    return self._reply(status, json.dumps(said).encode())
                assert self.path == "/api/send-message"
                them.sent.append({**body, "at": time.monotonic()})
                self._reply(202, json.dumps({"status": "QUEUED"}).encode())

            def do_GET(self):
                name = self.path.rsplit("/", 1)[-1]
                them.fetched.append(name)
                if them.redirect and name != them.redirect.rsplit("/", 1)[-1]:
                    return self._reply(302, b"", Location=them.redirect)
                if name not in them.files:
                    return self._reply(404)
                self._reply(200, them.files[name], Content_Type="application/octet-stream")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.certificate = _certificate(folder)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.certificate)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.home = f"https://127.0.0.1:{self.server.server_port}"
        self.media = self.home + "/inbound-file-store/"

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()

    def environment(self, **more) -> dict:
        """What the server needs to talk to this stand-in."""
        return {"CATPHISH_TEXT_KEY_ID": KEYS["sb-api-key-id"], "CATPHISH_TEXT_KEY_SECRET": KEYS["sb-api-secret-key"],
                "CATPHISH_TEXT_WEBHOOK_SECRET": SECRET, "CATPHISH_TEXT_NUMBER": LINE,
                "CATPHISH_TEXT_ALLOWED": OWNER, "CATPHISH_TEXT_MEDIA": self.media,
                "REPORTIT_PUBLIC_URL": "https://catphish.example",
                "REQUESTS_CA_BUNDLE": str(self.certificate), **more}

    def keep(self, data: bytes, name: str = "") -> str:
        """A picture somebody sent, and its address."""
        name = name or uuid.uuid4().hex + ".png"
        self.files[name] = data
        return self.media + name

    @property
    def words(self) -> list[str]:
        return [m.get("content", "") for m in self.sent]


def message(content="", media_url="", **more) -> dict:
    """A text that came in, with the fields their documentation shows."""
    return {"accountEmail": "owner@catphish.example", "content": content, "is_outbound": False, "status": "RECEIVED",
            "error_code": None, "error_message": None, "error_reason": None, "message_handle": str(uuid.uuid4()).upper(),
            "date_sent": "2026-12-24T15:41:20.932Z", "date_updated": "2026-12-24T15:41:20.995Z",
            "from_number": OWNER, "number": OWNER, "to_number": LINE, "was_downgraded": None, "plan": "free",
            "media_url": media_url, "message_type": "message", "group_id": "", "participants": [OWNER, LINE],
            "send_style": "", "opted_out": False, "error_detail": None, "sendblue_number": LINE, "service": "iMessage",
            "group_display_name": None, **more}


def signature(body: bytes, secret: str = SECRET, at: float | None = None) -> str:
    at = str(int(time.time() if at is None else at))
    return f"t={at},v1=" + hmac.new(secret.encode(), at.encode() + b"." + body, hashlib.sha256).hexdigest()


def deliver(url: str, what: dict) -> int:
    """Send a webhook to a server that is running."""
    body = json.dumps(what).encode()
    return requests.post(url, data=body, timeout=45, headers={
        "Content-Type": "application/json", "X-Sendblue-Signature": signature(body)}).status_code
