import base64
import os
import re
import shutil
import smtplib
import socketserver
import ssl
import subprocess
import sys
import threading

import pytest
from flask.testing import FlaskClient

import app as app_module
from app import app

REAL_SMTP = smtplib.SMTP   # the fake_smtp fixture replaces it for most tests


class _FakeAgentHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = b""
        while not data.endswith(b"\n"):
            chunk = self.request.recv(4096)
            if not chunk:
                break
            data += chunk

        parts = data.decode().strip().split(" ")
        cmd = parts[0] if parts else ""
        # First arg is always the shared-secret token now (see
        # ulaknode-agent's own protocol comment) — tracked separately so
        # the many existing `calls == [...]` assertions below don't all
        # need a token inserted into every expected tuple; its own
        # correctness is covered by test_agent_calls_include_shared_token.
        decoded = [base64.b64decode(p).decode() if p else "" for p in parts[1:]]
        token = decoded[0] if decoded else ""
        args = tuple(decoded[1:])
        self.server.fake_agent.tokens_received.append(token)
        self.server.fake_agent.calls.append((cmd, *args))
        self.request.sendall(self.server.fake_agent.response_for(cmd).encode())


class FakeAgent:
    def __init__(self, server):
        self.server = server
        self.calls = []
        self.tokens_received = []
        self.response = "OK: done"
        self.show_response = "OK: Email:   test@example.com\nMaildir: /var/mail/example.com/test\nQuota:   1.0 GB"

    def response_for(self, cmd):
        if cmd == "SHOW":
            return self.show_response
        return self.response

    @property
    def port(self):
        return self.server.server_address[1]


@pytest.fixture(autouse=True)
def fake_agent(monkeypatch):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _FakeAgentHandler)
    agent = FakeAgent(server)
    server.fake_agent = agent

    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()

    monkeypatch.setenv("ULAKNODE_AGENT_HOST", "127.0.0.1")
    monkeypatch.setenv("ULAKNODE_AGENT_PORT", str(agent.port))
    monkeypatch.setenv("ULAKNODE_AGENT_TOKEN", "test-shared-token")

    yield agent

    server.shutdown()
    server.server_close()


class _CsrfClient(FlaskClient):
    """Sends the session's CSRF token with every POST, as the real forms do."""

    def post(self, *args, **kwargs):
        with self.session_transaction() as session:
            token = session.setdefault("csrf_token", "test-csrf-token")
        kwargs["data"] = {"csrf_token": token, **kwargs.get("data", {})}
        return super().post(*args, **kwargs)


@pytest.fixture(autouse=True)
def isolated_state(monkeypatch):
    for limiter in (app_module.ADMIN_LOGIN_LIMITER, app_module.RESET_CLIENT_LIMITER, app_module.RESET_EMAIL_LIMITER):
        limiter.clear()
    app_module.RESET_TOKENS.clear()
    monkeypatch.setattr(app_module, "_run_in_background", lambda func, *args: func(*args))
    monkeypatch.setattr(app, "test_client_class", _CsrfClient)


@pytest.fixture
def client():
    app.config.update(TESTING=True)
    with app.test_client() as client:
        yield client


@pytest.fixture
def admin_client(client):
    client.post("/admin", data={"password": "test-admin-password"})
    return client


class _FakeSMTP:
    def __init__(self, host, port, timeout=None):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def send_message(self, message):
        _FakeSMTP.sent.append(message)


@pytest.fixture(autouse=True)
def fake_smtp(monkeypatch):
    _FakeSMTP.sent = []
    monkeypatch.setattr(app_module.smtplib, "SMTP", _FakeSMTP)
    yield _FakeSMTP.sent


def _latest_reset_token(sent_messages, email):
    for message in reversed(sent_messages):
        if message["To"] == email:
            match = re.search(r"token=([\w-]+)", message.get_content())
            assert match, "reset email body had no token"
            return match.group(1)
    raise AssertionError("no reset email sent to {}".format(email))


def test_password_reset_flow(client, fake_agent, fake_smtp):
    response = client.get("/password/reset")
    assert response.status_code == 200
    assert b"Password reset" in response.data

    response = client.post("/password/reset", data={"email": "user@example.com"})
    assert response.status_code == 200
    assert b"emailed" in response.data.lower()
    assert b"Reset link" not in response.data

    token = _latest_reset_token(fake_smtp, "user@example.com")

    response = client.post(
        "/password/change",
        data={"email": "user@example.com", "password": "newsecret", "token": token},
    )
    assert response.status_code == 200
    assert b"Password updated successfully" in response.data
    assert fake_agent.calls == [
        ("SHOW", "user@example.com"),
        ("PASSWD", "user@example.com", "newsecret"),
    ]


def test_password_reset_link_uses_https(client, fake_smtp):
    client.post("/password/reset", data={"email": "user@example.com"})
    token = _latest_reset_token(fake_smtp, "user@example.com")
    message = fake_smtp[-1]
    assert "https://" in message.get_content()
    assert token in message.get_content()


def test_reset_mail_has_required_headers(client, fake_smtp, monkeypatch):
    monkeypatch.setenv("MAIL_FROM", "Mail Team <no-reply@example.org>")
    client.post("/password/reset", data={"email": "user@example.com"})
    message = fake_smtp[-1]
    assert message["Date"].datetime is not None
    assert message["Message-ID"].endswith("@example.org>")


def test_password_reset_response_identical_for_unknown_email(client, fake_agent, fake_smtp):
    known = client.post("/password/reset", data={"email": "user@example.com"})
    fake_agent.show_response = "ERROR: mailbox not found"
    unknown = client.post("/password/reset", data={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code
    assert known.data == unknown.data
    assert [message["To"] for message in fake_smtp] == ["user@example.com"]
    assert len(app_module.RESET_TOKENS) == 1


def test_password_change_rejects_missing_or_bad_token(client, fake_agent):
    response = client.post(
        "/password/change",
        data={"email": "user@example.com", "password": "newsecret", "token": "not-a-real-token"},
    )
    assert b"invalid or has expired" in response.data
    assert fake_agent.calls == []


def test_password_change_token_is_single_use(client, fake_agent):
    token = app_module._create_reset_token("user@example.com")

    first = client.post(
        "/password/change",
        data={"email": "user@example.com", "password": "newsecret", "token": token},
    )
    assert b"Password updated successfully" in first.data

    second = client.post(
        "/password/change",
        data={"email": "user@example.com", "password": "another-secret", "token": token},
    )
    assert b"invalid or has expired" in second.data
    assert fake_agent.calls == [("PASSWD", "user@example.com", "newsecret")]


def test_password_change_rejects_token_for_different_email(client, fake_agent):
    token = app_module._create_reset_token("user@example.com")

    response = client.post(
        "/password/change",
        data={"email": "someoneelse@example.com", "password": "newsecret", "token": token},
    )
    assert b"invalid or has expired" in response.data
    assert fake_agent.calls == []


def test_password_change_calls_ulaknode_agent(client, fake_agent):
    token = app_module._create_reset_token("user@example.com")

    response = client.post(
        "/password/change",
        data={"email": "user@example.com", "password": "newsecret", "token": token},
    )

    assert response.status_code == 200
    assert b"Password updated successfully" in response.data
    assert fake_agent.calls == [("PASSWD", "user@example.com", "newsecret")]


def test_agent_calls_include_shared_token(client, fake_agent):
    token = app_module._create_reset_token("user@example.com")
    client.post(
        "/password/change",
        data={"email": "user@example.com", "password": "newsecret", "token": token},
    )
    assert fake_agent.tokens_received == ["test-shared-token"]


def test_password_change_surfaces_agent_failure(client, fake_agent):
    fake_agent.response = "ERROR: mailbox not found"
    token = app_module._create_reset_token("user@example.com")

    response = client.post(
        "/password/change",
        data={"email": "user@example.com", "password": "newsecret", "token": token},
    )

    assert response.status_code == 200
    assert b"Password update failed" in response.data


def test_admin_password_configurable_via_env(client, monkeypatch):
    monkeypatch.setattr(app_module, "ADMIN_PASSWORD", "custom-secret")

    response = client.post("/admin", data={"password": "test-admin-password"})
    assert b"Incorrect password" in response.data

    response = client.post("/admin", data={"password": "custom-secret"})
    assert response.status_code == 200
    assert b"Admin panel" in response.data


def test_admin_dashboard_requires_password(client):
    response = client.get("/admin/dashboard")
    assert response.status_code == 200
    assert b"Access denied" in response.data

    response = client.post("/admin", data={"password": "test-admin-password"})
    assert response.status_code == 200
    assert b"Admin panel" in response.data


def test_admin_dashboard_shows_lookup_form_with_no_email(admin_client):
    response = admin_client.get("/admin/dashboard")
    assert response.status_code == 200
    assert b"Look up" in response.data
    assert b"Current settings" not in response.data


def test_admin_dashboard_looks_up_mailbox_via_agent(admin_client, fake_agent):
    fake_agent.show_response = (
        "OK: Email:   testuser@example.com\nMaildir: /var/mail/example.com/testuser\nQuota:   5.0 GB"
    )

    response = admin_client.get("/admin/dashboard", query_string={"email": "testuser@example.com"})

    assert response.status_code == 200
    assert b"Current settings for testuser@example.com" in response.data
    assert b"5.0 GB" in response.data
    assert fake_agent.calls == [("SHOW", "testuser@example.com")]


def test_admin_dashboard_reports_missing_mailbox(admin_client, fake_agent):
    fake_agent.response = "ERROR: mailbox not found"
    fake_agent.show_response = "ERROR: mailbox not found"

    response = admin_client.get("/admin/dashboard", query_string={"email": "nobody@example.com"})

    assert response.status_code == 200
    assert b"No mailbox found for nobody@example.com" in response.data


def test_admin_can_update_quota_and_reset_password(admin_client, fake_agent):
    response = admin_client.post("/admin/quota", data={"email": "testuser@example.com", "quota_mb": "4096"})
    assert response.status_code == 200
    assert b"Quota updated successfully" in response.data

    response = admin_client.post("/admin/reset", data={"email": "testuser@example.com"})
    assert response.status_code == 200
    assert b"Temporary password:" in response.data

    assert ("QUOTA-SET", "testuser@example.com", "4096M") in fake_agent.calls
    assert any(call[:2] == ("PASSWD", "testuser@example.com") for call in fake_agent.calls)


def test_admin_quota_update_calls_ulaknode_agent(admin_client, fake_agent):
    response = admin_client.post(
        "/admin/quota",
        data={"email": "user@example.com", "quota_mb": "2048"},
    )

    assert response.status_code == 200
    assert b"Quota updated successfully" in response.data
    assert fake_agent.calls[0] == ("QUOTA-SET", "user@example.com", "2048M")


def test_admin_quota_update_surfaces_agent_failure(admin_client, fake_agent):
    fake_agent.response = "ERROR: mailbox not found"

    response = admin_client.post(
        "/admin/quota",
        data={"email": "user@example.com", "quota_mb": "2048"},
    )

    assert response.status_code == 200
    assert b"Quota update failed" in response.data


def test_admin_reset_calls_ulaknode_agent_with_random_password(admin_client, fake_agent):
    response = admin_client.post("/admin/reset", data={"email": "user@example.com"})

    assert response.status_code == 200
    passwd_calls = [call for call in fake_agent.calls if call[0] == "PASSWD"]
    assert len(passwd_calls) == 1
    assert passwd_calls[0][:2] == ("PASSWD", "user@example.com")
    generated_password = passwd_calls[0][2]
    assert generated_password != "reset-required"
    assert len(generated_password) > 8


def test_admin_reset_surfaces_agent_failure(admin_client, fake_agent):
    fake_agent.response = "ERROR: mailbox not found"

    response = admin_client.post("/admin/reset", data={"email": "user@example.com"})

    assert response.status_code == 200
    assert b"Password reset failed" in response.data


def test_version_endpoint(client):
    response = client.get("/version")
    assert response.status_code == 200
    assert response.data.decode().strip() == app_module.APP_VERSION


def test_no_common_landing_page(client):
    response = client.get("/")
    assert response.status_code == 404


def test_password_reset_page_links_its_own_stylesheet(client):
    response = client.get("/password/reset")
    assert b"/static/password-reset.css" in response.data
    assert b"/static/admin.css" not in response.data


def test_admin_page_links_its_own_stylesheet(client):
    response = client.get("/admin")
    assert b"/static/admin.css" in response.data
    assert b"/static/password-reset.css" not in response.data


def test_stylesheets_are_served(client):
    for path in ("/static/password-reset.css", "/static/admin.css"):
        response = client.get(path)
        assert response.status_code == 200
        assert b":root" in response.data


def test_password_reset_header_is_branded_by_default(client):
    response = client.get("/password/reset")
    assert b"<header>Ulaknode</header>" in response.data


def test_admin_header_is_branded_by_default(client):
    response = client.get("/admin")
    assert b"<header>Ulaknode</header>" in response.data


def test_password_reset_header_appends_custom_text(client, monkeypatch):
    monkeypatch.setattr(app_module, "PASSWORD_RESET_HEADER", "Example Mail")
    response = client.get("/password/reset")
    assert b"<header>Ulaknode Example Mail</header>" in response.data


def test_admin_header_appends_custom_text(client, monkeypatch):
    monkeypatch.setattr(app_module, "ADMIN_HEADER", "Example Mail Admin")
    response = client.get("/admin")
    assert b"<header>Ulaknode Example Mail Admin</header>" in response.data


def test_footer_shows_version(client):
    response = client.get("/password/reset")
    assert "<footer>{}</footer>".format(app_module.APP_VERSION).encode() in response.data


# --- configuration ---

GOOD_CONFIG = {
    "SECRET_KEY": "k" * 32,
    "ADMIN_PASSWORD": "p" * 12,
    "ULAKNODE_AGENT_TOKEN": "t" * 32,
    "PUBLIC_URL": "https://mail.example.com",
}


def test_good_config_is_accepted():
    assert app_module._config_problems(GOOD_CONFIG) == []


@pytest.mark.parametrize(
    "name, value",
    [
        ("SECRET_KEY", ""),
        ("SECRET_KEY", "dev-secret-key"),
        ("SECRET_KEY", "change-me"),
        ("SECRET_KEY", "k" * 31),
        ("SECRET_KEY", "<output of: openssl rand -hex 32>"),
        ("ADMIN_PASSWORD", "<at least 12 characters>"),
        ("ULAKNODE_AGENT_TOKEN", "<same value as on the ulaknode side>"),
        ("ADMIN_PASSWORD", ""),
        ("ADMIN_PASSWORD", "ulaknode-admin"),
        ("ADMIN_PASSWORD", "change-me"),
        ("ADMIN_PASSWORD", "p" * 11),
        ("ULAKNODE_AGENT_TOKEN", ""),
        ("ULAKNODE_AGENT_TOKEN", "change-me"),
        ("PUBLIC_URL", ""),
        ("PUBLIC_URL", "mail.example.com"),
        ("PUBLIC_URL", "http://mail.example.com"),
        ("PUBLIC_URL", "https://mail.example.com/?a=b"),
        ("TRUSTED_PROXY", "*"),
    ],
)
def test_bad_config_is_rejected(name, value):
    problems = app_module._config_problems({**GOOD_CONFIG, name: value})
    assert len(problems) == 1
    assert problems[0].startswith(name)


def test_app_refuses_to_start_without_configuration():
    env = {k: v for k, v in os.environ.items() if k not in GOOD_CONFIG}
    result = subprocess.run(
        [sys.executable, "-c", "import app"],
        cwd=os.path.dirname(app_module.__file__),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert "Refusing to start" in result.stderr


def test_trusted_proxy_is_passed_to_server():
    assert "trusted_proxy" not in app_module._server_options({})
    options = app_module._server_options({"TRUSTED_PROXY": "127.0.0.1"})
    assert options["trusted_proxy"] == "127.0.0.1"
    assert options["trusted_proxy_headers"] == {"x-forwarded-for"}


# --- reset links, escaping, rate limits, CSRF ---


def test_reset_link_ignores_host_header(fake_smtp):
    # An attacker can get a valid CSRF token for their own session, whatever
    # Host they send, so the link itself must not depend on the request.
    attacker = FlaskClient(app, app.response_class, use_cookies=True)
    spoofed = {"base_url": "https://other.invalid"}
    token = _csrf_from(attacker.get("/password/reset", **spoofed))
    attacker.post("/password/reset", data={"email": "user@example.com", "csrf_token": token}, **spoofed)
    body = fake_smtp[-1].get_content()
    assert "https://mail.example.com/password/change?" in body
    assert "other.invalid" not in body


def test_password_change_escapes_reflected_values(client):
    payload = "x'><b id=probe>"
    response = client.post("/password/change", data={"email": payload, "token": payload, "password": ""})
    assert b"Password is required" in response.data
    assert b"<b id=probe>" not in response.data


def test_change_form_escapes_values(client):
    email = "o'brien@example.com"
    token = app_module._create_reset_token(email)
    response = client.get("/password/change", query_string={"email": email, "token": token})
    assert b"o&#39;brien@example.com" in response.data


def test_admin_panel_escapes_email(admin_client, fake_agent):
    fake_agent.show_response = "ERROR: mailbox not found"
    response = admin_client.get("/admin/dashboard", query_string={"email": "'><b id=probe>"})
    assert b"<b id=probe>" not in response.data


def test_reset_emails_are_limited_per_address(client, fake_smtp):
    responses = [client.post("/password/reset", data={"email": "user@example.com"}) for _ in range(5)]
    assert len(fake_smtp) == 3
    assert len({(r.status_code, r.data) for r in responses}) == 1


def test_reset_requests_are_limited_per_client(client, fake_smtp):
    for i in range(10):
        assert client.post("/password/reset", data={"email": "u{}@example.com".format(i)}).status_code == 200
    response = client.post("/password/reset", data={"email": "u10@example.com"})
    assert response.status_code == 429
    assert len(fake_smtp) == 10


def test_oversized_email_is_ignored(client, fake_agent, fake_smtp):
    response = client.post("/password/reset", data={"email": "a" * 300 + "@example.com"})
    assert response.status_code == 200
    assert fake_agent.calls == []
    assert fake_smtp == []


def test_admin_login_is_rate_limited(client):
    for _ in range(5):
        assert b"Incorrect password" in client.post("/admin", data={"password": "wrong"}).data
    response = client.post("/admin", data={"password": "test-admin-password"})
    assert response.status_code == 429
    assert b"Access denied" in client.get("/admin/dashboard").data


def test_admin_login_limit_is_per_client(client):
    for _ in range(6):
        client.post("/admin", data={"password": "wrong"})
    response = client.post(
        "/admin",
        data={"password": "test-admin-password"},
        environ_base={"REMOTE_ADDR": "192.0.2.10"},
    )
    assert response.status_code == 200
    assert b"Look up" in response.data


def test_successful_login_resets_the_limit(client):
    for _ in range(3):
        for _ in range(4):
            client.post("/admin", data={"password": "wrong"})
        assert client.post("/admin", data={"password": "test-admin-password"}).status_code == 200


def test_rate_limit_window_expires(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(app_module.time, "monotonic", lambda: now[0])
    limiter = app_module.RateLimiter(2, 60)
    assert [limiter.allow("a") for _ in range(3)] == [True, True, False]
    now[0] += 61
    assert limiter.allow("b")
    assert "a" not in limiter._hits
    assert limiter.allow("a")


@pytest.mark.parametrize("path", ["/password/reset", "/password/change", "/admin", "/admin/reset", "/admin/quota"])
@pytest.mark.parametrize("token", [None, "", "wrong", "w\u00f8ng"])
def test_post_without_valid_csrf_token_is_rejected(admin_client, fake_agent, fake_smtp, path, token):
    data = {"email": "user@example.com", "password": "newsecret", "quota_mb": "1", "token": "t"}
    if token is not None:
        data["csrf_token"] = token
    # FlaskClient.post bypasses the helper that adds the correct token.
    response = FlaskClient.post(admin_client, path, data=data)
    assert response.status_code == 400
    assert fake_agent.calls == []
    assert fake_smtp == []


def _csrf_from(response) -> str:
    match = re.search(rb"name='csrf_token' value='([\w-]+)'", response.data)
    assert match, "form had no CSRF token"
    return match.group(1).decode()


def test_rendered_forms_carry_a_working_csrf_token(fake_agent, fake_smtp):
    browser = FlaskClient(app, app.response_class, use_cookies=True)
    secure = {"base_url": "https://mail.example.com"}

    token = _csrf_from(browser.get("/password/reset", **secure))
    browser.post("/password/reset", data={"email": "user@example.com", "csrf_token": token}, **secure)

    reset_token = _latest_reset_token(fake_smtp, "user@example.com")
    form = browser.get("/password/change", query_string={"email": "user@example.com", "token": reset_token}, **secure)
    response = browser.post(
        "/password/change",
        data={"email": "user@example.com", "token": reset_token, "password": "newsecret", "csrf_token": _csrf_from(form)},
        **secure,
    )
    assert b"Password updated successfully" in response.data

    login = browser.get("/admin", **secure)
    dashboard = browser.post(
        "/admin", data={"password": "test-admin-password", "csrf_token": _csrf_from(login)}, **secure
    )
    assert b"Look up" in dashboard.data
    panel = browser.get("/admin/dashboard", query_string={"email": "user@example.com"}, **secure)
    for path, extra in (("/admin/quota", {"quota_mb": "10"}), ("/admin/reset", {})):
        response = browser.post(
            path, data={"email": "user@example.com", "csrf_token": _csrf_from(panel), **extra}, **secure
        )
        assert response.status_code == 200


def test_session_cookie_flags(client):
    cookie = client.get("/admin").headers["Set-Cookie"]
    for flag in ("Secure", "HttpOnly", "SameSite=Lax"):
        assert flag in cookie


# --- encrypted connections to ulaknode ---


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    """A self-signed certificate for mail.example.com and localhost."""
    if not shutil.which("openssl"):
        pytest.skip("openssl command not available")
    directory = tmp_path_factory.mktemp("tls")
    cert, key = str(directory / "cert.pem"), str(directory / "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=mail.example.com",
         "-addext", "subjectAltName=DNS:mail.example.com,DNS:localhost",
         "-keyout", key, "-out", cert],
        check=True, capture_output=True,
    )
    return cert, key


def _server_context(certificate):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    return context


@pytest.fixture
def serve():
    servers = []

    def start(handler, **attributes):
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        for name, value in attributes.items():
            setattr(server, name, value)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


class _TlsAgentHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            connection = self.server.context.wrap_socket(self.request, server_side=True)
        except OSError:
            return
        with connection, connection.makefile("rb") as reader:
            line = reader.readline()
            if line:
                self.server.lines.append(line)
                connection.sendall(b"OK: done\n")


@pytest.fixture
def tls_agent(serve, certificate, monkeypatch):
    server = serve(_TlsAgentHandler, context=_server_context(certificate), lines=[])
    monkeypatch.setenv("ULAKNODE_AGENT_PORT", str(server.server_address[1]))
    monkeypatch.setenv("ULAKNODE_AGENT_TLS", "yes")
    monkeypatch.setenv("ULAKNODE_AGENT_TLS_NAME", "mail.example.com")
    monkeypatch.setenv("ULAKNODE_TLS_CA_FILE", certificate[0])
    return server


def test_agent_call_over_tls(tls_agent):
    assert app_module._call_ulaknode_agent("SHOW", "user@example.com") == (True, "OK: done")
    assert tls_agent.lines[0].startswith(b"SHOW ")


def test_agent_certificate_name_defaults_to_host(tls_agent, monkeypatch):
    monkeypatch.delenv("ULAKNODE_AGENT_TLS_NAME")
    monkeypatch.setenv("ULAKNODE_AGENT_HOST", "localhost")
    assert app_module._call_ulaknode_agent("SHOW", "user@example.com")[0]


@pytest.mark.parametrize(
    "name, value",
    [
        ("ULAKNODE_AGENT_TLS_NAME", "other.example.com"),
        ("ULAKNODE_AGENT_TLS_NAME", ""),   # falls back to 127.0.0.1, not on the certificate
        ("ULAKNODE_TLS_CA_FILE", ""),      # self-signed, so the system store rejects it
    ],
)
def test_agent_tls_rejects_unverified_certificate(tls_agent, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    ok, detail = app_module._call_ulaknode_agent("PASSWD", "user@example.com", "newsecret")
    assert not ok
    assert "certificate" in detail.lower()
    assert tls_agent.lines == []


def test_agent_tls_never_falls_back_to_plaintext(serve, monkeypatch):
    received = []

    class PlaintextServer(socketserver.BaseRequestHandler):
        def handle(self):
            received.append(self.request.recv(4096))
            self.request.sendall(b"OK: done\n")

    server = serve(PlaintextServer)
    monkeypatch.setenv("ULAKNODE_AGENT_PORT", str(server.server_address[1]))
    monkeypatch.setenv("ULAKNODE_AGENT_TLS", "yes")

    ok, _ = app_module._call_ulaknode_agent("PASSWD", "user@example.com", "newsecret")

    assert not ok
    sent = b"".join(received)
    assert b"PASSWD" not in sent
    assert base64.b64encode(b"newsecret") not in sent
    assert base64.b64encode(b"test-shared-token") not in sent


def test_agent_reply_missing_is_explained(fake_agent):
    fake_agent.response = ""
    ok, detail = app_module._call_ulaknode_agent("PASSWD", "user@example.com", "newsecret")
    assert not ok
    assert "TLS setting" in detail


class _SmtpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        connection, encrypted = self.request, False
        reader = connection.makefile("rb")
        connection.sendall(b"220 fake\r\n")
        while True:
            line = reader.readline()
            if not line:
                return
            verb = line.split()[0].upper()
            if verb == b"EHLO":
                offer = self.server.context is not None and not encrypted
                connection.sendall(b"250-fake\r\n250 STARTTLS\r\n" if offer else b"250 fake\r\n")
            elif verb == b"STARTTLS":
                connection.sendall(b"220 go\r\n")
                try:
                    connection = self.server.context.wrap_socket(connection, server_side=True)
                except OSError:
                    return
                reader, encrypted = connection.makefile("rb"), True
            elif verb == b"DATA":
                connection.sendall(b"354 go\r\n")
                while reader.readline() not in (b".\r\n", b""):
                    pass
                self.server.deliveries.append(encrypted)
                connection.sendall(b"250 ok\r\n")
            elif verb == b"QUIT":
                connection.sendall(b"221 bye\r\n")
                return
            else:
                connection.sendall(b"250 ok\r\n")


@pytest.fixture
def smtp_server(serve, monkeypatch):
    monkeypatch.setattr(app_module.smtplib, "SMTP", REAL_SMTP)

    def start(context):
        server = serve(_SmtpHandler, context=context, deliveries=[])
        monkeypatch.setenv("SMTP_HOST", "localhost")
        monkeypatch.setenv("SMTP_PORT", str(server.server_address[1]))
        return server

    return start


def _send_reset_mail():
    return app_module._send_password_reset_email("user@example.com", "https://mail.example.com/x")


def test_reset_mail_uses_starttls(smtp_server, certificate, monkeypatch):
    server = smtp_server(_server_context(certificate))
    monkeypatch.setenv("SMTP_STARTTLS", "yes")
    monkeypatch.setenv("ULAKNODE_TLS_CA_FILE", certificate[0])
    assert _send_reset_mail() == (True, "sent")
    assert server.deliveries == [True]


def test_reset_mail_is_plain_when_starttls_is_off(smtp_server, certificate):
    server = smtp_server(_server_context(certificate))
    assert _send_reset_mail() == (True, "sent")
    assert server.deliveries == [False]


def test_reset_mail_not_sent_to_untrusted_certificate(smtp_server, certificate, monkeypatch):
    server = smtp_server(_server_context(certificate))
    monkeypatch.setenv("SMTP_STARTTLS", "yes")
    ok, detail = _send_reset_mail()
    assert not ok
    assert "certificate" in detail.lower()
    assert server.deliveries == []


def test_reset_mail_not_sent_when_starttls_is_missing(smtp_server, monkeypatch):
    server = smtp_server(None)
    monkeypatch.setenv("SMTP_STARTTLS", "yes")
    assert not _send_reset_mail()[0]
    assert server.deliveries == []


@pytest.mark.parametrize("name", ["ULAKNODE_AGENT_TLS", "SMTP_STARTTLS"])
@pytest.mark.parametrize("value, valid", [("", True), ("no", True), ("YES", True), ("1", True), ("ture", False), ("on", False)])
def test_tls_switches_are_validated(name, value, valid):
    problems = app_module._config_problems({**GOOD_CONFIG, name: value})
    assert (problems == []) is valid


def test_unreadable_ca_file_is_rejected(tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_text("not a certificate")
    for path in (str(bad), str(tmp_path / "missing.pem")):
        problems = app_module._config_problems({**GOOD_CONFIG, "ULAKNODE_TLS_CA_FILE": path})
        assert len(problems) == 1
        assert problems[0].startswith("ULAKNODE_TLS_CA_FILE")
