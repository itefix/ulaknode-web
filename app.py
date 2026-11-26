import base64
import hmac
import os
import secrets
import smtplib
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from urllib.parse import urlencode, urlsplit

from flask import Flask, render_template_string, request, session, url_for
from markupsafe import Markup
from waitress import serve

APP_VERSION = (
    open(os.path.join(os.path.dirname(__file__), "VERSION")).read().strip()
)

# Values that appear in this project's code, docs or history, and so are public.
PLACEHOLDER_SECRETS = {"change-me", "changeme", "dev-secret-key", "ulaknode-admin"}
MIN_SECRET_KEY_LENGTH = 32
MIN_ADMIN_PASSWORD_LENGTH = 12
ENABLED_VALUES = {"yes", "true", "1"}
DISABLED_VALUES = {"", "no", "false", "0"}


def _enabled(env, name: str) -> bool:
    return env.get(name, "").strip().lower() in ENABLED_VALUES


def _tls_context(env) -> ssl.SSLContext:
    # Verifies the certificate chain and host name. With ULAKNODE_TLS_CA_FILE
    # set, only the authorities in that file are trusted.
    return ssl.create_default_context(cafile=env.get("ULAKNODE_TLS_CA_FILE") or None)


def _config_problems(env) -> list:
    problems = []
    required = (
        ("SECRET_KEY", MIN_SECRET_KEY_LENGTH),
        ("ADMIN_PASSWORD", MIN_ADMIN_PASSWORD_LENGTH),
        ("ULAKNODE_AGENT_TOKEN", 1),
    )
    for name, min_length in required:
        value = env.get(name, "")
        if not value:
            problems.append("{} is not set".format(name))
        elif value.strip().lower() in PLACEHOLDER_SECRETS or (value.startswith("<") and value.endswith(">")):
            problems.append("{} is a published placeholder value".format(name))
        elif len(value) < min_length:
            problems.append("{} must be at least {} characters".format(name, min_length))

    public_url = env.get("PUBLIC_URL", "")
    parts = urlsplit(public_url)
    local = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if not public_url:
        problems.append("PUBLIC_URL is not set")
    elif (
        not parts.hostname
        or parts.query
        or parts.fragment
        or not (parts.scheme == "https" or (parts.scheme == "http" and local))
    ):
        problems.append("PUBLIC_URL must be an https:// URL (http:// is accepted for localhost only)")

    if env.get("TRUSTED_PROXY") == "*":
        problems.append("TRUSTED_PROXY must be the proxy's IP address, not '*'")

    # A typo must not silently leave a connection unencrypted.
    for name in ("ULAKNODE_AGENT_TLS", "SMTP_STARTTLS"):
        if env.get(name, "").strip().lower() not in ENABLED_VALUES | DISABLED_VALUES:
            problems.append("{} must be yes or no".format(name))
    if env.get("ULAKNODE_TLS_CA_FILE"):
        try:
            _tls_context(env)
        except (OSError, ValueError) as exc:
            problems.append("ULAKNODE_TLS_CA_FILE can't be loaded: {}".format(exc))
    return problems


_problems = _config_problems(os.environ)
if _problems:
    raise RuntimeError("Refusing to start: {}. See README.md.".format("; ".join(_problems)))

ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
PUBLIC_URL = os.environ["PUBLIC_URL"].rstrip("/")

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config.update(
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=PUBLIC_URL.startswith("https://"),
)

PASSWORD_RESET_HEADER = os.getenv("PASSWORD_RESET_HEADER", "")
ADMIN_HEADER = os.getenv("ADMIN_HEADER", "")

RESET_TOKEN_TTL_SECONDS = 1800
RESET_TOKENS = {}
MAX_EMAIL_LENGTH = 254


class RateLimiter:
    """Allows `limit` hits per key within a sliding window. In-memory, per process."""

    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window_seconds = window_seconds
        self._hits = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            for stale in [k for k, hits in self._hits.items() if hits[-1] <= cutoff]:
                del self._hits[stale]
            hits = [t for t in self._hits.get(key, []) if t > cutoff]
            allowed = len(hits) < self.limit
            if allowed:
                hits.append(now)
            self._hits[key] = hits
            return allowed

    def forget(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._hits.clear()


ADMIN_LOGIN_LIMITER = RateLimiter(5, 15 * 60)
RESET_CLIENT_LIMITER = RateLimiter(10, 60 * 60)
RESET_EMAIL_LIMITER = RateLimiter(3, 60 * 60)

_BACKGROUND = ThreadPoolExecutor(max_workers=2)

HTML_TEMPLATE = """
<!doctype html>
<html>
  <head>
    <meta charset=\"utf-8\">
    <title>{{ title }}</title>
    <link rel=\"stylesheet\" href=\"{{ stylesheet }}\">
  </head>
  <body>
    <header>{{ header }}</header>
    <h1>{{ title }}</h1>
    {% if message %}<p>{{ message }}</p>{% endif %}
    {% if error %}<p style=\"color:red\">{{ error }}</p>{% endif %}
    {{ content }}
    <footer>{{ version }}</footer>
  </body>
</html>
"""

CSRF_FIELD = "<input type='hidden' name='csrf_token' value='{{ csrf_token() }}'>"

RESET_REQUEST_FORM = """
<form method='post' action='/password/reset'>
  """ + CSRF_FIELD + """
  <label>Email: <input type='email' name='email' required></label><br><br>
  <button type='submit'>Send reset link</button>
</form>
"""

CHANGE_PASSWORD_FORM = """
<form method='post' action='/password/change'>
  """ + CSRF_FIELD + """
  <input type='hidden' name='email' value='{{ email }}'>
  <input type='hidden' name='token' value='{{ token }}'>
  <label>New password: <input type='password' name='password' required></label><br><br>
  <button type='submit'>Update password</button>
</form>
"""

ADMIN_LOGIN_FORM = """
<form method='post' action='/admin'>
  """ + CSRF_FIELD + """
  <label>Password: <input type='password' name='password' required></label><br><br>
  <button type='submit'>Enter admin panel</button>
</form>
"""

ADMIN_PANEL = """
<form method='get' action='/admin/dashboard'>
  <label>Email: <input type='email' name='email' value='{{ email }}' required></label>
  <button type='submit'>Look up</button>
</form>
{% if email and info is none %}
<p>No mailbox found for {{ email }}.</p>
{% elif info is not none %}
<h2>Current settings for {{ email }}</h2>
<table>
  <tr><th>Maildir</th><td>{{ info.get('maildir', 'unknown') }}</td></tr>
  <tr><th>Quota</th><td>{{ info.get('quota', 'unknown') }}</td></tr>
</table>
<form method='post' action='/admin/reset'>
  """ + CSRF_FIELD + """
  <input type='hidden' name='email' value='{{ email }}'>
  <button type='submit'>Reset password</button>
</form>
<form method='post' action='/admin/quota'>
  """ + CSRF_FIELD + """
  <input type='hidden' name='email' value='{{ email }}'>
  <label>New quota (MB): <input type='number' name='quota_mb' required></label>
  <button type='submit'>Update quota</button>
</form>
{% endif %}
"""


def _csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = _csrf_token


def _fragment(template: str, **context) -> Markup:
    # render_template_string auto-escapes every {{ value }}.
    return Markup(render_template_string(template, **context))


def _link(href: str, text: str) -> Markup:
    return Markup("<a href='{}'>{}</a>").format(href, text)


def _agent_address() -> tuple:
    host = os.getenv("ULAKNODE_AGENT_HOST", "127.0.0.1")
    port = int(os.getenv("ULAKNODE_AGENT_PORT", "8787"))
    return host, port


def _connect_to_agent() -> socket.socket:
    host, port = _agent_address()
    sock = socket.create_connection((host, port), timeout=5)
    if not _enabled(os.environ, "ULAKNODE_AGENT_TLS"):
        return sock
    try:
        name = os.getenv("ULAKNODE_AGENT_TLS_NAME") or host
        return _tls_context(os.environ).wrap_socket(sock, server_hostname=name)
    except (OSError, ValueError):
        sock.close()
        raise


def _call_ulaknode_agent(command: str, *args: str) -> tuple:
    # ulaknode-agent requires this as the first argument on every request
    # (added because the protocol had no authentication at all) and rejects
    # everything if it doesn't match its own ULAKNODE_AGENT_TOKEN exactly —
    # must be set here to the identical value.
    token = os.getenv("ULAKNODE_AGENT_TOKEN", "")
    all_args = (token,) + args
    encoded = " ".join(base64.b64encode(arg.encode()).decode() for arg in all_args)
    line = "{} {}\n".format(command, encoded).encode()
    try:
        with _connect_to_agent() as sock:
            sock.sendall(line)
            # The agent reads a single line, so closing our side is optional,
            # and over TLS it would make the reply unreadable.
            if not isinstance(sock, ssl.SSLSocket):
                sock.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
    except (OSError, ValueError) as exc:
        return False, "Could not reach ulaknode-agent: {}".format(exc)

    response = b"".join(chunks).decode(errors="replace").strip()
    if not response:
        return False, "ulaknode-agent closed the connection without replying. Check that both sides have the same TLS setting."
    return response.startswith("OK"), response


def _generate_temp_password() -> str:
    return secrets.token_urlsafe(12)


def _update_ulaknode_agent(email: str, password: str) -> tuple:
    return _call_ulaknode_agent("PASSWD", email, password)


def _quota_set_ulaknode_agent(email: str, quota_mb: int) -> tuple:
    limit = "0" if quota_mb <= 0 else "{}M".format(quota_mb)
    return _call_ulaknode_agent("QUOTA-SET", email, limit)


def _show_ulaknode_agent(email: str) -> tuple:
    return _call_ulaknode_agent("SHOW", email)


def _parse_mailbox_show(detail: str) -> dict:
    _, _, body = detail.partition(": ")
    info = {}
    for line in body.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            info[key.strip().lower()] = value.strip()
    return info


def _create_reset_token(email: str) -> str:
    token = secrets.token_urlsafe(32)
    RESET_TOKENS[token] = (email, time.time() + RESET_TOKEN_TTL_SECONDS)
    return token


def _reset_token_valid(token: str, email: str) -> bool:
    entry = RESET_TOKENS.get(token)
    if not entry:
        return False
    stored_email, expires_at = entry
    return stored_email == email and time.time() <= expires_at


def _consume_reset_token(token: str, email: str) -> bool:
    valid = _reset_token_valid(token, email)
    RESET_TOKENS.pop(token, None)
    return valid


def _smtp_address() -> tuple:
    host = os.getenv("SMTP_HOST", "127.0.0.1")
    port = int(os.getenv("SMTP_PORT", "25"))
    return host, port


def _send_password_reset_email(email: str, reset_url: str) -> tuple:
    message = EmailMessage()
    message["Subject"] = "Password reset request"
    sender = os.getenv("MAIL_FROM", "no-reply@localhost")
    message["From"] = sender
    message["To"] = email
    # ulaknode's mail filters reject messages without a Date from any client
    # other than loopback.
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=parseaddr(sender)[1].rpartition("@")[2] or "localhost")
    message.set_content(
        "A password reset was requested for this address.\n\n"
        "Reset your password: {}\n\n"
        "This link expires in 30 minutes. If you did not request this, ignore this email.".format(reset_url)
    )

    host, port = _smtp_address()
    try:
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            if _enabled(os.environ, "SMTP_STARTTLS"):
                # Raises, so nothing is sent, if TLS can't be established.
                smtp.starttls(context=_tls_context(os.environ))
            smtp.send_message(message)
    except (OSError, ValueError, smtplib.SMTPException) as exc:
        return False, "Could not send reset email: {}".format(exc)
    return True, "sent"


def _deliver_reset_link(email: str) -> None:
    exists, detail = _show_ulaknode_agent(email)
    if not exists:
        app.logger.warning("No password reset email for %r: %s", email, detail)
        return

    token = _create_reset_token(email)
    # Built from PUBLIC_URL, never from the request: the Host header is
    # controlled by whoever sends the request.
    reset_url = "{}/password/change?{}".format(PUBLIC_URL, urlencode({"email": email, "token": token}))
    ok, detail = _send_password_reset_email(email, reset_url)
    if not ok:
        app.logger.error("Password reset email to %r failed: %s", email, detail)


def _run_in_background(func, *args) -> None:
    def task():
        try:
            func(*args)
        except Exception:
            app.logger.exception("Background task failed")

    _BACKGROUND.submit(task)


def render_page(title: str, message: str = "", error: str = "", content: str = "", stylesheet: str = "", header: str = ""):
    return render_template_string(
        HTML_TEMPLATE,
        title=title,
        message=message,
        error=error,
        content=content,
        stylesheet=stylesheet,
        header=header,
        version=APP_VERSION,
    )


def _branded_header(custom: str) -> str:
    return "Ulaknode {}".format(custom) if custom else "Ulaknode"


def render_password_page(title: str, message: str = "", error: str = "", content: str = ""):
    return render_page(
        title,
        message=message,
        error=error,
        content=content,
        stylesheet=url_for("static", filename="password-reset.css"),
        header=_branded_header(PASSWORD_RESET_HEADER),
    )


def render_admin_page(title: str, message: str = "", error: str = "", content: str = ""):
    return render_page(
        title,
        message=message,
        error=error,
        content=content,
        stylesheet=url_for("static", filename="admin.css"),
        header=_branded_header(ADMIN_HEADER),
    )


@app.get("/version")
def version():
    return APP_VERSION


@app.before_request
def _verify_csrf_token():
    if request.method != "POST":
        return None
    expected = session.get("csrf_token", "")
    received = request.form.get("csrf_token", "")
    if expected and hmac.compare_digest(received.encode(), expected.encode()):
        return None

    is_admin = request.path.startswith("/admin")
    render = render_admin_page if is_admin else render_password_page
    return render(
        "Request rejected",
        error="This form has expired. Reload it and try again, using the site's public address with cookies enabled.",
        content=_link("/admin" if is_admin else "/password/reset", "Start again"),
    ), 400


def _invalid_reset_link_page():
    return render_password_page(
        "Change password",
        error="This reset link is invalid or has expired",
        content=_link("/password/reset", "Request a new link"),
    )


@app.get("/password/reset")
def password_reset_form():
    return render_password_page("Password reset", content=_fragment(RESET_REQUEST_FORM))


@app.post("/password/reset")
def password_reset_submit():
    email = request.form.get("email", "").strip().lower()
    if not email:
        return render_password_page("Password reset", error="Email is required", content=_link("/password/reset", "Try again"))

    if not RESET_CLIENT_LIMITER.allow(request.remote_addr or ""):
        return render_password_page("Password reset", error="Too many requests. Try again later."), 429

    # Over the per-address limit, and for unknown or oversized addresses, the
    # response stays the same. The mailbox lookup and the send run in the
    # background so response time doesn't reveal whether the account exists.
    if len(email) <= MAX_EMAIL_LENGTH and RESET_EMAIL_LIMITER.allow(email):
        _run_in_background(_deliver_reset_link, email)

    return render_password_page(
        "Password reset",
        message="If the account exists, a reset link was emailed to that address. It expires in 30 minutes.",
    )


@app.get("/password/change")
def password_change_form():
    email = request.args.get("email", "").strip().lower()
    token = request.args.get("token", "")
    if not email or not token or not _reset_token_valid(token, email):
        return _invalid_reset_link_page()
    return render_password_page("Change password", content=_fragment(CHANGE_PASSWORD_FORM, email=email, token=token))


@app.post("/password/change")
def password_change_submit():
    email = request.form.get("email", "").strip().lower()
    token = request.form.get("token", "")
    password = request.form.get("password", "").strip()
    if not email or not token:
        return _invalid_reset_link_page()
    if not password:
        return render_password_page(
            "Change password",
            error="Password is required",
            content=_link(url_for("password_change_form", email=email, token=token), "Try again"),
        )
    if not _consume_reset_token(token, email):
        return _invalid_reset_link_page()

    ok, detail = _update_ulaknode_agent(email, password)
    if not ok:
        return render_password_page("Change password", error="Password update failed: {}".format(detail), content=_link("/password/reset", "Request a new link"))

    return render_password_page("Change password", message="Password updated successfully")


@app.get("/admin")
def admin_login_form():
    return render_admin_page("Admin login", content=_fragment(ADMIN_LOGIN_FORM))


@app.post("/admin")
def admin_login_submit():
    client = request.remote_addr or ""
    if not ADMIN_LOGIN_LIMITER.allow(client):
        return render_admin_page("Admin login", error="Too many login attempts. Try again in 15 minutes."), 429

    password = request.form.get("password", "")
    if not hmac.compare_digest(password.encode(), ADMIN_PASSWORD.encode()):
        app.logger.warning("Failed admin login from %s", client)
        return render_admin_page("Admin login", error="Incorrect password", content=_link("/admin", "Try again"))

    ADMIN_LOGIN_LIMITER.forget(client)
    session.clear()
    session["admin_authenticated"] = True
    return admin_dashboard()


def _admin_panel_content(email: str = "") -> Markup:
    info = None
    if email:
        ok, detail = _show_ulaknode_agent(email)
        if ok:
            info = _parse_mailbox_show(detail)
    return _fragment(ADMIN_PANEL, email=email, info=info)


@app.get("/admin/dashboard")
def admin_dashboard():
    if not session.get("admin_authenticated"):
        return render_admin_page("Admin panel", error="Access denied", content=_link("/admin", "Login"))

    email = request.args.get("email", "").strip().lower()
    return render_admin_page("Admin panel", content=_admin_panel_content(email))


@app.post("/admin/quota")
def admin_update_quota():
    if not session.get("admin_authenticated"):
        return render_admin_page("Admin panel", error="Access denied", content=_link("/admin", "Login"))

    email = request.form.get("email", "").strip().lower()
    quota_mb = request.form.get("quota_mb", "").strip()
    if not email:
        return render_admin_page("Admin panel", error="Email is required", content=_admin_panel_content())
    try:
        quota_value = int(quota_mb)
    except ValueError:
        return render_admin_page("Admin panel", error="Quota must be a number", content=_admin_panel_content(email))

    ok, detail = _quota_set_ulaknode_agent(email, quota_value)
    if not ok:
        return render_admin_page("Admin panel", error="Quota update failed: {}".format(detail), content=_admin_panel_content(email))

    return render_admin_page("Admin panel", message="Quota updated successfully", content=_admin_panel_content(email))


@app.post("/admin/reset")
def admin_reset_user_password():
    if not session.get("admin_authenticated"):
        return render_admin_page("Admin panel", error="Access denied", content=_link("/admin", "Login"))

    email = request.form.get("email", "").strip().lower()
    if not email:
        return render_admin_page("Admin panel", error="Email is required", content=_admin_panel_content())

    temp_password = _generate_temp_password()
    ok, detail = _update_ulaknode_agent(email, temp_password)
    if not ok:
        return render_admin_page("Admin panel", error="Password reset failed: {}".format(detail), content=_admin_panel_content(email))

    return render_admin_page(
        "Admin panel",
        message="Password reset for {}. Temporary password: {}".format(email, temp_password),
        content=_admin_panel_content(email),
    )


def _server_options(env) -> dict:
    options = {"host": env.get("HOST", "0.0.0.0"), "port": int(env.get("PORT", "5000"))}
    proxy = env.get("TRUSTED_PROXY", "")
    if proxy:
        # Take the client address from the proxy, so rate limits apply per
        # client rather than to the proxy as a whole.
        options.update(trusted_proxy=proxy, trusted_proxy_headers={"x-forwarded-for"})
    return options


if __name__ == "__main__":
    serve(app, **_server_options(os.environ))
