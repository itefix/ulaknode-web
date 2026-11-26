# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.4.0] - 2026-11-26

**Breaking:** the app now needs new configuration and refuses to start
without it. Read "Upgrading" below before updating.

### Security

- Password reset links are built from `PUBLIC_URL`. They previously took
  their hostname from the request's `Host` header, so an attacker could have
  a valid reset token sent to a server of their choosing.
- Removed the default `SECRET_KEY` and `ADMIN_PASSWORD`. With a known
  signing key, anyone could forge an admin session.
- Fixed reflected cross-site scripting on `/password/change`. All values in
  pages are now auto-escaped.
- Reset emails are sent only to existing mailboxes. They could previously be
  sent to any address.
- Added rate limits: 5 admin login attempts per client per 15 minutes; 10
  reset requests per client and 3 per email address per hour.
- All form submissions require a CSRF token. The session cookie is
  `SameSite=Lax`, and `Secure` when `PUBLIC_URL` is `https`.

### Fixed

- Reset emails now carry `Date` and `Message-ID` headers. Without a `Date`,
  `ulaknode` rejected them whenever the app connected from anywhere other than
  loopback.

### Added

- `TRUSTED_PROXY`, so rate limits see real client addresses behind a reverse
  proxy.
- Optional encryption of both connections to `ulaknode`, with certificate
  verification: `ULAKNODE_AGENT_TLS` (needs `ulaknode` 2.10.0 or later) and
  `SMTP_STARTTLS`, plus `ULAKNODE_AGENT_TLS_NAME` and `ULAKNODE_TLS_CA_FILE`.
  Both are off by default.
- BSD 2-Clause `LICENSE`.
- `.dockerignore`, keeping `.git`, `.env` and local environments out of the
  image.

### Changed

- Images are published to `ghcr.io/itefix/ulaknode-web` instead of Docker Hub
  (`itefixnet/ulaknode-web`). `docker-compose.yml` uses that image unless run
  with `--build`.

### Upgrading

- Change the image name to `ghcr.io/itefix/ulaknode-web`.
- Set `PUBLIC_URL` to the `https://` address users reach the app at (`http://`
  is accepted for `localhost` only).
- Set `SECRET_KEY` (at least 32 characters) and `ADMIN_PASSWORD` (at least
  12). Placeholder values such as `change-me` are rejected, including for
  `ULAKNODE_AGENT_TOKEN`.
- Behind a reverse proxy, set `TRUSTED_PROXY` to its IP address and have it
  send `X-Forwarded-For`.
- With an `https` `PUBLIC_URL`, sign-in and forms work only over HTTPS.
- `docker-compose.yml` now reads these values, and `MAIL_FROM`, from the
  environment or a `.env` file.
- `docker-compose.yml` now uses host networking, and the app listens on
  `127.0.0.1` unless `HOST` says otherwise. `ulaknode` must run with
  `network_mode: host` too. The previous bridge setup could not reach the
  agent or SMTP as written.

## [1.3.0] - 2026-08-25

### Security

- **`ulaknode-agent` calls now carry a shared-secret token.** Its protocol
  had no authentication at all — anything that could reach the port could
  change any mailbox's password. `_call_ulaknode_agent` now sends
  `ULAKNODE_AGENT_TOKEN` as the first (base64-encoded) argument on every
  request, matching the token `ulaknode-agent` now requires on its side.

### Changed

- **Requires `ULAKNODE_AGENT_TOKEN` to be set**, matching the identical
  value configured on the ulaknode side — `docker-compose.yml` documents
  this alongside `ULAKNODE_AGENT_HOST`/`ULAKNODE_AGENT_PORT`. Without it
  (or with a mismatched value), every `ulaknode-agent` call now fails —
  this is a breaking change for any existing deployment; update both
  sides together.

## [1.2.2] - 2026-07-26

### Changed
- Footer now shows just the version number, not "Ulaknode v" prefixed.

## [1.2.1] - 2026-07-26

### Changed
- Each interface's header now always reads "Ulaknode"; `PASSWORD_RESET_HEADER` /
  `ADMIN_HEADER` append interface-specific text after it instead of
  replacing it, and the header is no longer hidden when unset.

### Added
- Small version footer ("Ulaknode v`<VERSION>`") at the bottom of every page.

## [1.2.0] - 2026-07-26

### Added
- Per-endpoint styling: `static/password-reset.css` and `static/admin.css`,
  each independently editable (or bind-mountable, without a rebuild) and
  led by a `:root { ... }` block of custom properties for font family,
  font size, and colors.
- Optional header banner per endpoint, shown above the page's `<h1>` when
  set — `PASSWORD_RESET_HEADER` / `ADMIN_HEADER` environment variables,
  empty (no banner) by default.

## [1.1.1] - 2026-07-26

### Removed
- The `/` landing page listing both interfaces. Only `/password/reset` and
  `/admin` are served now; there's no shared/common UI between them.

## [1.1.0] - 2026-07-26

### Changed
- Admin panel replaced: instead of a dashboard listing hardcoded demo
  accounts, it now takes an email address, looks up that mailbox's live
  settings via `ulaknode-agent`'s new `SHOW` command, and offers two
  actions scoped to it — reset password, set quota. Fixes two problems
  with the old dashboard: it listed a fake `user@example.com` entry that
  didn't correspond to a real mailbox, and showed quota as `0` for real
  accounts because it only reflected local in-process state rather than
  the mailbox's actual quota.
- Removed the in-memory `USERS` dict entirely; the app no longer keeps
  any local copy of mailbox state, real or fake.
- Admin password reset ("Reset password" for a looked-up mailbox) is now
  a POST action (`/admin/reset`) instead of a side-effecting GET
  (`/admin/user/<email>/reset`).

### Requires
- `ulaknode` >= 2.3.0 (`ulaknode-agent`'s `SHOW` command).

## [1.0.1] - 2026-07-26

### Fixed
- Password reset links now always render with an `https://` scheme,
  regardless of the scheme the request arrived on, so a plain-HTTP hop in
  front of the app (e.g. a proxy that talks HTTP to this backend) can no
  longer cause an insecure link to be emailed.

### Added
- `/version` endpoint returning the running app's version, so a deployed
  container's actual version can be checked without shelling in.

## [1.0.0] - 2026-07-18

Initial tagged release, corresponding to `itefixnet/ulaknode-web:1.0.0`.

### Added
- Password reset / change flow: request a link by email, set a new password
  via a single-use, time-limited token.
- Admin panel: reset a user's password to a generated temporary one, update
  a user's quota.
- Integration with `ulaknode-agent` (TCP RPC) to apply password/quota
  changes on the real Ulaknode mailbox server.
- Password reset emails sent directly via `smtplib` to `ulaknode`'s Postfix.
- Serve via waitress instead of the Flask development server.

### Changed
- Password reset response no longer reveals whether an account exists
  (same generic message regardless of outcome); admin password made
  configurable via the `ADMIN_PASSWORD` environment variable.
