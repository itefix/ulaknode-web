import os

# app.py refuses to start without these, so set them before it is imported.
os.environ.update(
    SECRET_KEY="test-secret-key-0123456789abcdef0123456789",
    ADMIN_PASSWORD="test-admin-password",
    ULAKNODE_AGENT_TOKEN="test-shared-token",
    PUBLIC_URL="https://mail.example.com",
)
for name in ("TRUSTED_PROXY", "ULAKNODE_AGENT_TLS", "ULAKNODE_AGENT_TLS_NAME", "SMTP_STARTTLS", "ULAKNODE_TLS_CA_FILE"):
    os.environ.pop(name, None)
