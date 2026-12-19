"""
Configuration module — loads settings from environment / .env file.
"""
import os

# Try loading .env if python-dotenv is available
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))
except ImportError:
    pass


API_PORT = int(os.getenv("API_PORT", "9000"))
# Listen on this machine only by default. Set API_HOST=0.0.0.0 only if other machines must reach the API.
API_HOST = os.getenv("API_HOST", "127.0.0.1").strip() or "127.0.0.1"
LOG_LEVEL = os.getenv("LOG_LEVEL", "info").lower()
SESSION_TTL_MINUTES = int(os.getenv("SESSION_TTL_MINUTES", "30"))

# ── LDAP transport security ──────────────────────────────────────────────────
# Verify the domain controller's TLS certificate (default ON). For a lab DC with a
# self-signed certificate, prefer LDAP_CA_FILE over turning verification off.
LDAP_TLS_VERIFY = os.getenv("LDAP_TLS_VERIFY", "true").strip().lower() not in ("false", "0", "no", "off")
# PEM file with your domain's CA certificate (export it from the CA, or from the DC's certificate chain).
LDAP_CA_FILE = os.getenv("LDAP_CA_FILE", "").strip() or None
# Extra names the DC certificate may carry. Needed when you connect by IP address,
# because certificates list host names (e.g. earth-dc.marvel.local), not IPs.
LDAP_TLS_VALID_NAMES = [n.strip() for n in os.getenv("LDAP_TLS_VALID_NAMES", "").split(",") if n.strip()]
# Never send a password unencrypted unless explicitly allowed (plain LDAP on 389 without StartTLS).
LDAP_ALLOW_PLAINTEXT_BIND = os.getenv("LDAP_ALLOW_PLAINTEXT_BIND", "false").strip().lower() == "true"

CORS_ORIGINS = [
    o.strip()
    for o in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:9000,http://127.0.0.1:9000"
    ).split(",")
    if o.strip()
]
