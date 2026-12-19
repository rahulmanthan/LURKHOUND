"""
LDAP / LDAPS authentication to the domain controller.
Credentials are NEVER stored; they are used only in memory for the bind.

Transport security
------------------
* LDAPS (636): the DC certificate is verified by default (LDAP_TLS_VERIFY=true),
  including the host name. Use LDAP_CA_FILE for a private domain CA and
  LDAP_TLS_VALID_NAMES when you connect by IP address.
* LDAP (389): the connection is upgraded with StartTLS before any password is
  sent. A SIMPLE bind is never sent in clear text unless LDAP_ALLOW_PLAINTEXT_BIND=true.

Auth strategy
-------------
1. NTLM (DOMAIN\\user). It may fail on OpenSSL 3.x, where MD4 is removed.
2. Fallback: SIMPLE bind (user@domain), only over an encrypted channel.
"""
import logging
import ssl
from typing import List, Optional, Tuple

from ldap3 import Server, Connection, ALL, NTLM, SIMPLE, Tls
from ldap3.core.exceptions import LDAPException, LDAPBindError, LDAPSocketOpenError

import config

logger = logging.getLogger(__name__)

CERT_HELP = (
    "The domain controller's certificate could not be verified. Fix one of these in .env and restart the backend: "
    "connect with the DC's host name as it appears on its certificate (for example dc01.corp.local) or list that "
    "name in LDAP_TLS_VALID_NAMES; set LDAP_CA_FILE to your domain CA certificate (PEM); or, for a throw-away "
    "lab only, set LDAP_TLS_VERIFY=false."
)


def _is_cert_error(exc: BaseException) -> bool:
    text = f"{type(exc).__name__} {exc}".lower()
    return any(k in text for k in ("certificate", "cert_verify", "ssl", "tls", "hostname", "doesn't match"))


def build_tls(domain: str = "") -> Tls:
    """TLS settings for both LDAPS and StartTLS."""
    if not config.LDAP_TLS_VERIFY:
        return Tls(validate=ssl.CERT_NONE)
    names: List[str] = list(config.LDAP_TLS_VALID_NAMES)
    if domain:
        names.append(domain)   # DC certificates from AD CS usually include the domain's DNS name
    return Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=config.LDAP_CA_FILE, valid_names=names or None)


def build_server(dc_ip: str, use_ldaps: bool = True, domain: str = "") -> Server:
    """Server object for LDAPS (636) or LDAP (389, StartTLS-capable)."""
    tls = build_tls(domain)
    if use_ldaps:
        return Server(dc_ip, port=636, use_ssl=True, tls=tls, get_info=ALL)
    return Server(dc_ip, port=389, use_ssl=False, tls=tls, get_info=ALL)


def _secure_channel(conn: Connection, server: Server) -> bool:
    """Make sure the connection is encrypted before a password is sent. Returns True when it is."""
    if server.ssl:
        return True
    try:
        conn.open()
        if conn.start_tls():
            return True
    except LDAPException as e:
        if _is_cert_error(e):
            raise
        logger.warning(f"StartTLS failed: {e}")
    return False


def _bind_ntlm(server: Server, domain: str, username: str, password: str) -> Tuple[bool, Optional[Connection], str]:
    """NTLM authentication (DOMAIN\\username). NTLM never sends the password itself."""
    user_str = f"{domain}\\{username}"
    conn = Connection(server, user=user_str, password=password, authentication=NTLM, auto_bind=False, receive_timeout=30)
    if not server.ssl and not _secure_channel(conn, server):
        logger.warning("LDAP session is not encrypted (StartTLS unavailable); NTLM protects the password but not the data.")
    if conn.bind():
        logger.info(f"NTLM auth successful for {user_str}")
        return True, conn, "Authentication successful (NTLM)"
    return False, None, f"NTLM bind failed: {conn.result.get('description', 'Invalid credentials')}"


def _bind_simple(server: Server, domain: str, username: str, password: str) -> Tuple[bool, Optional[Connection], str]:
    """SIMPLE authentication (user@domain). Only ever sent over an encrypted channel."""
    for user_str in [f"{username}@{domain}", username]:
        conn = Connection(server, user=user_str, password=password, authentication=SIMPLE, auto_bind=False, receive_timeout=30)
        try:
            if not _secure_channel(conn, server) and not config.LDAP_ALLOW_PLAINTEXT_BIND:
                try:
                    conn.unbind()
                except Exception:
                    pass
                return False, None, (
                    "Refusing to send your password unencrypted: StartTLS is not available on port 389. "
                    "Use LDAPS, or enable StartTLS on the domain controller."
                )
            if conn.bind():
                logger.info(f"SIMPLE auth successful for {user_str}")
                return True, conn, "Authentication successful (SIMPLE over TLS)"
        except LDAPException as e:
            if _is_cert_error(e):
                raise
    return False, None, "SIMPLE bind failed: invalid credentials or account locked"


def authenticate(dc_ip: str, username: str, password: str, domain: str,
                 use_ldaps: bool = True) -> Tuple[bool, Optional[Connection], str]:
    """
    Authenticate to Active Directory via LDAPS (or LDAP + StartTLS).
    Returns (success, connection, message). Passwords are not persisted.
    """
    try:
        server = build_server(dc_ip, use_ldaps, domain)

        # ── Attempt 1: NTLM ──────────────────────────────────────────
        try:
            ok, conn, msg = _bind_ntlm(server, domain, username, password)
            if ok:
                return True, conn, msg
            if "invalidCredentials" in msg or "Invalid credentials" in msg:
                return False, None, "Authentication failed: Invalid credentials"
        except Exception as e:
            if _is_cert_error(e) and config.LDAP_TLS_VERIFY:
                return False, None, CERT_HELP
            err = str(e).lower()
            if "md4" in err or "unsupported hash" in err or "unknown message digest" in err:
                logger.warning("NTLM blocked by OpenSSL (MD4 removed) — falling back to SIMPLE over TLS")
            elif "invalidcredentials" in err or "invalid credentials" in err:
                return False, None, "Authentication failed: Invalid credentials"
            else:
                logger.warning(f"NTLM failed ({e}), trying SIMPLE fallback")

        # ── Attempt 2: SIMPLE, encrypted only ────────────────────────
        ok, conn, msg = _bind_simple(server, domain, username, password)
        return (True, conn, msg) if ok else (False, None, msg)

    except LDAPBindError as e:
        return False, None, f"Invalid credentials: {str(e)}"
    except LDAPSocketOpenError as e:
        if _is_cert_error(e) and config.LDAP_TLS_VERIFY:
            return False, None, CERT_HELP
        return False, None, (
            f"Cannot connect to {dc_ip}:{636 if use_ldaps else 389}. "
            f"Ensure the DC is reachable and LDAPS is enabled. Error: {str(e)}"
        )
    except LDAPException as e:
        if _is_cert_error(e) and config.LDAP_TLS_VERIFY:
            return False, None, CERT_HELP
        return False, None, f"LDAP error: {str(e)}"
    except Exception as e:
        if _is_cert_error(e) and config.LDAP_TLS_VERIFY:
            return False, None, CERT_HELP
        return False, None, f"Unexpected error: {str(e)}"
    finally:
        password = None  # noqa: F841 — belt-and-suspenders clear


def get_base_dn(domain: str) -> str:
    """Convert domain name to LDAP base DN. e.g., MARVEL.local -> DC=MARVEL,DC=local"""
    return ",".join(f"DC={part}" for part in domain.split("."))


def close_connection(conn: Optional[Connection]):
    """Safely close the LDAP connection."""
    if conn and conn.bound:
        try:
            conn.unbind()
        except Exception:
            pass
