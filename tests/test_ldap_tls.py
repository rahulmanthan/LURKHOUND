"""LDAP transport security: certificate verification on by default, no clear-text passwords."""
import importlib
import os
import ssl
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import auth  # noqa: E402
import config  # noqa: E402
from ldap3.core.exceptions import LDAPSocketOpenError  # noqa: E402


@pytest.fixture
def cfg(monkeypatch):
    """Reload config from a clean environment for each test."""
    def load(**env):
        for k in ("LDAP_TLS_VERIFY", "LDAP_CA_FILE", "LDAP_TLS_VALID_NAMES", "LDAP_ALLOW_PLAINTEXT_BIND"):
            monkeypatch.delenv(k, raising=False)
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        # never read the developer's real .env: config re-imports load_dotenv on reload
        import dotenv
        monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: None)
        return importlib.reload(config)
    yield load
    monkeypatch.undo()          # restore the environment and load_dotenv first…
    importlib.reload(config)   # …so this reload brings back the real settings for later tests


def test_certificate_verification_is_on_by_default(cfg):
    c = cfg()
    assert c.LDAP_TLS_VERIFY is True
    tls = auth.build_tls("marvel.local")
    assert tls.validate == ssl.CERT_REQUIRED
    assert tls.valid_names == ["marvel.local"]


@pytest.mark.parametrize("value", ["false", "False", "0", "no", "off"])
def test_verification_can_be_turned_off_explicitly(cfg, value):
    cfg(LDAP_TLS_VERIFY=value)
    assert auth.build_tls("x.local").validate == ssl.CERT_NONE


def test_ca_file_and_extra_names_are_used(cfg, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\n")
    cfg(LDAP_CA_FILE=str(ca), LDAP_TLS_VALID_NAMES="earth-dc.marvel.local, dc2.marvel.local")
    tls = auth.build_tls("marvel.local")
    assert tls.ca_certs_file == str(ca)
    assert tls.valid_names == ["earth-dc.marvel.local", "dc2.marvel.local", "marvel.local"]


def test_servers_carry_the_tls_settings(cfg):
    cfg()
    ldaps = auth.build_server("10.0.0.5", True, "marvel.local")
    ldap = auth.build_server("10.0.0.5", False, "marvel.local")
    assert ldaps.ssl and ldaps.port == 636 and ldaps.tls.validate == ssl.CERT_REQUIRED
    assert not ldap.ssl and ldap.port == 389 and ldap.tls.validate == ssl.CERT_REQUIRED   # used for StartTLS


class FakeConn:
    """Stands in for ldap3.Connection; records whether a bind was attempted."""
    starttls_ok = False
    binds = 0

    def __init__(self, server, **kw):
        self.server, self.kw = server, kw
        self.result = {"description": "invalidCredentials"}

    def open(self):
        pass

    def start_tls(self):
        return FakeConn.starttls_ok

    def bind(self):
        FakeConn.binds += 1
        return True

    def unbind(self):
        pass


def test_simple_bind_is_never_sent_in_clear_text(cfg, monkeypatch):
    cfg()
    FakeConn.starttls_ok, FakeConn.binds = False, 0
    monkeypatch.setattr(auth, "Connection", FakeConn)
    ok, conn, msg = auth._bind_simple(auth.build_server("10.0.0.5", False), "marvel.local", "tstark", "Password1!")
    assert not ok and conn is None and "unencrypted" in msg
    assert FakeConn.binds == 0, "the password must not be sent when the channel is not encrypted"


def test_simple_bind_goes_ahead_after_starttls(cfg, monkeypatch):
    cfg()
    FakeConn.starttls_ok, FakeConn.binds = True, 0
    monkeypatch.setattr(auth, "Connection", FakeConn)
    ok, _, _ = auth._bind_simple(auth.build_server("10.0.0.5", False), "marvel.local", "tstark", "Password1!")
    assert ok and FakeConn.binds == 1


def test_plaintext_bind_only_with_explicit_opt_in(cfg, monkeypatch):
    cfg(LDAP_ALLOW_PLAINTEXT_BIND="true")
    FakeConn.starttls_ok, FakeConn.binds = False, 0
    monkeypatch.setattr(auth, "Connection", FakeConn)
    ok, _, _ = auth._bind_simple(auth.build_server("10.0.0.5", False), "marvel.local", "tstark", "Password1!")
    assert ok and FakeConn.binds == 1


def test_certificate_failures_get_actionable_advice(cfg, monkeypatch):
    cfg()

    def boom(*a, **k):
        raise LDAPSocketOpenError("socket ssl wrapping error: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    monkeypatch.setattr(auth, "_bind_ntlm", boom)
    monkeypatch.setattr(auth, "_bind_simple", boom)
    ok, conn, msg = auth.authenticate("10.0.0.5", "tstark", "pw", "marvel.local", True)
    assert not ok and conn is None
    assert msg == auth.CERT_HELP and "LDAP_CA_FILE" in msg and "LDAP_TLS_VALID_NAMES" in msg
