"""TLS handshake failures against old gateways (#63).

A local TLS server that only offers a cipher suite Python leaves out by
default (RSA key exchange) stands in for an old appliance.
"""

import socket
import ssl
import threading

import pytest
import requests

from openconnect_saml.app import _tls_error_message
from openconnect_saml.authenticator import create_http_session

pytest.importorskip("cryptography")


@pytest.fixture
def legacy_only_server():
    from tests.integration.mock_saml_gateway import _generate_self_signed_cert

    cert, key = _generate_self_signed_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.set_ciphers("AES256-GCM-SHA384:@SECLEVEL=0")
    except ssl.SSLError:
        pytest.skip("this OpenSSL build has no RSA key exchange cipher suites")

    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(65536)
                    tls.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
            except OSError:
                pass  # failed handshakes are the point of the test

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield f"https://127.0.0.1:{listener.getsockname()[1]}/"
    stop.set()
    thread.join(timeout=5)
    listener.close()


def test_default_session_fails_the_handshake_and_says_what_helps(legacy_only_server):
    session = create_http_session(None, "4.7.00136", verify_tls=False)
    session.verify = False
    with pytest.raises(requests.exceptions.SSLError) as excinfo:
        session.get(legacy_only_server, timeout=10)
    assert "CERTIFICATE_VERIFY_FAILED" not in str(excinfo.value)
    message = _tls_error_message(excinfo.value, ssl_legacy=False)
    assert "--ssl-legacy" in message
    assert "`--no-cert-check` will not help" in message


def test_ssl_legacy_session_connects(legacy_only_server):
    session = create_http_session(None, "4.7.00136", ssl_legacy=True, verify_tls=False)
    session.verify = False
    assert session.get(legacy_only_server, timeout=10).text == "ok"


def test_ssl_legacy_session_still_verifies_certificates(legacy_only_server):
    session = create_http_session(None, "4.7.00136", ssl_legacy=True)
    with pytest.raises(requests.exceptions.SSLError) as excinfo:
        session.get(legacy_only_server, timeout=10)
    assert "CERTIFICATE_VERIFY_FAILED" in str(excinfo.value)
    assert "--no-cert-check" in _tls_error_message(excinfo.value, ssl_legacy=True)


def test_handshake_failure_with_ssl_legacy_does_not_suggest_it_again():
    exc = requests.exceptions.SSLError("[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] ssl/tls alert")
    message = _tls_error_message(exc, ssl_legacy=True)
    assert "even with `--ssl-legacy`" in message
    assert "openssl s_client" in message
