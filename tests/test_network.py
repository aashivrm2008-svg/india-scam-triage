import pytest
from signals.network import is_public_ip, resolve_and_validate_host, trace_redirects


def test_private_and_metadata_ips_are_blocked():
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("10.0.0.5") is False
    assert is_public_ip("192.168.1.10") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("8.8.8.8") is True


def test_loopback_target_is_blocked_before_connecting(monkeypatch):
    monkeypatch.setattr(
        "signals.network.socket.getaddrinfo",
        lambda host, port, type=None: [(None, None, None, None, ("127.0.0.1", port))],
    )
    with pytest.raises(ValueError, match="Blocked non-public IP"):
        resolve_and_validate_host("internal.invalid", 443)


def test_file_scheme_is_rejected_without_network():
    result = trace_redirects("file:///etc/passwd")
    assert result["blocked_reason"] == "Unsupported scheme: file"
    assert result["hops"] == 0
