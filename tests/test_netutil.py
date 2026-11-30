import pytest

from remote_mcp.netutil import (
    AddressPolicyError,
    host_port,
    is_tailscale_address,
    validate_bind,
    validate_public_host,
)


@pytest.mark.parametrize(
    "value",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.4.9",
        "192.168.1.10",
        "100.64.0.11",
        "fd7a:115c:a1e0::1",
        "fc00::1",
        "::1",
    ],
)
def test_private_binds_are_accepted(value):
    assert validate_bind(value)


@pytest.mark.parametrize(
    "value",
    ["0.0.0.0", "::", "8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", ""],
)
def test_public_and_wildcard_binds_are_refused(value):
    with pytest.raises(AddressPolicyError):
        validate_bind(value)


def test_hostname_bind_is_refused():
    with pytest.raises(AddressPolicyError):
        validate_bind("localhost")


def test_public_hostname_is_refused():
    with pytest.raises(AddressPolicyError):
        validate_public_host("example.com")
    with pytest.raises(AddressPolicyError):
        validate_public_host("8.8.8.8")


def test_private_host_and_tailscale_detection():
    assert validate_public_host("localhost") == "localhost"
    assert validate_public_host("127.0.0.1") == "127.0.0.1"
    assert is_tailscale_address("100.100.1.2")
    assert is_tailscale_address("fd7a:115c:a1e0::5")
    assert not is_tailscale_address("192.168.1.2")


def test_host_port_formats_ipv6():
    assert host_port("127.0.0.1", 8787) == "127.0.0.1:8787"
    assert host_port("::1", 8787) == "[::1]:8787"
