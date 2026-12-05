from __future__ import annotations

import pytest
from pydantic import ValidationError

from config.settings import Settings


def test_generated_development_session_key_is_marked_ephemeral() -> None:
    configured = Settings(
        env="development",
        secret_key="",
        trusted_proxies="",
    )

    assert configured.secret_key
    assert configured.secret_key_is_ephemeral is True


def test_operator_supplied_session_key_is_stable() -> None:
    configured = Settings(
        env="development",
        secret_key="a-stable-random-test-key-with-more-than-32-bytes",
        trusted_proxies="",
    )

    assert configured.secret_key_is_ephemeral is False


@pytest.mark.parametrize(
    "proxy",
    [
        "*",
        "0.0.0.0/0",
        "::/0",
        "localhost",
        "proxy.internal.example",
        "10.0.0.1,localhost",
    ],
)
def test_trusted_proxy_list_rejects_wildcards_and_hostnames(proxy: str) -> None:
    with pytest.raises(
        ValidationError,
        match="IP addresses or CIDR networks",
    ):
        Settings(
            env="development",
            secret_key="a-stable-random-test-key-with-more-than-32-bytes",
            trusted_proxies=proxy,
        )


def test_trusted_proxy_list_accepts_ipv4_ipv6_and_cidrs() -> None:
    configured = Settings(
        env="development",
        secret_key="a-stable-random-test-key-with-more-than-32-bytes",
        trusted_proxies="127.0.0.1,10.20.0.0/16,2001:db8::1,2001:db8::/32",
    )

    assert configured.trusted_proxy_set == {
        "127.0.0.1",
        "10.20.0.0/16",
        "2001:db8::1",
        "2001:db8::/32",
    }

def test_http_first_run_setup_is_disabled_by_default() -> None:
    configured = Settings(
        _env_file=None,
        env="development",
        secret_key="a-stable-random-test-key-with-more-than-32-bytes",
        trusted_proxies="",
    )

    assert configured.enable_first_run_setup is False
