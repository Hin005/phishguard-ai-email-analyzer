from __future__ import annotations

from phishguard.features import domain_distance, registered_domain


def test_registered_domain_returns_last_two_labels() -> None:
    assert registered_domain("login.security.paypa1-security.com") == "paypa1-security.com"


def test_domain_distance_catches_small_typos() -> None:
    assert domain_distance("paypa1", "paypal") == 1
    assert domain_distance("github", "paypal") > 2
