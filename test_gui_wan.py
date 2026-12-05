from types import SimpleNamespace

from p2p_lan.gui import SessionCard, format_friendly_path_badge
from p2p_lan.wan_direct import RelayOptInConfig


def test_friendly_path_badges_hide_transport_details():
    assert format_friendly_path_badge("WAN Direct IPv6 (TCP)", 18.6) == (
        "Direct Internet (IPv6) • 19 ms"
    )
    assert format_friendly_path_badge("WAN Direct UDP (PRASP)", 0) == (
        "Direct Peer-to-Peer (No Relay)"
    )
    assert format_friendly_path_badge("WAN Opt-In Blind Relay (TLS)", 42) == (
        "Encrypted Relay Fallback • 42 ms"
    )


def test_direct_wan_relay_requires_explicit_gui_opt_in():
    relay_cfg = SimpleNamespace(
        host="relay.example.com",
        port=9443,
        token="token",
        fingerprint="fingerprint",
        tls=True,
    )
    card = SimpleNamespace(app=SimpleNamespace(_direct_relay_enabled=False))

    assert SessionCard._get_direct_relay_opt_in(card, relay_cfg) is None

    card.app._direct_relay_enabled = True
    relay_opt_in = SessionCard._get_direct_relay_opt_in(card, relay_cfg)

    assert relay_opt_in == RelayOptInConfig(
        host="relay.example.com",
        port=9443,
        token="token",
        fingerprint="fingerprint",
        use_tls=True,
        insecure=False,
    )
