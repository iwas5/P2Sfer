from types import SimpleNamespace

import P2Sfer.gui as gui
from P2Sfer.gui import SessionCard, format_friendly_path_badge, make_relay_config
from P2Sfer.wan_direct import RelayOptInConfig


def test_gui_imports_relay_config_from_relay_module():
    assert make_relay_config("relay.example.com:9443").port == 9443


def test_asset_path_prefers_portable_internal_assets(tmp_path, monkeypatch):
    dist = tmp_path / "dist" / "P2Sfer"
    package = dist / "_internal" / "P2Sfer"
    internal_asset = dist / "_internal" / "assets" / "p2sfer_logo.png"
    root_asset = dist / "assets" / "p2sfer_logo.png"
    internal_asset.parent.mkdir(parents=True)
    root_asset.parent.mkdir(parents=True)
    internal_asset.write_bytes(b"internal")
    root_asset.write_bytes(b"root")

    monkeypatch.setattr(gui, "__file__", str(package / "gui.py"))
    monkeypatch.setattr(gui.sys, "_MEIPASS", None, raising=False)

    assert gui._asset_path("p2sfer_logo.png") == internal_asset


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
