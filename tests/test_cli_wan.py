from types import SimpleNamespace

import pytest

from P2Sfer import cli
from P2Sfer.signaling import WanTicket


@pytest.mark.asyncio
async def test_wan_receiver_uses_direct_connection_without_relay(monkeypatch, capsys):
    ticket_connections = []
    sessions = []
    conn = SimpleNamespace(reader=object(), writer=object(), path_label="WAN Direct TCP")

    monkeypatch.setattr(
        cli,
        "_resolve_pairing_code",
        lambda args, is_receiver: "alpha bravo charlie delta echo",
    )

    async def establish(**kwargs):
        ticket_connections.append(kwargs)
        return conn

    async def handle(reader, writer, **kwargs):
        sessions.append((reader, writer, kwargs))

    monkeypatch.setattr(cli, "establish_direct_wan_connection", establish)
    monkeypatch.setattr(cli, "handle_receiver_session", handle)
    args = SimpleNamespace(
        wan=True,
        smart=False,
        relay=None,
        relay_only=False,
        save_dir="downloads",
        yes=False,
        keep_alive=False,
        trust_part=False,
        delta=False,
    )

    await cli._run_receiver(args)

    kwargs = ticket_connections[0]
    assert kwargs["is_sender"] is False
    assert kwargs["relay_opt_in"] is None
    ticket = kwargs["ticket"]
    assert isinstance(ticket, WanTicket)
    assert sessions[0][0:2] == (conn.reader, conn.writer)
    assert sessions[0][2]["pairing_code"] == ticket.pairing_code
    assert ticket.encode() in capsys.readouterr().out


@pytest.mark.asyncio
async def test_wan_sender_uses_ticket_and_direct_connection_without_relay(monkeypatch):
    ticket = WanTicket.generate("alpha bravo charlie delta echo")
    connections = []
    sessions = []
    conn = SimpleNamespace(reader=object(), writer=object(), path_label="WAN Direct TCP")

    async def establish(**kwargs):
        connections.append(kwargs)
        return conn

    async def send(**kwargs):
        sessions.append(kwargs)

    monkeypatch.setattr(cli, "establish_direct_wan_connection", establish)
    monkeypatch.setattr(cli, "send_file_session", send)
    args = SimpleNamespace(
        wan=True,
        smart=False,
        ticket=ticket.encode(),
        relay=None,
        filepath="payload.bin",
        host=None,
        port=9999,
        retries=0,
        wan_candidates=None,
        yes=False,
        no_ignore_junk=False,
        delta=False,
    )

    await cli._run_sender(args)

    assert connections[0]["ticket"] == ticket
    assert connections[0]["is_sender"] is True
    assert connections[0]["relay_opt_in"] is None
    assert sessions[0]["stream"] == (conn.reader, conn.writer)
    assert sessions[0]["pairing_code"] == ticket.pairing_code


@pytest.mark.asyncio
async def test_wan_direct_receiver_uses_resilient_direct_flow(monkeypatch):
    calls = []

    monkeypatch.setattr(
        cli,
        "_resolve_pairing_code",
        lambda args, is_receiver: "alpha bravo charlie delta echo",
    )

    async def receive(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(completed=True)

    monkeypatch.setattr(cli, "direct_receive_file", receive)
    args = SimpleNamespace(
        wan_direct=True,
        wan=False,
        smart=False,
        relay=None,
        save_dir="downloads",
        yes=True,
        max_reconnects=3,
        delta=True,
    )

    await cli._run_receiver(args)

    (ticket, save_dir), kwargs = calls[0]
    assert ticket.pairing_code == "alpha bravo charlie delta echo"
    assert save_dir == "downloads"
    assert kwargs["max_reconnects"] == 3
    assert kwargs["relay_opt_in"] is None
    assert kwargs["delta"] is True


@pytest.mark.asyncio
async def test_wan_direct_sender_uses_resilient_direct_flow(monkeypatch):
    ticket = WanTicket.generate("alpha bravo charlie delta echo")
    calls = []

    async def send(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(completed=True)

    monkeypatch.setattr(cli, "direct_send_file", send)
    args = SimpleNamespace(
        wan_direct=True,
        wan=False,
        smart=False,
        ticket=ticket.encode(),
        relay=None,
        filepath="payload.bin",
        yes=True,
        max_reconnects=2,
        no_ignore_junk=True,
        delta=True,
    )

    await cli._run_sender(args)

    (filepath, parsed_ticket), kwargs = calls[0]
    assert filepath == "payload.bin"
    assert parsed_ticket == ticket
    assert kwargs["max_reconnects"] == 2
    assert kwargs["relay_opt_in"] is None
    assert kwargs["ignore_junk"] is False
    assert kwargs["delta"] is True


@pytest.mark.parametrize("command", ["nat-probe", "wan-probe"])
def test_nat_probe_command_and_legacy_alias(monkeypatch, capsys, command):
    async def probe():
        return SimpleNamespace(
            nat_type="Open",
            nat_tier=1,
            local_ip="192.168.1.2",
            public_ip="203.0.113.1",
            public_port=40000,
            stp_priority_vector=(1, 2, 3),
        )

    monkeypatch.setattr(cli, "probe_nat_profile", probe)
    monkeypatch.setattr(cli.sys, "argv", ["p2p-lan", command])

    cli.main()

    assert "NAT Type: Open" in capsys.readouterr().out


def test_receive_and_send_parse_wan_direct_arguments(monkeypatch):
    captured = []

    async def receive(args):
        captured.append(args)

    async def send(args):
        captured.append(args)

    monkeypatch.setattr(cli, "_run_receiver", receive)
    monkeypatch.setattr(cli, "_run_sender", send)
    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["p2p-lan", "receive", "--wan-direct", "--max-reconnects", "2"],
    )
    cli.main()
    monkeypatch.setattr(
        cli.sys,
        "argv",
        [
            "p2p-lan",
            "send",
            "payload.bin",
            "--wan-direct",
            "--ticket",
            "a" * 32 + ":alpha bravo charlie delta echo",
            "--max-reconnects",
            "3",
        ],
    )
    cli.main()

    assert captured[0].wan_direct is True
    assert captured[0].max_reconnects == 2
    assert captured[1].wan_direct is True
    assert captured[1].ticket.endswith("alpha bravo charlie delta echo")
    assert captured[1].max_reconnects == 3
