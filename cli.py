"""Command-line interface for P2P Zero-Trust LAN v2."""

import os
import sys
import asyncio
import argparse
import logging
from pathlib import Path
try:
    from .web_portal import DEFAULT_WEB_PORT, WebCompanionPortal
except ImportError:
    from p2p_lan.web_portal import DEFAULT_WEB_PORT, WebCompanionPortal  # type: ignore[no-redef]

from .config import DEFAULT_PORT, DISCOVERY_UDP_PORT, __version__
from .security import (
    generate_pairing_code,
    validate_custom_code_strength,
    normalize_pairing_code,
    RateLimiter,
    TOFUManager,
)
from .discovery import LANDiscoveryBeacon, discover_lan_peers, get_local_lan_ip
from .protocol import send_file_session, handle_receiver_session
from .signaling import WanTicket
from .smart_wan import smart_receive_file, smart_send_file
from .wan_direct import RelayOptInConfig, establish_direct_wan_connection
from .wan_resilient import direct_receive_file, direct_send_file
from .relay import (
    add_server_arguments,
    make_relay_config,
    make_ticket,
    new_room_id,
    run_server,
    send_via_relay,
    serve_via_relay,
    split_ticket,
    with_retries,
)
from .wan import (
    NAT_TIER_OPEN_OR_CONE,
    NAT_TIER_SYMMETRIC_CGNAT,
    auto_prepare_wan_listener,
    extract_wan_candidates,
    make_wan_ticket,
    probe_nat_profile,
    remove_upnp_forward_sync,
    split_wan_ticket,
    wan_send_session,
)

DIRECT_PROBE_TIMEOUT = 5.0
DEFAULT_DOWNLOAD_DIR = str(Path.home() / "Downloads" / "P2P_Transfers")


def print_firewall_help(port: int = DEFAULT_PORT):
    print("\n=== Windows Firewall Setup (TCP Transfer + UDP Discovery) ===")
    print("Run PowerShell as Administrator and execute:")
    print(
        f'  New-NetFirewallRule -DisplayName "P2P LAN TCP" -Direction Inbound '
        f"-Protocol TCP -LocalPort {port} -Action Allow"
    )
    print(
        f'  New-NetFirewallRule -DisplayName "P2P LAN UDP Discovery" -Direction Inbound '
        f"-Protocol UDP -LocalPort {DISCOVERY_UDP_PORT} -Action Allow\n"
    )


def _resolve_pairing_code(args, is_receiver: bool) -> str:
    def _split(raw: str) -> str:
        """Accept 'WAN1-<base32>', '<room>:<code>', or '<room>@<host>:<port>:<code>' WAN tickets."""
        cands = extract_wan_candidates(raw)
        if cands:
            args.wan_candidates = cands
        room, d_host, d_port, code_part = split_wan_ticket(raw)
        if room:
            args.relay_room = room
        if d_host and not getattr(args, "host", None):
            args.host = d_host
        if d_port and getattr(args, "port", DEFAULT_PORT) == DEFAULT_PORT:
            args.port = d_port
        return code_part

    if getattr(args, "code_stdin", False):
        line = _split(sys.stdin.readline().strip())
        if not line:
            raise ValueError("No pairing code received on stdin.")
        return validate_custom_code_strength(line) if is_receiver else normalize_pairing_code(line)

    env_code = _split(os.environ.get("P2P_LAN_CODE", "").strip())
    if env_code:
        return validate_custom_code_strength(env_code) if is_receiver else normalize_pairing_code(env_code)

    if getattr(args, "code", None):
        print(
            "[Security Note] Passing --code on the CLI exposes the code in the process list / shell history. "
            "Prefer --code-stdin or the P2P_LAN_CODE environment variable.",
            file=sys.stderr,
        )
        code_arg = _split(args.code)
        return (
            validate_custom_code_strength(code_arg)
            if is_receiver
            else normalize_pairing_code(code_arg)
        )

    if is_receiver:
        return generate_pairing_code()
    raise ValueError(
        "Sender requires a pairing code via P2P_LAN_CODE, --code-stdin, or --code."
    )


def _relay_config(args):
    """Build a RelayConfig from --relay* flags (token may come from P2P_RELAY_TOKEN); None if no relay."""
    addr = getattr(args, "relay", None)
    if not addr:
        return None
    flag_token = getattr(args, "relay_token", None)
    if flag_token:
        print(
            "[Security Note] --relay-token is visible in the process list; prefer P2P_RELAY_TOKEN.",
            file=sys.stderr,
        )
    token = flag_token or os.environ.get("P2P_RELAY_TOKEN", "").strip() or None
    insecure = bool(getattr(args, "relay_insecure", False))
    if insecure:
        print(
            "[Security Note] --relay-insecure: plain TCP to the relay. Payload stays end-to-end encrypted, "
            "but room ids are visible to on-path observers.",
            file=sys.stderr,
        )
    return make_relay_config(addr, token, getattr(args, "relay_fingerprint", None), insecure)


def _wan_relay_opt_in(relay_cfg):
    if relay_cfg is None:
        return None
    return RelayOptInConfig(
        host=relay_cfg.host,
        port=relay_cfg.port,
        token=relay_cfg.token,
        fingerprint=relay_cfg.fingerprint,
        use_tls=relay_cfg.tls,
        insecure=not relay_cfg.tls,
    )


def _parse_optional_relay(args):
    return _wan_relay_opt_in(_relay_config(args))


async def _run_receiver(args):
    code = _resolve_pairing_code(args, is_receiver=True)
    if getattr(args, "wan_direct", False):
        if getattr(args, "wan", False) or getattr(args, "smart", False):
            raise ValueError("--wan-direct cannot be combined with --wan or --smart.")
        ticket = WanTicket.generate(code)
        print("\n" + "=" * 66)
        print("  P2P ZERO-TRUST DIRECT WAN RECEIVER (ZERO-RELAY DEFAULT)")
        print(f"  Ticket (Share Privately): {ticket.encode()}")
        print(f"  Save Directory          : {args.save_dir}")
        print("=" * 66 + "\n")
        summary = await direct_receive_file(
            ticket,
            args.save_dir,
            auto_confirm_sas=args.yes,
            max_reconnects=args.max_reconnects,
            relay_opt_in=_parse_optional_relay(args),
            on_status=lambda message: print(f"[WAN-Direct] {message}"),
            delta=args.delta,
        )
        print(f"[WAN-Direct] Transfer {'completed' if summary.completed else 'ended without completion'}.")
        return

    done_event = asyncio.Event()
    limiter = RateLimiter()
    relay_cfg = _relay_config(args)
    if getattr(args, "wan", False):
        if getattr(args, "smart", False):
            raise ValueError("--wan cannot be combined with --smart.")
        if getattr(args, "relay_only", False):
            raise ValueError("--relay-only cannot be combined with direct-first --wan mode.")
        ticket = WanTicket.generate(code)
        encoded_ticket = ticket.encode()
        print(
            "\n[WAN Direct Ticket — Share Privately With Your Friend]:\n"
            f"  {encoded_ticket}\n"
            f'Ready-to-copy sender command:\n  p2p-lan send <file_or_folder> --wan --ticket "{encoded_ticket}"\n'
        )
        conn = await establish_direct_wan_connection(
            ticket=ticket,
            is_sender=False,
            relay_opt_in=_wan_relay_opt_in(relay_cfg),
            on_status=lambda status: print(f"[WAN] {status}"),
        )
        await handle_receiver_session(
            conn.reader,
            conn.writer,
            pairing_code=ticket.pairing_code,
            save_dir=args.save_dir,
            auto_confirm_sas=args.yes,
            done_event=done_event if not args.keep_alive else None,
            rate_limiter=limiter,
            one_time_code=not args.keep_alive,
            trust_part=args.trust_part,
            delta=args.delta,
            path_label=conn.path_label,
            on_chat_message=lambda m: print(f"\nFriend: {m}"),
            on_chat_status=lambda s: print(f"\nStatus: {s}"),
        )
        return
    if getattr(args, "smart", False):
        print(f"=== P2P Zero-Trust Smart-WAN v{__version__} (Receiver) ===")
        print(f"5-Word Pairing Code: {code}  (Save dir: {os.path.abspath(args.save_dir)})")
        await smart_receive_file(
            pairing_code=code,
            save_dir=args.save_dir,
            auto_confirm_sas=args.yes,
            parallel_streams=max(1, int(getattr(args, "streams", 4))),
            relay_cfg=relay_cfg,
        )
        return
    relay_only = bool(relay_cfg) and getattr(args, "relay_only", False)
    beacon = None
    lan_ip = None
    upnp_port = None
    if not relay_only:
        beacon = LANDiscoveryBeacon(args.port)
        lan_ip = beacon.start()

    print(f"=== P2P Zero-Trust LAN v{__version__} (Receiver) ===")
    if lan_ip is not None:
        print(f"Listening on: {lan_ip}:{args.port}  (Save dir: {os.path.abspath(args.save_dir)})")
    else:
        print(f"Relay-only mode  (Save dir: {os.path.abspath(args.save_dir)})")
    print(f"One-Time Pairing Code: {code}")

    room = getattr(args, "relay_room", None) or new_room_id()
    if not relay_only:
        wan1_ticket, _, upnp_port = await auto_prepare_wan_listener(args.port, room, code)
        print(f"[Host] Ticket: {wan1_ticket}")
        print(f'Ready-to-copy command:\n  p2p-lan send <file_or_folder> --code "{wan1_ticket}"\n')

    if relay_cfg:
        fp_flag = f" --relay-fingerprint {relay_cfg.fingerprint}" if relay_cfg.fingerprint else ""
        print(f"WAN Relay ticket (room:code): {make_ticket(room, code)}")
        print(
            f'Ready-to-copy WAN Relay command:\n  p2p-lan send <file_or_folder> --relay {relay_cfg.host}:{relay_cfg.port}'
            f'{fp_flag} --code "{make_ticket(room, code)}" --retries 5\n'
        )

    async def _client_cb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        if limiter.budget_exhausted:
            print("[Security] Global failed-handshake budget exhausted! Stopping receiver.")
            done_event.set()
            writer.close()
            return
        await handle_receiver_session(
            reader,
            writer,
            pairing_code=code,
            save_dir=args.save_dir,
            auto_confirm_sas=args.yes,
            done_event=done_event if not args.keep_alive else None,
            rate_limiter=limiter,
            one_time_code=not args.keep_alive,
            trust_part=args.trust_part,
            delta=args.delta,
            on_chat_message=lambda m: print(f"\nFriend: {m}"),
            on_chat_status=lambda s: print(f"\nStatus: {s}"),
        )
        if limiter.budget_exhausted:
            print("[Security] Global failed-handshake budget exhausted! Stopping receiver.")
            done_event.set()

    relay_task = None
    if relay_cfg:
        relay_task = asyncio.create_task(serve_via_relay(relay_cfg, room, _client_cb, done_event))

        def _relay_ended(task: asyncio.Task):
            if not task.cancelled() and task.exception() is not None:
                done_event.set()

        relay_task.add_done_callback(_relay_ended)

    relay_exc = None
    try:
        if relay_only:
            await done_event.wait()
        else:
            bind_all = "0.0.0.0"  # nosec B104
            server = await asyncio.start_server(_client_cb, bind_all, args.port)
            async with server:
                await done_event.wait()
    finally:
        if upnp_port is not None:
            await asyncio.to_thread(remove_upnp_forward_sync, upnp_port)
        if relay_task is not None:
            if relay_task.done() and not relay_task.cancelled():
                relay_exc = relay_task.exception()
            relay_task.cancel()
            await asyncio.gather(relay_task, return_exceptions=True)
        if beacon is not None:
            beacon.stop()
    if relay_exc is not None:
        raise relay_exc


def _select_discovered_peer(peers: dict[str, tuple[str, int]], auto_yes: bool) -> tuple[str, int]:
    """Fix #10: Require explicit confirmation when multiple or unknown peers are discovered."""
    items = sorted(peers.items())
    if not items:
        raise RuntimeError("No active P2P LAN receivers discovered on the local network.")
    if len(items) == 1 and auto_yes:
        nid, (ip, port) = items[0]
        print(f"[Discovery] Auto-selected single peer {nid} at {ip}:{port}")
        return ip, port

    print("\nDiscovered LAN Receivers:")
    for idx, (nid, (ip, port)) in enumerate(items, start=1):
        print(f"  [{idx}] {nid} -> {ip}:{port}")
    choice = input(f"Select receiver [1-{len(items)}] (or 'q' to abort): ").strip()
    if choice.lower() == "q" or not choice.isdigit():
        raise PermissionError("Peer selection aborted by user.")
    sel = int(choice)
    if not (1 <= sel <= len(items)):
        raise ValueError("Invalid peer selection index.")
    return items[sel - 1][1]


async def _run_sender(args):
    if getattr(args, "wan_direct", False):
        if getattr(args, "wan", False) or getattr(args, "smart", False):
            raise ValueError("--wan-direct cannot be combined with --wan or --smart.")
        raw_ticket = getattr(args, "ticket", "")
        if not raw_ticket:
            raise ValueError("--wan-direct requires --ticket '<mailbox>:<5-word-code>'.")
        ticket = WanTicket.parse(raw_ticket)
        summary = await direct_send_file(
            args.filepath,
            ticket,
            auto_confirm_sas=args.yes,
            max_reconnects=args.max_reconnects,
            relay_opt_in=_parse_optional_relay(args),
            on_status=lambda message: print(f"[WAN-Direct] {message}"),
            delta=args.delta,
        )
        print(f"[WAN-Direct] Transfer {'completed' if summary.completed else 'ended without completion'}.")
        return

    wan_mode = getattr(args, "wan", False)
    if wan_mode and getattr(args, "smart", False):
        raise ValueError("--wan cannot be combined with --smart.")
    if wan_mode:
        raw_ticket = getattr(args, "ticket", None)
        if not raw_ticket:
            raise ValueError("--wan requires --ticket '<mailbox>:<pairing-code>'.")
        ticket = WanTicket.parse(raw_ticket)
        code = ticket.pairing_code
    else:
        if getattr(args, "ticket", None):
            raise ValueError("--ticket can only be used with --wan.")
        code = _resolve_pairing_code(args, is_receiver=False)
    relay_cfg = _relay_config(args)
    if getattr(args, "smart", False):
        await smart_send_file(
            filepath=args.filepath,
            pairing_code=code,
            auto_confirm_sas=args.yes,
            parallel_streams=max(1, int(getattr(args, "streams", 4))),
            relay_cfg=relay_cfg,
        )
        return
    host = args.host
    port = args.port
    retries = int(getattr(args, "retries", 0) or 0)
    wan_cands = getattr(args, "wan_candidates", None)

    def _send_kwargs():
        return dict(
            filepath=args.filepath,
            pairing_code=code,
            auto_confirm_sas=args.yes,
            ignore_junk=not args.no_ignore_junk,
            delta=args.delta,
            on_chat_message=lambda m: print(f"\nFriend: {m}"),
            on_chat_status=lambda s: print(f"\nStatus: {s}"),
        )

    if wan_mode:
        conn = await establish_direct_wan_connection(
            ticket=ticket,
            is_sender=True,
            relay_opt_in=_wan_relay_opt_in(relay_cfg),
            on_status=lambda status: print(f"[WAN] {status}"),
        )
        await send_file_session(
            host="0.0.0.0",
            port=0,
            stream=(conn.reader, conn.writer),
            path_label=conn.path_label,
            **_send_kwargs(),
        )
        return

    if wan_cands:
        async def _send_over_cand(t_host: str, t_port: int, stream, path_label: str = "Direct"):
            await send_file_session(
                host=t_host,
                port=t_port,
                stream=stream,
                path_label=path_label,
                **_send_kwargs(),
            )

        await wan_send_session(
            relay_cfg=relay_cfg,
            room=getattr(args, "relay_room", None),
            direct_host=host,
            direct_port=port,
            send_session_fn=_send_over_cand,
            retries=retries,
            candidates=wan_cands,
        )
        return

    if relay_cfg:
        room = getattr(args, "relay_room", None)
        if not room:
            raise ValueError("WAN relay needs the receiver's ticket '<room>:<code>' (see the receiver's output).")
        if host:
            try:
                stream = await asyncio.wait_for(asyncio.open_connection(host, port), DIRECT_PROBE_TIMEOUT)
            except (OSError, asyncio.TimeoutError) as exc:
                print(f"[Direct] {host}:{port} unreachable ({type(exc).__name__}); using relay.")
            else:
                await send_file_session(host=host, port=port, stream=stream, **_send_kwargs())
                return

        def _send_over(stream):
            return send_file_session(host=relay_cfg.host, port=relay_cfg.port, stream=stream, **_send_kwargs())

        await send_via_relay(relay_cfg, room, _send_over, retries=retries)
        return

    if not host:
        peers = discover_lan_peers()
        host, port = _select_discovered_peer(peers, auto_yes=args.yes)

    await with_retries(
        lambda: send_file_session(host=host, port=port, **_send_kwargs()),
        retries=retries,
    )


def main():
    parser = argparse.ArgumentParser(
        prog="p2p-lan",
        description=f"P2P Zero-Trust LAN File Transfer (v{__version__})",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--firewall-help",
        action="store_true",
        help="Print Windows Firewall commands for TCP 9999 and UDP 9998.",
    )
    sub = parser.add_subparsers(dest="command")

    # Receive
    rx = sub.add_parser("receive", help="Start listening for an incoming file or folder.")
    rx.add_argument("--port", type=int, default=DEFAULT_PORT)
    rx.add_argument("--save-dir", default=DEFAULT_DOWNLOAD_DIR)
    rx.add_argument("--code", help="Custom pairing code (>= 12 chars, validated).")
    rx.add_argument("--code-stdin", action="store_true", help="Read pairing code from stdin.")
    rx.add_argument(
        "--smart",
        action="store_true",
        help="Use Zero-Config 5-Word Smart-WAN mode (matches GUI default).",
    )
    rx.add_argument(
        "--wan",
        action="store_true",
        help="Use the direct-first WAN connection ladder; relay is opt-in via --relay.",
    )
    rx.add_argument(
        "--wan-direct",
        action="store_true",
        help="Use zero-relay Direct-First WAN (IPv6 + TCP + PRASP UDP hole punching).",
    )
    rx.add_argument(
        "--max-reconnects",
        type=int,
        default=4,
        help="Auto-reconnect retries on 4G/CGNAT drops (default: 4).",
    )
    rx.add_argument(
        "--streams",
        type=int,
        default=4,
        help="Parallel TCP streams in --smart mode (default: 4).",
    )
    rx.add_argument("--keep-alive", action="store_true", help="Keep receiving multiple files.")
    rx.add_argument("--trust-part", action="store_true", help="Skip re-reading .part chunks on resume.")
    rx.add_argument("--delta", action="store_true", help="Opt-in to 1-to-1 delta sync for existing files.")
    rx.add_argument("--relay", metavar="HOST[:PORT]", help="Also register with a WAN blind relay (works behind CGNAT).")
    rx.add_argument("--relay-token", help="Relay access token (prefer env P2P_RELAY_TOKEN).")
    rx.add_argument("--relay-fingerprint", metavar="SHA256", help="Pin the relay's TLS certificate (SHA-256 hex).")
    rx.add_argument("--relay-insecure", action="store_true", help="Plain TCP to the relay (no TLS).")
    rx.add_argument("--relay-only", action="store_true", help="With --relay: do not open the local TCP listener.")
    rx.add_argument(
        "-y", "--yes",
        action="store_true",
        help="WARNING: Auto-trust first contact without human SAS verification.",
    )

    # Send
    tx = sub.add_parser("send", help="Send a file or folder to a LAN/WAN receiver.")
    tx.add_argument("filepath", nargs="?", default="", help="Path to the file or directory to send (omit for chat-only).")
    tx.add_argument("--host", help="Receiver IP address (omit to use WAN1 ticket or scan LAN).")
    tx.add_argument("--port", type=int, default=DEFAULT_PORT)
    tx.add_argument("--code", help="Pairing code or WAN1 ticket displayed by receiver.")
    tx.add_argument("--code-stdin", action="store_true", help="Read pairing code from stdin.")
    tx.add_argument(
        "--smart",
        action="store_true",
        help="Use Zero-Config 5-Word Smart-WAN mode (matches GUI default).",
    )
    tx.add_argument(
        "--wan",
        action="store_true",
        help="Use the direct-first WAN connection ladder; relay is opt-in via --relay.",
    )
    tx.add_argument(
        "--wan-direct",
        action="store_true",
        help="Use zero-relay Direct-First WAN (requires --ticket '<mailbox>:<5-word-code>').",
    )
    tx.add_argument(
        "--ticket",
        type=str,
        default="",
        help="Direct WAN ticket printed by the receiver.",
    )
    tx.add_argument(
        "--max-reconnects",
        type=int,
        default=4,
        help="Auto-reconnect retries on 4G/CGNAT drops (default: 4).",
    )
    tx.add_argument(
        "--streams",
        type=int,
        default=4,
        help="Parallel TCP streams in --smart mode (default: 4).",
    )
    tx.add_argument("--no-ignore-junk", action="store_true", help="Send .git/node_modules/__pycache__.")
    tx.add_argument("--delta", action="store_true", help="Opt-in to 1-to-1 delta sync for existing files.")
    tx.add_argument("--relay", metavar="HOST[:PORT]", help="Send via a WAN blind relay; --code must be the receiver's ticket.")
    tx.add_argument("--relay-token", help="Relay access token (prefer env P2P_RELAY_TOKEN).")
    tx.add_argument("--relay-fingerprint", metavar="SHA256", help="Pin the relay's TLS certificate (SHA-256 hex).")
    tx.add_argument("--relay-insecure", action="store_true", help="Plain TCP to the relay (no TLS).")
    tx.add_argument("--retries", type=int, default=0, help="Reconnect and resume up to N times after a dropped connection.")
    tx.add_argument(
        "-y", "--yes",
        action="store_true",
        help="WARNING: Auto-trust first contact without human SAS verification.",
    )

    # Discover
    sub.add_parser("discover", help="Scan LAN for active receivers.")
    sub.add_parser(
        "nat-probe",
        aliases=["wan-probe"],
        help="Probe NAT/CGNAT type via STUN and compute STP host election priority.",
    )
    wp = sub.add_parser("phone-portal", help="Start a local Wi-Fi/Hotspot web portal for mobile phones.")
    wp.add_argument("--port", type=int, default=DEFAULT_WEB_PORT)
    wp.add_argument("--save-dir", default=DEFAULT_DOWNLOAD_DIR, help="Directory for incoming phone uploads.")
    wp.add_argument("--share", help="Optional file path to share for phone download.")
    wp.add_argument("--one-time", action="store_true", help="Exit automatically after one transfer.")
    add_server_arguments(sub.add_parser("relay-server", help="Run a blind WAN relay (for a VPS)."))
    sub.add_parser("trust-list", help="List trusted Ed25519 peers.")
    rev = sub.add_parser("trust-revoke", help="Revoke a trusted Ed25519 peer by peer_id.")
    rev.add_argument("peer_id", help="The peer-<hex> identifier to revoke.")

    args = parser.parse_args()
    if args.firewall_help:
        print_firewall_help()
        return

    interactive_mode = False
    if args.command is None:
        interactive_mode = True
        print(f"=== P2P Zero-Trust LAN v{__version__} ===")
        print("  [1] Receive a file or folder (Start Receiver)")
        print("  [2] Send a file or folder (Start Sender)")
        print("  [3] Scan LAN for active receivers (Discover)")
        print("  [4] Show Windows Firewall setup commands")
        print("  [q] Quit")
        choice = input("\nSelect an option [1-4]: ").strip().lower()
        if choice == "1":
            save_dir = input(f"Save directory [default: {DEFAULT_DOWNLOAD_DIR}]: ").strip() or DEFAULT_DOWNLOAD_DIR
            args = parser.parse_args(["receive", "--save-dir", save_dir])
        elif choice == "2":
            fpath = input("Drag & drop file/folder here (or leave empty for Chat-Only): ").strip().strip('"')
            host = input("Receiver IP (leave empty if pasting WAN1 ticket or auto-discover): ").strip() or None
            code = input("Pairing code / WAN1 ticket from receiver: ").strip()
            cmd_list = ["send", fpath, "--code", code]
            if host:
                cmd_list.extend(["--host", host])
            args = parser.parse_args(cmd_list)
        elif choice == "3":
            args = parser.parse_args(["discover"])
        elif choice == "4":
            print_firewall_help()
            input("\nPress Enter to exit...")
            return
        else:
            return

    try:
        if args.command == "receive":
            asyncio.run(_run_receiver(args))
        elif args.command == "send":
            asyncio.run(_run_sender(args))
        elif args.command == "relay-server":
            logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
            asyncio.run(run_server(args))
        elif args.command == "discover":
            peers = discover_lan_peers()
            if not peers:
                print("No active receivers found.")
            for nid, (ip, port) in peers.items():
                print(f"  {nid}: {ip}:{port}")
        elif args.command in ("nat-probe", "wan-probe"):
            prof = asyncio.run(probe_nat_profile())
            print(f"NAT Type: {prof.nat_type} (Tier {prof.nat_tier})")
            print(f"Local IP: {prof.local_ip} | Public: {prof.public_ip}:{prof.public_port}")
            print(f"STP Priority Vector: {prof.stp_priority_vector}")
        elif args.command == "phone-portal":
            async def _run_portal():
                portal = WebCompanionPortal(
                    save_dir=args.save_dir,
                    share_path=args.share,
                    port=args.port,
                    one_time=args.one_time,
                )
                await portal.start()
                print(f"Open this URL on your phone (same Wi-Fi / Hotspot):\n  {portal.url}\n")
                print(f"Short PIN: {portal.pin}  |  TLS Cert ID: {portal.cert_fingerprint}")
                try:
                    await portal.done_event.wait()
                finally:
                    await portal.stop()

            asyncio.run(_run_portal())
        elif args.command == "trust-list":
            tofu = TOFUManager()
            for pid, pub in tofu.list_trusted_peers().items():
                print(f"  {pid}: {pub}")
        elif args.command == "trust-revoke":
            tofu = TOFUManager()
            if tofu.revoke_trusted_peer(args.peer_id):
                print(f"Revoked peer: {args.peer_id}")
            else:
                print(f"Peer not found: {args.peer_id}", file=sys.stderr)
                sys.exit(1)
        else:
            parser.print_help()
    except KeyboardInterrupt:
        print("\nInterrupted by user.", file=sys.stderr)
        if not interactive_mode:
            sys.exit(130)
    except Exception as exc:
        logging.getLogger("p2p_lan.cli").error("Fatal error", exc_info=True)
        print(f"\n[{type(exc).__name__}] {exc}", file=sys.stderr)
        if interactive_mode:
            input("\nPress Enter to close window...")
        sys.exit(1)

    if interactive_mode:
        input("\nDone! Press Enter to close window...")


if __name__ == "__main__":
    main()