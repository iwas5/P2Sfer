"""Zero-configuration LAN peer discovery with automatic fallback if OS blocks zeroconf DLLs."""

import os
import sys
import json
import time
import socket
import ipaddress
import secrets
import logging
import threading

from .config import MDNS_SERVICE_TYPE

logger = logging.getLogger(__name__)

# Pure-Python UDP discovery port (works on all Windows systems without unsigned C extensions)
UDP_DISCOVERY_PORT = 9998
UDP_DISCOVERY_MAGIC = "P2P_LAN_DISCOVER_V2"

_VIRTUAL_NETS = (
    ipaddress.ip_network("192.168.56.0/24"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
)
_VIRTUAL_BRIDGE_NET = ipaddress.ip_network("172.16.0.0/12")

ServiceInfo = None
Zeroconf = None
ServiceBrowser = None
ServiceListener = object
_ZEROCONF_AVAILABLE = False

# Skip zeroconf on Windows by default because its unsigned Cython .pyd triggers Application Control
if sys.platform != "win32" or os.environ.get("P2P_ENABLE_MDNS") == "1":
    try:
        from zeroconf import ServiceInfo, Zeroconf, ServiceBrowser, ServiceListener
        _ZEROCONF_AVAILABLE = True
    except (ImportError, OSError) as _zc_err:
        logger.debug("zeroconf unavailable (%s); using UDP LAN fallback.", _zc_err)


def _is_deprioritized_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version != 4 or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
            return True
        return any(addr in net for net in _VIRTUAL_NETS)
    except ValueError:
        return True


def _is_preferred_lan_ip(ip: str) -> bool:
    return ip.startswith(("192.168.", "10."))


def _is_virtual_bridge_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in _VIRTUAL_BRIDGE_NET
    except ValueError:
        return False


def get_all_real_lan_ips(include_loopback: bool = False) -> list[str]:
    """Return local IPv4 addresses with real Wi-Fi/Ethernet LAN IPs first."""
    primary: list[str] = []
    secondary: list[str] = []
    seen: set[str] = set()
    has_preferred_default_route = False

    def _add(ip: str, front: bool = False):
        if (
            not ip
            or ip in seen
            or ip.startswith(("127.", "169.254.", "0."))
            or (has_preferred_default_route and _is_virtual_bridge_ip(ip))
        ):
            return
        seen.add(ip)
        target = secondary if _is_deprioritized_ip(ip) else primary
        if front:
            target.insert(0, ip)
        else:
            target.append(ip)

    for probe in (("1.1.1.1", 80), ("8.8.8.8", 80), ("192.168.1.1", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(probe)
                route_ip = s.getsockname()[0]
                has_preferred_default_route = _is_preferred_lan_ip(route_ip)
                _add(route_ip, front=True)
                break
        except OSError:
            continue

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            _add(str(info[4][0]))
    except OSError as exc:
        logger.debug("Hostname IPv4 enumeration skipped: %s", exc)

    ordered = sorted(
        primary,
        key=lambda ip: (
            0 if ip == (primary[0] if primary else "") and not ip.startswith("172.") else
            1 if ip.startswith("192.168.") else
            2 if ip.startswith("10.") else 3
        ),
    ) + secondary

    if include_loopback and "127.0.0.1" not in ordered:
        ordered.append("127.0.0.1")
    return ordered or (["127.0.0.1"] if include_loopback else [])


def get_local_lan_ip() -> str:
    """Determine the primary local LAN IPv4 address, preferring real Wi-Fi/Ethernet."""
    ips = get_all_real_lan_ips(include_loopback=False)
    return ips[0] if ips else "127.0.0.1"


class _PeerListener(ServiceListener):
    def __init__(self):
        self.peers: dict[str, tuple[str, int]] = {}

    def add_service(self, zc, type_: str, name: str) -> None:
        info = zc.get_service_info(type_, name)
        if info and info.addresses:
            ip = socket.inet_ntoa(info.addresses[0])
            node_id = name.replace(f".{MDNS_SERVICE_TYPE}", "")
            self.peers[node_id] = (ip, info.port)

    def update_service(self, zc, type_: str, name: str) -> None:
        self.add_service(zc, type_, name)

    def remove_service(self, zc, type_: str, name: str) -> None:
        node_id = name.replace(f".{MDNS_SERVICE_TYPE}", "")
        self.peers.pop(node_id, None)


class LANDiscoveryBeacon:
    """
    Registers an anonymous discovery responder for receivers on the local network.
    Uses mDNS (Zeroconf) if permitted by OS policy, plus a pure-Python UDP responder fallback.
    """

    def __init__(self, port: int):
        self.port = port
        self.node_id = f"node-{secrets.token_hex(3)}"
        self.zc = None
        self.info = None
        self._udp_stop = threading.Event()
        self._udp_thread: threading.Thread | None = None

    def start(self) -> str:
        ip = get_local_lan_ip()

        # Always start lightweight pure-Python UDP responder so discovery works without DLLs
        self._udp_stop.clear()
        self._udp_thread = threading.Thread(target=self._run_udp_responder, args=(ip,), daemon=True)
        self._udp_thread.start()

        if _ZEROCONF_AVAILABLE and Zeroconf is not None and ServiceInfo is not None:
            try:
                self.zc = Zeroconf()
                service_name = f"{self.node_id}.{MDNS_SERVICE_TYPE}"
                self.info = ServiceInfo(
                    MDNS_SERVICE_TYPE,
                    service_name,
                    addresses=[socket.inet_aton(ip)],
                    port=self.port,
                    properties={"version": "2.0"},
                )
                self.zc.register_service(self.info)
            except Exception as exc:
                logger.debug("mDNS registration skipped (%s); UDP LAN responder is active.", exc)
                self.zc = None
                self.info = None
        return ip

    def _run_udp_responder(self, ip: str):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", UDP_DISCOVERY_PORT))  # nosec B104
            sock.settimeout(0.5)
            reply = json.dumps({
                "magic": UDP_DISCOVERY_MAGIC,
                "node_id": self.node_id,
                "ip": ip,
                "port": self.port,
            }).encode("utf-8")
            while not self._udp_stop.is_set():
                try:
                    data, addr = sock.recvfrom(1024)
                    if data == UDP_DISCOVERY_MAGIC.encode("utf-8"):
                        sock.sendto(reply, addr)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    continue
                except OSError as exc:
                    logger.debug("UDP discovery responder socket error: %s", exc)
                    break
        except OSError as exc:
            logger.debug("UDP discovery responder bind skipped: %s", exc)
        finally:
            sock.close()

    def stop(self):
        self._udp_stop.set()
        if self._udp_thread is not None:
            self._udp_thread.join(timeout=1.0)
            self._udp_thread = None
        if self.zc and self.info:
            try:
                self.zc.unregister_service(self.info)
                self.zc.close()
            except Exception as exc:
                logger.debug("mDNS stop ignored: %s", exc)
            finally:
                self.zc = None
                self.info = None


def discover_lan_peers(timeout: float = 2.5) -> dict[str, tuple[str, int]]:
    """Scan the LAN for active P2P receivers via mDNS and pure-Python UDP broadcast."""
    peers: dict[str, tuple[str, int]] = {}

    zc = None
    listener = None
    if _ZEROCONF_AVAILABLE and Zeroconf is not None and ServiceBrowser is not None:
        try:
            zc = Zeroconf()
            listener = _PeerListener()
            ServiceBrowser(zc, MDNS_SERVICE_TYPE, listener)
        except Exception as exc:
            logger.debug("mDNS browser skipped: %s", exc)
            zc = None

    # Pure-Python UDP Broadcast probe (works even when zeroconf DLL is blocked)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.4)
        probe = UDP_DISCOVERY_MAGIC.encode("utf-8")
        targets = ["255.255.255.255", "127.0.0.1"]
        for local_ip in get_all_real_lan_ips(include_loopback=False):
            parts = local_ip.split(".")
            if len(parts) == 4:
                bcast = f"{parts[0]}.{parts[1]}.{parts[2]}.255"
                if bcast not in targets:
                    targets.append(bcast)
        for target in targets:
            try:
                sock.sendto(probe, (target, UDP_DISCOVERY_PORT))
            except OSError as exc:
                logger.debug("UDP broadcast send to %s skipped: %s", target, exc)

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                raw, addr = sock.recvfrom(1024)
                msg = json.loads(raw.decode("utf-8"))
                if msg.get("magic") == UDP_DISCOVERY_MAGIC:
                    nid = str(msg.get("node_id", "node-lan"))
                    pip = str(addr[0])  # never trust an "ip" field from the payload
                    pport = int(msg.get("port", 9999))
                    peers[nid] = (pip, pport)
            except socket.timeout:
                continue
            except Exception as exc:
                logger.debug("Ignored invalid UDP discovery reply: %s", exc)
    finally:
        sock.close()

    if zc is not None and listener is not None:
        peers.update(listener.peers)
        try:
            zc.close()
        except Exception as exc:
            logger.debug("Zeroconf close ignored: %s", exc)

    return peers