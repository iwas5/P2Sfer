import socket

from p2p_lan import discovery


def test_get_all_real_lan_ips_prefers_physical_lan_addresses(monkeypatch):
    class RouteSocket:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def connect(self, address):
            pass

        def getsockname(self):
            return ("172.20.1.2", 0)

    addresses = [
        "10.0.0.4",
        "192.168.1.8",
        "192.168.56.1",
        "100.64.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "0.0.0.0",
    ]
    monkeypatch.setattr(discovery.socket, "socket", lambda *args: RouteSocket())
    monkeypatch.setattr(
        discovery.socket,
        "getaddrinfo",
        lambda *args: [(None, None, None, None, (ip, 0)) for ip in addresses],
    )

    assert discovery.get_all_real_lan_ips() == [
        "192.168.1.8",
        "10.0.0.4",
        "172.20.1.2",
        "192.168.56.1",
        "100.64.1.1",
    ]
    assert discovery.get_all_real_lan_ips(include_loopback=True)[-1] == "127.0.0.1"


def test_get_all_real_lan_ips_ignores_172_bridge_when_preferred_route_exists(monkeypatch):
    class RouteSocket:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def connect(self, address):
            pass

        def getsockname(self):
            return ("192.168.1.5", 0)

    addresses = ["172.20.1.2", "10.0.0.4", "192.168.1.8"]
    monkeypatch.setattr(discovery.socket, "socket", lambda *args: RouteSocket())
    monkeypatch.setattr(
        discovery.socket,
        "getaddrinfo",
        lambda *args: [(None, None, None, None, (ip, 0)) for ip in addresses],
    )

    ips = discovery.get_all_real_lan_ips()

    assert "172.20.1.2" not in ips
    assert "192.168.1.5" in ips
    assert "10.0.0.4" in ips


def test_discovery_broadcasts_to_global_and_subnet_addresses(monkeypatch):
    sent_to = []

    class DiscoverySocket:
        def setsockopt(self, *args):
            pass

        def settimeout(self, timeout):
            pass

        def sendto(self, payload, address):
            sent_to.append(address)

        def recvfrom(self, size):
            raise socket.timeout

        def close(self):
            pass

    monkeypatch.setattr(discovery.socket, "socket", lambda *args: DiscoverySocket())
    monkeypatch.setattr(
        discovery, "get_all_real_lan_ips", lambda include_loopback=False: [
            "192.168.1.8",
            "10.0.0.4",
            "192.168.1.22",
        ]
    )

    assert discovery.discover_lan_peers(timeout=0) == {}
    assert sent_to == [
        ("255.255.255.255", discovery.UDP_DISCOVERY_PORT),
        ("127.0.0.1", discovery.UDP_DISCOVERY_PORT),
        ("192.168.1.255", discovery.UDP_DISCOVERY_PORT),
        ("10.0.0.255", discovery.UDP_DISCOVERY_PORT),
    ]
