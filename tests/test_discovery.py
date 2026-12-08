import socket

from P2Sfer import discovery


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


def test_udp_responder_continues_after_connection_reset(monkeypatch):
    beacon = discovery.LANDiscoveryBeacon(port=9999)

    class ResponderSocket:
        recv_count = 0
        closed = False

        def setsockopt(self, *_args):
            pass

        def bind(self, *_args):
            pass

        def settimeout(self, _timeout):
            pass

        def recvfrom(self, _size):
            self.recv_count += 1
            if self.recv_count == 1:
                raise ConnectionResetError(10054, "ICMP port unreachable")
            beacon._udp_stop.set()
            return b"not a discovery probe", ("127.0.0.1", 1)

        def close(self):
            self.closed = True

    responder_socket = ResponderSocket()
    monkeypatch.setattr(discovery.socket, "socket", lambda *_args: responder_socket)

    beacon._run_udp_responder("127.0.0.1")

    assert responder_socket.recv_count == 2
    assert responder_socket.closed
