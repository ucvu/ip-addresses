from unittest.mock import Mock

import install_wireguard as router


def test_server_owned_interface_is_excluded_even_with_empty_marker(monkeypatch):
    interfaces = {
        "Wireguard0": {"description": "Wireguard VPN Server",
                       "wireguard": {"server-owned": {}}},
        "Wireguard1": {"description": "9112249491Router1", "wireguard": {}},
        "GigabitEthernet1": {"description": "ISP"},
    }
    monkeypatch.setattr(router, "rci", Mock(return_value=[
        {"show": {"interface": interfaces}}
    ]))
    session = Mock()
    assert router.get_wireguard_interfaces(session) == ["Wireguard1"]
    assert router.find_interface_by_description(session, "9112249491Router1") == "Wireguard1"
    assert router.find_interface_by_description(session, "Wireguard VPN Server") is None
    # Keep server IDs reserved when allocating a new client interface.
    assert "Wireguard0" in router.get_existing_interfaces(session)


def test_interfaces_without_server_marker_remain_eligible(monkeypatch):
    monkeypatch.setattr(router, "rci", Mock(return_value=[{"show": {"interface": {
        "Wireguard0": {"description": "Legacy client"},
        "Wireguard1": {"description": "Client", "wireguard": {"peer": []}},
    }}}]))
    assert router.get_wireguard_interfaces(Mock()) == ["Wireguard0", "Wireguard1"]


def test_server_only_router_has_no_client_tunnels(monkeypatch):
    monkeypatch.setattr(router, "rci", Mock(return_value=[{"show": {"interface": {
        "Wireguard0": {"wireguard": {"server-owned": {}}},
    }}}]))
    assert router.get_wireguard_interfaces(Mock()) == []
