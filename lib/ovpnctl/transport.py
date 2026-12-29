"""Configure an optional TCP listener using the UDP instance's client identities."""

from __future__ import annotations

import ipaddress

from . import clients, config as cfgmod, server as srv
from .system import pick_subnet, service_active, systemctl, used_networks
from .util import OvpnError, warn


def enable(port: int = None, endpoint: str = None, subnet: str = None) -> tuple:
    with cfgmod.configuration_lock():
        cfg = cfgmod.load()
        if cfg["proto"] != "udp":
            raise OvpnError("TCP fallback requires a UDP primary instance.")
        if cfg.get("tcp_fallback"):
            raise OvpnError("TCP fallback is already enabled. Disable it before changing its settings.")

        previous = dict(cfg)
        occupied = used_networks() + [ipaddress.IPv4Network(cfgmod.network_cidr(other))
                                      for _, other in cfgmod.listeners(cfgmod.instances())]
        try:
            network = ipaddress.IPv4Network(subnet) if subnet else pick_subnet(occupied)
        except ValueError as exc:
            raise OvpnError("Invalid TCP VPN subnet: %s" % exc) from exc
        if any(network.overlaps(other) for other in occupied):
            raise OvpnError("TCP VPN subnet %s overlaps an existing network." % network)

        cfg["tcp_fallback"] = {
            "port": cfg["port"] if port is None else port,
            "endpoint": endpoint or "",
            "subnet": str(network.network_address),
            "netmask": str(network.netmask),
        }
        tcp = cfgmod.tcp_settings(cfg)
        srv.validate_cfg(tcp)
        srv.validate_listener(tcp, check_socket=True)
        primary_plan = cfgmod.address_plan(cfg)
        tcp_plan = cfgmod.address_plan(tcp)
        primary_first = int(primary_plan["dynamic"][0]) - int(primary_plan["network"].network_address)
        tcp_first = int(tcp_plan["dynamic"][0]) - int(network.network_address)
        if tcp_first < primary_first:
            raise OvpnError("TCP VPN subnet must fit the primary instance's static address reserve.")

        try:
            srv.write_fallback_config(cfg)
            if srv.ufw_active():
                srv.configure_fallback_ufw(cfg)
            srv.write_systemd_dropin(cfg)
            cfgmod.save(cfg)
            if service_active(cfgmod.SERVICE):
                systemctl("start", cfgmod.TCP_SERVICE)
            updated = clients.regenerate_all_profiles(cfg)
        except (OvpnError, OSError, KeyboardInterrupt) as exc:
            try:
                srv.remove_fallback(cfg)
                srv.write_systemd_dropin(previous)
                cfgmod.save(previous)
                clients.regenerate_all_profiles(previous)
            except (OvpnError, OSError) as rollback_error:
                warn("Could not fully undo TCP fallback setup: %s" % rollback_error)
            if isinstance(exc, OSError):
                raise OvpnError("Could not configure TCP fallback: %s" % exc) from exc
            raise
        return tcp, updated


def disable() -> list:
    with cfgmod.configuration_lock():
        cfg = cfgmod.load()
        if not cfg.get("tcp_fallback"):
            raise OvpnError("TCP fallback is already disabled.")
        srv.remove_fallback(cfg)
        del cfg["tcp_fallback"]
        srv.write_systemd_dropin(cfg)
        cfgmod.save(cfg)
        return clients.regenerate_all_profiles(cfg)
