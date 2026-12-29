"""Конфигурация и пути ovpnctl (состояние в /etc/ovpnctl/config.json)."""
from __future__ import annotations

import fcntl
import json
import os
from contextlib import contextmanager

from . import __version__, scope
from .util import OvpnError, ensure_dir, write_file

# Префикс путей: используется тестами (OVPNCTL_ROOT=/tmp/sandbox), в бою пустой.
ROOT = os.environ.get("OVPNCTL_ROOT", "").rstrip("/")

INSTANCE = scope.name
NAMED = INSTANCE != scope.DEFAULT
INSTANCE_DIR = ROOT + "/etc/ovpnctl-instances"
DEFAULT_DIR = ROOT + "/etc/ovpnctl"
SERVER_BASE = ROOT + "/etc/openvpn/server"


def instance_paths(name: str) -> tuple:
    if name == scope.DEFAULT:
        return DEFAULT_DIR, "server"
    return os.path.join(INSTANCE_DIR, name), "ovpnctl-" + name


ETC_DIR, UNIT_INSTANCE = instance_paths(INSTANCE)
CONFIG_PATH = os.path.join(ETC_DIR, "config.json")
PKI_DIR = os.path.join(ETC_DIR, "pki")
PROFILE_DIR = os.path.join(ETC_DIR, "profiles")
BACKUP_DIR = os.path.join(ETC_DIR, "backup")
SERVER_DIR = os.path.join(SERVER_BASE, UNIT_INSTANCE) if NAMED else SERVER_BASE
LOG_DIR = ROOT + "/var/log/" + (UNIT_INSTANCE if NAMED else "ovpnctl")
RENEW_LOG = os.path.join(LOG_DIR, "renew.log")
TRAFFIC_STORE = os.path.join(ETC_DIR, "traffic.json")
RUNTIME_NAME = "openvpn-server-" + UNIT_INSTANCE if NAMED else "openvpn-server"
STATUS_FILE = ROOT + "/run/" + RUNTIME_NAME + "/status-" + UNIT_INSTANCE + ".log"
MGMT_SOCKET = ROOT + "/run/" + RUNTIME_NAME + "/ovpnctl.sock"
SERVICE = "openvpn-server@" + UNIT_INSTANCE + ".service"
UNIT_SUFFIX = "@" + INSTANCE if NAMED else ""
FIREWALL_UNIT = "ovpnctl-firewall" + UNIT_SUFFIX + ".service"
RENEW_UNIT = "ovpnctl-renew" + UNIT_SUFFIX + ".service"
RENEW_TIMER = "ovpnctl-renew" + UNIT_SUFFIX + ".timer"
TRAFFIC_UNIT = "ovpnctl-traffic" + UNIT_SUFFIX + ".service"
TRAFFIC_TIMER = "ovpnctl-traffic" + UNIT_SUFFIX + ".timer"
SYSCTL_PATH = ROOT + "/etc/sysctl.d/99-" + (UNIT_INSTANCE if NAMED else "ovpnctl") + ".conf"
COMMAND = "ovpnctl --instance " + INSTANCE if NAMED else "ovpnctl"

TCP_INSTANCE = "dual-" + UNIT_INSTANCE
TCP_SERVICE = "openvpn-server@" + TCP_INSTANCE + ".service"
TCP_CONF = os.path.join(SERVER_BASE, TCP_INSTANCE + ".conf")
TCP_DIR = os.path.join(SERVER_BASE, TCP_INSTANCE)
TCP_RUNTIME = "openvpn-server-" + TCP_INSTANCE
TCP_STATUS = ROOT + "/run/" + TCP_RUNTIME + "/status-" + TCP_INSTANCE + ".log"
TCP_SOCKET = ROOT + "/run/" + TCP_RUNTIME + "/ovpnctl.sock"


def tcp_settings(cfg: dict) -> dict:
    tcp = cfg["tcp_fallback"]
    settings = dict(cfg, proto="tcp", port=tcp["port"], endpoint=tcp.get("endpoint") or cfg["endpoint"],
                    subnet=tcp["subnet"], netmask=tcp["netmask"], ipv6=False)
    del settings["tcp_fallback"]
    return settings


def listeners(instances: dict):
    for name, cfg in instances.items():
        yield name, cfg
        if cfg.get("tcp_fallback"):
            yield name, tcp_settings(cfg)


CONFIG_VERSION = 1

DEFAULTS = {
    "config_version": CONFIG_VERSION,
    "endpoint": "",
    "port": 1194,
    "proto": "udp",
    "dev": "ovpn-" + INSTANCE if NAMED else "tun",
    "nic": "",
    "subnet": "10.8.0.0",
    "netmask": "255.255.255.0",
    "ipv6": False,
    "subnet6": "fd42:42:42:42::/112",
    "dns": ["1.1.1.1", "1.0.0.1"],
    # Адреса сразу после адреса сервера (при 10.8.0.0/24 — .2–.9) не входят в
    # динамический пул: только они годятся для `client ip`. Иначе пул выдаёт
    # закреплённый адрес другому клиенту, и трафик владельца уходит не туда.
    "static_reserve": 8,
    "redirect_gateway": True,
    "key_type": "ec",            # ec | rsa
    "ec_curve": "prime256v1",
    "rsa_bits": 3072,
    "digest": "sha256",
    "cn_prefix": "ovpnctl",
    # Сроки жизни (дни)
    "ca_days": 7300,             # 20 лет
    "server_days": 3650,         # 10 лет
    "client_days": 3650,         # 10 лет
    "crl_days": 3650,            # 10 лет (перевыпускается ежедневно)
    # Пороги автопродления (дни до истечения)
    "renew_ca_before": 365,
    "renew_server_before": 90,
    "renew_client_before": 30,
    "renew_crl_before": 365,
    "auto_renew_clients": True,
    "installed_at": "",
    "version": __version__,
}


def config_exists() -> bool:
    return os.path.exists(CONFIG_PATH)


def read_config(path: str) -> dict:
    with open(path) as fh:
        try:
            return json.load(fh)
        except ValueError as exc:
            raise OvpnError("corrupted %s: %s" % (path, exc)) from exc


def instances() -> dict:
    names = [scope.DEFAULT]
    if os.path.isdir(INSTANCE_DIR):
        names.extend(sorted(name for name in os.listdir(INSTANCE_DIR)
                            if name != scope.DEFAULT and scope.NAME_PATTERN.fullmatch(name)))
    result = {}
    for name in names:
        directory, unit_instance = instance_paths(name)
        path = os.path.join(directory, "config.json")
        if os.path.isfile(path):
            result[name] = read_config(path)
    return result


@contextmanager
def configuration_lock():
    """Serialize changes to shared port and network allocations."""
    with open(ROOT + "/etc/.ovpnctl.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def load(required: bool = True) -> dict:
    if not config_exists():
        if required:
            raise OvpnError("server is not set up yet — run: %s setup" % COMMAND)
        return dict(DEFAULTS)
    merged = dict(DEFAULTS)
    merged.update(read_config(CONFIG_PATH))
    return merged


def save(cfg: dict) -> None:
    ensure_dir(ETC_DIR, 0o700)
    cfg = dict(cfg)
    cfg["config_version"] = CONFIG_VERSION
    write_file(CONFIG_PATH, json.dumps(cfg, indent=2, ensure_ascii=False, sort_keys=True) + "\n", 0o600)


def init_dirs() -> None:
    ensure_dir(ETC_DIR, 0o700)
    ensure_dir(PKI_DIR, 0o700)
    ensure_dir(PROFILE_DIR, 0o700)
    ensure_dir(BACKUP_DIR, 0o700)
    ensure_dir(LOG_DIR, 0o750)
    ensure_dir(SERVER_DIR, 0o755)   # openvpn читает crl.pem уже как nobody


def server_conf_path() -> str:
    return os.path.join(SERVER_BASE, UNIT_INSTANCE + ".conf")


def network_cidr(cfg: dict) -> str:
    import ipaddress

    net = ipaddress.IPv4Network("%s/%s" % (cfg["subnet"], cfg["netmask"]), strict=False)
    return str(net)


def address_plan(cfg: dict) -> dict:
    """Раскладка адресов VPN-подсети: сервер, резерв под client ip, динамический пул."""
    import ipaddress

    net = ipaddress.IPv4Network(network_cidr(cfg))
    server = net.network_address + 1
    last = net.broadcast_address - 1
    free = int(last) - int(server)          # адресов для клиентов
    if free < 1:
        raise OvpnError("VPN subnet %s is too small." % net)
    reserve = max(0, min(int(cfg.get("static_reserve", DEFAULTS["static_reserve"])), free // 2))
    static = (server + 1, server + reserve) if reserve else None
    return {
        "network": net,
        "server": server,
        "static": static,
        "dynamic": (server + 1 + reserve, last),
    }
