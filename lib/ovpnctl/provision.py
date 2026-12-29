"""Первичная установка/переустановка сервера и удаление."""
from __future__ import annotations

import datetime
import ipaddress
import os
import shutil
import sys

from . import config as cfgmod
from . import pki
from . import renew
from . import server as srv
from .system import (
    check_supported,
    running_openvpn_units,
    daemon_reload,
    default_nic,
    is_private_ip,
    pick_subnet,
    public_ip,
    run,
    service_active,
    systemctl,
    used_networks,
    verify_dependencies,
)
from .util import (
    OvpnError,
    ask,
    ask_yes_no,
    bold,
    ensure_dir,
    info,
    ok,
    require_root,
    warn,
    write_file,
)

UNIT_DIR = cfgmod.ROOT + "/etc/systemd/system"

UNIT_FIREWALL = """[Unit]
Description=ovpnctl: firewall and NAT rules for OpenVPN
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={script} up
ExecStop={script} down

[Install]
WantedBy=multi-user.target
"""

UNIT_RENEW = """[Unit]
Description=ovpnctl: OpenVPN certificate check and auto-renewal
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/{command} pki renew --quiet
Nice=10
"""

UNIT_RENEW_TIMER = """[Unit]
Description=ovpnctl: daily certificate expiry check

[Timer]
OnBootSec=10min
OnCalendar=daily
RandomizedDelaySec=2h
Persistent=true
Unit={unit}

[Install]
WantedBy=timers.target
"""

UNIT_TRAFFIC = """[Unit]
Description=ovpnctl: OpenVPN client traffic accounting by day

[Service]
Type=oneshot
ExecStart=/usr/local/bin/{command} traffic --collect
Nice=10
"""

UNIT_TRAFFIC_TIMER = """[Unit]
Description=ovpnctl: collect client traffic every 5 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
Unit={unit}

[Install]
WantedBy=timers.target
"""


def write_units() -> None:
    write_file(os.path.join(UNIT_DIR, cfgmod.FIREWALL_UNIT),
               UNIT_FIREWALL.format(script=srv.FIREWALL_SCRIPT), 0o644)
    write_file(os.path.join(UNIT_DIR, cfgmod.RENEW_UNIT), UNIT_RENEW.format(command=cfgmod.COMMAND), 0o644)
    write_file(os.path.join(UNIT_DIR, cfgmod.RENEW_TIMER), UNIT_RENEW_TIMER.format(unit=cfgmod.RENEW_UNIT), 0o644)
    write_file(os.path.join(UNIT_DIR, cfgmod.TRAFFIC_UNIT), UNIT_TRAFFIC.format(command=cfgmod.COMMAND), 0o644)
    write_file(os.path.join(UNIT_DIR, cfgmod.TRAFFIC_TIMER), UNIT_TRAFFIC_TIMER.format(unit=cfgmod.TRAFFIC_UNIT), 0o644)
    daemon_reload()


# --------------------------------------------------------------------------- #
# Параметры сервера
# --------------------------------------------------------------------------- #
def resolve_settings(cfg: dict, args) -> dict:
    cfg["endpoint"] = args.endpoint or public_ip()
    if not cfg["endpoint"]:
        raise OvpnError("could not detect the server address — specify setup --endpoint.")
    if is_private_ip(cfg["endpoint"]):
        warn("Detected private address %s; use a public endpoint for external clients." % cfg["endpoint"])

    cfg["nic"] = args.nic or default_nic()
    if args.port is not None:
        cfg["port"] = args.port
    if args.proto:
        cfg["proto"] = args.proto

    others = cfgmod.instances()
    busy = used_networks() + [ipaddress.IPv4Network(cfgmod.network_cidr(other))
                              for _, other in cfgmod.listeners(others)]
    if args.subnet:
        try:
            net = ipaddress.IPv4Network(args.subnet)
        except ValueError as exc:
            raise OvpnError("invalid IPv4 subnet: %s" % exc) from exc
    else:
        net = pick_subnet(busy)
    if any(net.overlaps(existing) for existing in busy):
        raise OvpnError("VPN subnet %s overlaps an existing network; choose setup --subnet." % net)
    cfg["subnet"], cfg["netmask"] = str(net.network_address), str(net.netmask)
    srv.validate_cfg(cfg)
    srv.validate_listener(cfg, check_socket=True)
    return cfg


# --------------------------------------------------------------------------- #
# Установка
# --------------------------------------------------------------------------- #
def preexisting_openvpn() -> dict:
    """Следы ранее установленного вручную OpenVPN на этом сервере."""
    import glob

    managed = {cfgmod.SERVICE}
    managed_configs = {cfgmod.server_conf_path()}
    for name, cfg in cfgmod.instances().items():
        _, instance = cfgmod.instance_paths(name)
        managed.add("openvpn-server@%s.service" % instance)
        managed_configs.add(os.path.join(cfgmod.SERVER_BASE, instance + ".conf"))
        if cfg.get("tcp_fallback"):
            managed.add("openvpn-server@dual-%s.service" % instance)
            managed_configs.add(os.path.join(cfgmod.SERVER_BASE, "dual-" + instance + ".conf"))
    configs = sorted(
        set(glob.glob(cfgmod.ROOT + "/etc/openvpn/*.conf"))
        | (set(glob.glob(os.path.join(cfgmod.SERVER_BASE, "*.conf"))) - managed_configs)
    )
    units = [unit for unit in running_openvpn_units() if unit not in managed]
    return {"configs": configs, "units": units}


def backup_openvpn_dir() -> str:
    """Архив /etc/openvpn целиком — на случай, если там была чужая конфигурация."""
    import tempfile

    ensure_dir(cfgmod.BACKUP_DIR, 0o700)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    tmp = tempfile.mkdtemp(prefix="ovpnctl-preexisting-")
    try:
        built = shutil.make_archive(os.path.join(tmp, "openvpn-before-ovpnctl-%s" % stamp),
                                    "gztar", root_dir="/etc/openvpn", base_dir=".", logger=None)
        target = os.path.join(cfgmod.BACKUP_DIR, os.path.basename(built))
        shutil.move(built, target)
        os.chmod(target, 0o600)
        return target
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def purge_previous_openvpn(found: dict) -> dict:
    """Отключает прежний сервер: службы — disable --now, конфиги — в архив.

    После этого порт и подсеть свободны, и установка идёт на стандартных параметрах.
    """
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    moved_to = os.path.join(cfgmod.BACKUP_DIR, "previous-openvpn-%s" % stamp)
    result = {"units": [], "configs": [], "dir": moved_to}

    for unit in found["units"]:
        systemctl("disable", "--now", unit, check=False)
        result["units"].append(unit)
    # старые юниты могли быть неактивны, но включены в автозапуск
    for unit in ("openvpn.service", "openvpn@server.service"):
        if unit != cfgmod.SERVICE:
            systemctl("disable", "--now", unit, check=False)

    if found["configs"]:
        ensure_dir(moved_to, 0o700)
        for path in found["configs"]:
            if not os.path.exists(path):
                continue
            target = os.path.join(moved_to, path.lstrip("/").replace("/", "_"))
            shutil.move(path, target)
            result["configs"].append(path)
    return result


def handle_preexisting(cfg: dict) -> dict:
    """Что делать с ранее установленным OpenVPN: спрашиваем пользователя."""
    found = preexisting_openvpn()
    if not (found["configs"] or found["units"]):
        return cfg

    warn("Found an existing OpenVPN configuration on this server:")
    for path in found["configs"]:
        warn("  config: %s" % path)
    for unit in found["units"]:
        warn("  active service: %s" % unit)
    archive = backup_openvpn_dir()
    ok("Backup of /etc/openvpn: %s" % archive)

    if not sys.stdin.isatty():
        warn("No terminal — the existing server is left as is. If it occupies the port, "
             "stop it and run: ovpnctl set --port <port>")
        return cfg

    if ask_yes_no("Remove the existing server (disable services, archive configs)?", True):
        purged = purge_previous_openvpn(found)
        ok("Existing server disabled%s. Installing with default settings."
           % (", configs moved to %s" % purged["dir"] if purged["configs"] else ""))
        return cfg

    if found["units"] and ask_yes_no(
            "Then stop it now to free the port (autostart stays enabled)?", True):
        for unit in found["units"]:
            systemctl("stop", unit, check=False)
        ok("Existing services stopped: %s" % ", ".join(found["units"]))
        return cfg

    cfg["port"] = ask("Port for the new server (the existing one keeps running)", 1195,
                      lambda v: int(v) if 1 <= int(v) <= 65535 else (_ for _ in ()).throw(
                          ValueError("port must be 1–65535")))
    return cfg


def setup(args) -> None:
    require_root()
    with cfgmod.configuration_lock():
        _setup(args)


def _setup(args) -> None:
    dist = check_supported()
    facts = verify_dependencies()
    ok("System: %s | OpenVPN %s | OpenSSL %s"
       % (dist["pretty"], facts["openvpn"], facts["openssl"]))

    if cfgmod.config_exists():
        raise OvpnError(
            "server is already set up (%s).\n"
            "  Status:               ovpnctl status\n"
            "  Reinstall:            ovpnctl uninstall -y  (saves an archive to /root), then install"
            % cfgmod.CONFIG_PATH)

    if cfgmod.NAMED and any(os.path.lexists(path) for path in
                           (cfgmod.server_conf_path(), cfgmod.SERVER_DIR, srv.DROPIN_DIR)):
        raise OvpnError("OpenVPN files already exist for instance %s." % cfgmod.INSTANCE)

    cfg = cfgmod.load(required=False)
    if not cfgmod.NAMED:
        cfg = handle_preexisting(cfg)
    cfg = resolve_settings(cfg, args)
    cfg["installed_at"] = pki.now_iso()
    cfgmod.init_dirs()
    _install_instance(cfg)

    print()
    print(bold("Installation complete."))
    print("  Client profiles:    %s" % cfgmod.PROFILE_DIR)
    print("  Change settings:    %s set --endpoint vpn.example.com --port 443 --dns 9.9.9.9" % cfgmod.COMMAND)
    print("  Server config:      %s" % cfgmod.server_conf_path())
    print("  Auto-renewal:       %s (systemd timer, daily)" % cfgmod.RENEW_TIMER)
    print()
    print(bold("Create the first client:  %s client add <certname>" % cfgmod.COMMAND))
    print()
    print("  %s — interactive menu" % cfgmod.COMMAND)
    print("  %s client add <certname> — new client" % cfgmod.COMMAND)
    print("  %s client show <certname> — print .ovpn to the console" % cfgmod.COMMAND)
    print("  %s client list — list clients and expiry dates" % cfgmod.COMMAND)
    print("  %s pki check — expiry of all certificates" % cfgmod.COMMAND)


def _install_instance(cfg: dict) -> None:
    ok("Settings: %s:%d/%s | subnet %s | interface %s | keys %s | DNS %s"
       % (cfg["endpoint"], cfg["port"], cfg["proto"], cfgmod.network_cidr(cfg),
          cfg["nic"], cfg["key_type"].upper(), ", ".join(cfg["dns"])))

    info("Creating PKI (CA for %d days)…" % cfg["ca_days"])
    if not os.path.exists(pki.CA_CRT):
        pki.create_ca(cfg)
    else:
        pki.ensure_layout(cfg)
    if not pki.exists(pki.SERVER_NAME):
        pki.issue(pki.SERVER_NAME, "server_cert", int(cfg["server_days"]), cfg)
    pki.ensure_tc_key()
    pki.gen_crl(cfg)
    ok("PKI ready: CA until %s, server certificate until %s"
       % (pki.not_after(pki.CA_CRT).strftime("%Y-%m-%d"),
          pki.not_after(pki.cert_path(pki.SERVER_NAME)).strftime("%Y-%m-%d")))

    info("Writing server configuration and firewall rules…")
    try:
        # Keep the existing default configuration available for repair after a failed start.
        cfgmod.save(cfg)
        srv.deploy_pki_to_server(cfg)
        srv.write_server_conf(cfg)
        srv.setup_networking(cfg)
        write_units()
        srv.enable_services()
        if not service_active(cfgmod.SERVICE):
            raise OvpnError("service %s failed to start. Diagnostics: journalctl -u %s -n 50 --no-pager"
                            % (cfgmod.SERVICE, cfgmod.SERVICE))
    except (Exception, KeyboardInterrupt):
        if cfgmod.NAMED:
            _remove_instance_files(cfg)
            if cfgmod.config_exists():
                os.unlink(cfgmod.CONFIG_PATH)
        raise
    ok("OpenVPN running on %s:%d/%s" % (cfg["endpoint"], cfg["port"], cfg["proto"]))


def backup(dest_dir: str = None) -> str:
    """Архив всего состояния (PKI + профили + конфиг).

    Собираем во временном каталоге: иначе архив, лежащий внутри /etc/ovpnctl,
    попал бы сам в себя.
    """
    import tempfile

    dest_dir = dest_dir or cfgmod.BACKUP_DIR
    ensure_dir(dest_dir, 0o700)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    name = "ovpnctl-backup-%s-%s" % (cfgmod.INSTANCE, stamp) if cfgmod.NAMED else "ovpnctl-backup-%s" % stamp
    tmp = tempfile.mkdtemp(prefix="ovpnctl-backup-")
    try:
        built = shutil.make_archive(os.path.join(tmp, name), "gztar",
                                    root_dir=cfgmod.ETC_DIR, base_dir=".", logger=None)
        target = os.path.join(dest_dir, os.path.basename(built))
        shutil.move(built, target)
        os.chmod(target, 0o600)
        return target
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------- #
# Удаление
# --------------------------------------------------------------------------- #
def _remove_instance_files(cfg: dict) -> None:
    if cfg.get("tcp_fallback"):
        srv.remove_fallback(cfg)
    units = (cfgmod.FIREWALL_UNIT, cfgmod.RENEW_TIMER, cfgmod.TRAFFIC_TIMER,
             cfgmod.RENEW_UNIT, cfgmod.TRAFFIC_UNIT)
    for unit in (cfgmod.SERVICE,) + units:
        systemctl("disable", "--now", unit, check=False)

    if os.path.exists(srv.FIREWALL_SCRIPT):
        run([srv.FIREWALL_SCRIPT, "down"], check=False)
    if cfg.get("ufw_configured") and srv.ufw_available():
        for step in srv.setup_ufw(cfg, remove=True):
            info("  • %s" % step)

    paths = [os.path.join(UNIT_DIR, unit) for unit in units]
    paths += [cfgmod.server_conf_path(), cfgmod.SYSCTL_PATH]
    directories = [srv.DROPIN_DIR]
    if cfgmod.NAMED:
        directories.append(cfgmod.SERVER_DIR)
    else:
        paths += [os.path.join(cfgmod.SERVER_DIR, file)
                  for file in ("ca.crt", "server.crt", "server.key", "crl.pem", "tc.key", "ipp.txt")]
        paths.append(srv.TRAFFIC_SCRIPT)
        directories.extend((srv.CCD_DIR, srv.TRAFFIC_DIR))

    for path in paths:
        if os.path.exists(path):
            os.unlink(path)
    for directory in directories:
        if os.path.isdir(directory):
            shutil.rmtree(directory)
    daemon_reload()


def uninstall(keep_pki: bool = False, purge_packages: bool = False) -> None:
    require_root()
    with cfgmod.configuration_lock():
        others = set(cfgmod.instances()) - {cfgmod.INSTANCE}
        if purge_packages and others:
            raise OvpnError("OpenVPN is used by other instances: %s" % ", ".join(sorted(others)))
        cfg = cfgmod.load(required=False)
        if cfgmod.NAMED and not cfgmod.config_exists():
            raise OvpnError("instance %s is not set up." % cfgmod.INSTANCE)

        archive = None
        if os.path.exists(cfgmod.PKI_DIR):
            archive = backup("/root")
            ok("State saved to %s" % archive)
        _remove_instance_files(cfg)

        if not keep_pki:
            if os.path.isdir(cfgmod.ETC_DIR):
                shutil.rmtree(cfgmod.ETC_DIR)
        elif cfgmod.config_exists():
            os.unlink(cfgmod.CONFIG_PATH)

        if purge_packages:
            env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
            run(["apt-get", "remove", "-y", "-qq", "openvpn"], check=False, env=env)

        ok("OpenVPN instance %s removed." % cfgmod.INSTANCE +
           (" PKI kept in %s." % cfgmod.PKI_DIR if keep_pki else ""))
        if archive:
            print("Backup: %s" % archive)
