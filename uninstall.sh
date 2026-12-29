#!/usr/bin/env bash
# Полное удаление ovpnctl и конфигурации OpenVPN.
#   sudo bash uninstall.sh [-y] [--keep-pki] [--purge]
set -euo pipefail
for arg in "$@"; do
    case "$arg" in
        -h|--help)
            echo "Usage: sudo bash uninstall.sh [-y|--yes] [--keep-pki] [--purge]"
            exit 0
            ;;
    esac
done
[ "$(id -u)" -eq 0 ] || { echo "root privileges required" >&2; exit 1; }

if command -v ovpnctl >/dev/null 2>&1; then
    instances="$(ovpnctl instance list --names)"
    if [ -n "$instances" ]; then
        mapfile -t names <<< "$instances"
        options=()
        purge=()
        for arg in "$@"; do
            if [ "$arg" = "--purge" ]; then
                purge=(--purge)
            else
                options+=("$arg")
            fi
        done
        last=$(("${#names[@]}" - 1))
        for i in "${!names[@]}"; do
            if [ "$i" -eq "$last" ]; then
                options+=("${purge[@]}")
            fi
            ovpnctl --instance "${names[i]}" uninstall "${options[@]}"
        done
    else
        ovpnctl uninstall "$@"
    fi
else
    if compgen -G '/etc/ovpnctl-instances/*/config.json' >/dev/null; then
        echo "Reinstall the ovpnctl launcher to remove the configured instances." >&2
        exit 1
    fi
    echo "ovpnctl not found — removing files manually" >&2
    systemctl disable --now openvpn-server@server.service ovpnctl-renew.timer \
        ovpnctl-firewall.service ovpnctl-traffic.timer 2>/dev/null || true
    [ -x /etc/ovpnctl/firewall.sh ] && /etc/ovpnctl/firewall.sh down || true
    rm -rf /etc/ovpnctl /etc/systemd/system/ovpnctl-*.service \
           /etc/systemd/system/ovpnctl-*.timer \
           /etc/systemd/system/openvpn-server@server.service.d \
           /etc/sysctl.d/99-ovpnctl.conf
    systemctl daemon-reload
fi

rm -rf /opt/ovpnctl /usr/local/bin/ovpnctl
echo "ovpnctl removed."
