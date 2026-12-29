#!/usr/bin/env bash
# Real OpenVPN daemons and clients, with systemd units generated under a stub.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

mkdir -p /run/systemd/system
for program in systemctl systemd-tmpfiles; do
    printf '#!/bin/sh\nexit 0\n' > "/usr/sbin/$program"
    chmod +x "/usr/sbin/$program"
done
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod +x /usr/sbin/policy-rc.d
cd /src
if ! bash install.sh > /tmp/install.log 2>&1; then
    cat /tmp/install.log >&2
    exit 1
fi

wait_for() {
    local remaining=24
    until "$@"; do
        if [ "$remaining" -eq 0 ]; then
            echo "Timed out: $*" >&2
            tail -n 30 /tmp/dual-*.log >&2 || true
            return 1
        fi
        remaining=$((remaining - 1))
        sleep 1
    done
}

process_exited() {
    local stat="/proc/$1/stat"
    [ ! -r "$stat" ] || grep -qE '^[0-9]+ \(openvpn\) Z ' "$stat"
}

stop_process() {
    local file="/run/dual-$1.pid" pid
    if [ ! -f "$file" ]; then return; fi
    pid=$(cat "$file")
    if ! process_exited "$pid"; then
        kill "$pid" || process_exited "$pid"
        wait_for process_exited "$pid"
    fi
    rm -f "$file"
}


ovpnctl set --endpoint 127.0.0.1
ovpnctl ufw --install --ssh >/tmp/dual-ufw.log
ufw --force enable >>/tmp/dual-ufw.log
ovpnctl client add router --ip 10.8.0.3
profile=/etc/ovpnctl/profiles/router.ovpn
credential_hash=$(sed -n '/^<ca>/,$p' "$profile" | sha256sum)

# Exercise the menu against an already-issued client, including default port and endpoint.
if ! printf '17\ny\n\n\n10.66.44.0/24\n\n0\n' | script -qec 'ovpnctl' /dev/null > /tmp/dual-menu.log; then
    cat /tmp/dual-menu.log >&2
    exit 1
fi
grep -q 'TCP fallback enabled' /tmp/dual-menu.log || { cat /tmp/dual-menu.log; exit 1; }
ufw show added | grep '1194.*TCP fallback'
ufw allow 1194/tcp comment 'manual rule'
ovpnctl transport status | grep 'UDP 127.0.0.1:1194.*TCP 127.0.0.1:1194'
grep '^remote ' "$profile" | diff -u <(printf 'remote 127.0.0.1 1194 udp\nremote 127.0.0.1 1194 tcp-client\n') -
test "$credential_hash" = "$(sed -n '/^<ca>/,$p' "$profile" | sha256sum)"
grep -q '^ifconfig-push 10.66.44.3 255.255.255.0$' /etc/openvpn/server/dual-server/ccd/router
grep -q '^PartOf=openvpn-server@server.service$' /etc/systemd/system/openvpn-server@dual-server.service.d/ovpnctl.conf
grep -q '^Wants=openvpn-server@dual-server.service$' /etc/systemd/system/openvpn-server@server.service.d/ovpnctl.conf
if ovpnctl --instance conflict setup --proto tcp --port 1194 --endpoint 127.0.0.1 ||
   ovpnctl set --proto tcp; then
    echo "Fallback listener allocation was not protected" >&2
    exit 1
fi
printf '2\nrouter\ne\n\n0\n0\n' | script -qec 'ovpnctl' /dev/null > /tmp/dual-export.log
cmp "$profile" /root/ovpnctl/router.ovpn

/etc/ovpnctl/firewall.sh up
/etc/ovpnctl/firewall-tcp.sh up
openvpn --config /etc/openvpn/server/server.conf --daemon --log /tmp/dual-udp.log
openvpn --config /etc/openvpn/server/dual-server.conf --daemon --log /tmp/dual-tcp.log \
    --writepid /run/dual-tcp.pid
wait_for grep -q 'Initialization Sequence Completed' /tmp/dual-udp.log
wait_for grep -q 'Initialization Sequence Completed' /tmp/dual-tcp.log

openvpn --config "$profile" --route-nopull --daemon --log /tmp/dual-client-udp.log \
    --writepid /run/dual-client.pid
wait_for grep -q 'Initialization Sequence Completed' /tmp/dual-client-udp.log
grep -q 'UDP.*link remote' /tmp/dual-client-udp.log
if grep -q 'TCP connection established' /tmp/dual-client-udp.log; then
    echo "Client used TCP even though UDP was available" >&2
    exit 1
fi
stop_process client

iptables -I OUTPUT -o lo -p udp --dport 1194 -j DROP
openvpn --config "$profile" --route-nopull --daemon --log /tmp/dual-client-tcp.log \
    --writepid /run/dual-client.pid
wait_for grep -q 'Initialization Sequence Completed' /tmp/dual-client-tcp.log
grep -E 'UDP.*link remote|TCP connection established' /tmp/dual-client-tcp.log |
    sed -E 's/^.*(UDP.*link remote|TCP connection established).*$/\1/' |
    diff -u <(printf 'UDPv4 link remote\nTCP connection established\n') -
wait_for grep -q 'CLIENT_LIST,router,.*10\.66\.44\.3,' /run/openvpn-server-dual-server/status-dual-server.log
ovpnctl online | grep '10.66.44.3'
ovpnctl client suspend router | grep 'active session terminated'
wait_for grep -q 'client has been rejected due to.*disable' /tmp/dual-tcp.log
stop_process client
ovpnctl client resume router
openvpn --config "$profile" --route-nopull --daemon --log /tmp/dual-client-resumed.log \
    --writepid /run/dual-client.pid
wait_for grep -q 'Initialization Sequence Completed' /tmp/dual-client-resumed.log
# Keep the already-issued credentials available to the test client after the server revokes them.
cp "$profile" /tmp/dual-revoked.ovpn
ovpnctl client revoke router -y
stop_process client
openvpn --config /tmp/dual-revoked.ovpn --route-nopull --daemon --log /tmp/dual-client-revoked.log \
    --writepid /run/dual-client.pid
wait_for grep -q 'certificate revoked' /tmp/dual-tcp.log
stop_process client
stop_process tcp
iptables -D OUTPUT -o lo -p udp --dport 1194 -j DROP

ovpnctl client add replace
ovpnctl client show replace | grep -q '^remote .*1194 tcp-client$'
ovpnctl transport disable
test ! -e /etc/openvpn/server/dual-server.conf
test ! -e /etc/ovpnctl/firewall-tcp.sh
test "$(grep -c '^remote ' /etc/ovpnctl/profiles/replace.ovpn)" -eq 1
ufw show added | grep '1194/tcp.*manual rule'
if ufw show added | grep -q 'TCP fallback'; then
    echo "TCP fallback firewall rule was not removed" >&2
    exit 1
fi
ss -H -lun 'sport = :1194' | grep -q :1194
ovpnctl transport enable --port 8443 --endpoint tcp.example.test --subnet 10.66.44.0/24
ovpnctl client show replace --export
grep -q '^remote tcp.example.test 8443 tcp-client$' /root/ovpnctl/replace.ovpn
ovpnctl transport disable
echo "UDP preference, TCP fallback, client access management and interactive menu passed."
