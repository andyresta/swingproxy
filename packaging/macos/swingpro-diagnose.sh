#!/bin/bash
# SwingPRO macOS diagnostics: run WHILE SwingPRO is connected in "VPN penuh" mode.
#   bash swingpro-diagnose.sh > swingpro-diag.txt 2>&1
# Read-only: changes no settings, needs no sudo. Shows which part fails:
# the tunnel itself, routing into the TUN, DNS, or a connection loop.

t() { echo; echo "=== $*"; }
probe() { # name, curl args...
  local name=$1; shift
  printf '%-34s ' "$name"
  curl -sS -o /dev/null --connect-timeout 6 --max-time 12 -w 'HTTP %{http_code}  %{time_total}s  ip=%{remote_ip}\n' "$@" 2>&1 | head -1
}

t "system"
sw_vers | tr '\n' ' '; echo; uname -m
ps -axo pid,user,comm | grep -i '[s]wingpro'

t "TUN interface"
ifconfig | awk '/^[a-z]/{p=($1 ~ /^utun/)} p' | grep -E '^utun|inet ' | head -20

t "IPv4 routes (default, 0/1, 10.0.0.x)"
netstat -rn -f inet | awk 'NR<=4 || /^default|^0\/1|^128\.0\/1|^10\.0\.0|^198\.18/' | head -25

t "DNS configuration"
scutil --dns | grep -E '^DNS configuration|^resolver|nameserver|if_index|flags' | head -30
echo "Wi-Fi DNS: $(networksetup -getdnsservers Wi-Fi 2>&1 | tr '\n' ' ')"

t "1. tunnel only (local SOCKS proxy, DNS on the server)"
probe "socks5h -> example.com" --proxy socks5h://127.0.0.1:1080 https://example.com/

t "2. routing into the TUN without DNS (IP literal)"
probe "https://1.1.1.1" https://1.1.1.1/

t "3. DNS"
echo "system lookup:"; dscacheutil -q host -a name example.com | head -4
echo "ask TUN DNS 10.0.0.1 directly:"; dig +time=3 +tries=1 @10.0.0.1 example.com A | grep -E 'status:|^example\.com\.' | head -3
echo "ask TUN DNS scoped to Wi-Fi like macOS may do (-b on en0 address):"
EN0=$(ipconfig getifaddr en0 2>/dev/null)
[ -n "$EN0" ] && dig +time=3 +tries=1 -b "$EN0" @10.0.0.1 example.com A | grep -E 'status:|timed out|^example\.com\.' | head -3

t "4. normal browsing path (system DNS + TUN)"
probe "https://example.com" https://example.com/
probe "https://www.google.com" https://www.google.com/

t "5. loop check: TCP sockets now and after 5 s"
a=$(netstat -an -p tcp | wc -l); sleep 5; b=$(netstat -an -p tcp | wc -l)
echo "tcp sockets: $a -> $b"
echo "connections to the local proxy: $(netstat -an -p tcp | grep -c '127.0.0.1.1080')"

echo; echo "Done. Before sharing, remove anything private (your link/path is NOT printed by this script)."
