#!/bin/sh
# Checks a self-steal site from the server itself, as a browser would see it: a certificate
# valid for DOMAIN and an ordinary HTTP answer.
#
# Usage: check.sh DOMAIN PORT PROXY   (PROXY 1: also check port 443, where the proxy listens)
#
# 1. https://DOMAIN on 127.0.0.1:PORT: the site REALITY borrows its handshake from.
# 2. https://DOMAIN on 127.0.0.1:443: what a visitor without client credentials gets from the
#    proxy, which must hand them the same site.
# 3. https://DOMAIN through public DNS: best effort, as some networks don't route a server's
#    own public address back to it.
# Prints `ok`, `warn` or `FAIL` and a description per check; exits 1 if any failed.
command -v curl >/dev/null 2>&1 || { echo "curl is not installed" >&2; exit 127; }
domain=$1 port=$2 proxy=$3
failed=0

# curl's error line from its output $1, else the output's last line.
reason() {
  printf '%s\n' "$1" | grep -m 1 '^curl: ' || printf '%s\n' "$1" | tail -n 1
}

# probe LABEL PORT [RESOLVE_IP] [required]
probe() {
  label=$1 p=$2 ip=$3 required=$4
  if [ -n "$ip" ]; then
    set -- --resolve "$domain:$p:$ip"
  else
    set --
  fi
  if out=$(curl -sS -o /dev/null --max-time 10 --proto '=https' "$@" -w '%{http_code}' "https://$domain:$p/" 2>&1); then
    case "$out" in
      [23]??) echo "ok $label: HTTP $out with a certificate valid for $domain" ;;
      4??) echo "warn $label: HTTP $out at / (a certificate valid for $domain, but put a page there)" ;;
      *)
        echo "FAIL $label: HTTP $out"
        [ -z "$required" ] || failed=1
        ;;
    esac
  elif [ -n "$required" ]; then
    echo "FAIL $label: $(reason "$out")"
    failed=1
  else
    echo "warn $label: $(reason "$out")"
  fi
}

probe "site on 127.0.0.1:$port" "$port" 127.0.0.1 required
if [ "$proxy" = 1 ]; then
  probe "port 443 without credentials" 443 127.0.0.1 required
  probe "https://$domain via public DNS" 443 "" ""
fi
exit "$failed"
