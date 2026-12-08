#!/usr/bin/env bash
# Sets up the website a self-steal REALITY inbound borrows its TLS handshake from: nginx serving
# SITE_DIR as https://DOMAIN on 127.0.0.1:PORT only, with a certificate for DOMAIN, either the
# files given or one from Let's Encrypt (certbot, HTTP-01 through port 80, renewed by certbot's
# own timer). Port 80 answers the ACME challenge and redirects the rest to https://DOMAIN, as a
# real site does.
#
# Usage: site.sh DOMAIN PORT SITE_DIR EMAIL CERT KEY   (EMAIL, CERT and KEY may be empty)
#
# It refuses rather than take anything over: port 443 held by anything but xray or sing-box,
# port 80 or PORT held by anything but nginx, another nginx site for DOMAIN or on PORT, or a
# config file of its name it didn't write. Site files that exist are never replaced. Running it
# again with the same arguments changes nothing. Prints notes, one line each.
set -eo pipefail
domain=$1 port=$2 site=$3 email=$4 cert=$5 key=$6
[ -n "$domain" ] && [ -n "$port" ] && [ -n "$site" ] || { echo "usage: site.sh DOMAIN PORT SITE_DIR EMAIL CERT KEY" >&2; exit 2; }
conf=/etc/nginx/conf.d/matswuuu-vpn-self-steal-$domain.conf
marker='# matswuuu-vpn self-steal site: written by `self-steal install`, which rewrites it'

die() {
  echo "$*" >&2
  exit 1
}

pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q "$@"
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q "$@"
  else
    die "install $* first: found no apt-get, dnf or yum"
  fi
}

command -v ss >/dev/null 2>&1 || die "ss (iproute2) is needed to see which ports are in use"

# Names of the programs listening on TCP port $1, one per line.
listeners() {
  ss -Hltnp "sport = :$1" 2>/dev/null | grep -o '(("[^"]*"' | cut -d'"' -f2 | sort -u
}

# Fail when something other than the programs $2.. listens on TCP port $1.
only_listen() {
  local port=$1 others
  shift
  others=$(listeners "$port" | grep -vxF -e "$1" ${2:+-e "$2"} | tr '\n' ' ' || true)
  [ -z "$others" ] || die "port $port is in use by ${others% }; free it or choose another"
}

# Escaped for a grep -E pattern; the domain is only letters, digits, '-' and '.'.
domain_re=${domain//./\\.}

# Nothing but the proxy may own port 443: clients and visitors reach the site through it.
only_listen 443 xray sing-box
only_listen "$port" nginx

if [ -e "$conf" ] && ! grep -qxF "$marker" "$conf"; then
  die "$conf exists and was not written by matswuuu-vpn; remove it or pick another domain"
fi

if [ -n "$cert" ]; then
  [ -r "$cert" ] || die "certificate $cert is not readable"
  [ -r "$key" ] || die "key $key is not readable"
  if command -v openssl >/dev/null 2>&1; then
    openssl x509 -in "$cert" -noout -checkhost "$domain" 2>/dev/null | grep -q 'does match' ||
      die "certificate $cert is not valid for $domain"
    openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 || die "certificate $cert has expired"
  fi
  acme=
else
  acme=1
  cert=/etc/letsencrypt/live/$domain/fullchain.pem
  key=/etc/letsencrypt/live/$domain/privkey.pem
fi

# Port 80: the ACME challenge, and a redirect for everyone else. nginx needs it either way (the
# distributions' default site listens there too).
only_listen 80 nginx

command -v nginx >/dev/null 2>&1 || pkg_install nginx
command -v nginx >/dev/null 2>&1 || die "nginx did not install"

# Another nginx site for this domain or on this port, in any file but ours.
other_sites=$(
  grep -rlsE -e "server_name[^;]*[[:space:]]$domain_re([[:space:];]|$)" -e "listen[[:space:]]+([^;]*:)?$port([[:space:];]|$)" \
    /etc/nginx/nginx.conf /etc/nginx/conf.d /etc/nginx/sites-enabled 2>/dev/null | grep -vxF "$conf" | tr '\n' ' ' || true
)
[ -z "$other_sites" ] || die "nginx already has a site for $domain or on port $port (${other_sites% }); remove it or pick another domain/port"

if [ ! -d "$site" ]; then
  mkdir -p "$site"
  chmod 755 "$site"
fi
if [ -z "$(ls -A "$site" 2>/dev/null)" ]; then
  cat >"$site/index.html" <<EOF
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$domain</title>
<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;line-height:1.6;color:#222}</style>
</head>
<body>
<h1>$domain</h1>
<p>Welcome. This site is being set up; check back soon.</p>
</body>
</html>
EOF
  echo "site: wrote a placeholder page to $site/index.html; put your own content there"
else
  echo "site: serving the existing files in $site"
fi

# `http2 on` since nginx 1.25.1; `listen ... http2` before (deprecated after).
version=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9][0-9.]*\).*|\1|p')
if [ -n "$version" ] && printf '%s\n%s\n' 1.25.1 "$version" | sort -V -C; then
  listen_h2= h2_line='    http2 on;'
else
  listen_h2=' http2' h2_line=
fi
v6=
[ -e /proc/net/if_inet6 ] && v6=1

http_block() {
  cat <<EOF
server {
    listen 80;
${v6:+    listen [::]:80;
}    server_name $domain;
    location ^~ /.well-known/acme-challenge/ {
        root $site;
        default_type text/plain;
    }
    location / {
        return 301 https://$domain\$request_uri;
    }
}
EOF
}

https_block() {
  cat <<EOF
server {
    listen 127.0.0.1:$port ssl$listen_h2;
${h2_line:+$h2_line
}    server_name $domain;
    ssl_certificate $cert;
    ssl_certificate_key $key;
    ssl_protocols TLSv1.2 TLSv1.3;
    root $site;
    index index.html index.htm;
    location / {
        try_files \$uri \$uri/ =404;
    }
}
EOF
}

# Put `$1` in place as our config if `nginx -t` takes it, then (re)load nginx; otherwise put
# back what was there.
install_conf() {
  local backup=
  if [ -e "$conf" ]; then
    backup=$(mktemp)
    cp -p "$conf" "$backup"
  fi
  printf '%s\n%s\n' "$marker" "$1" >"$conf"
  if ! out=$(nginx -t 2>&1); then
    if [ -n "$backup" ]; then mv "$backup" "$conf"; else rm -f "$conf"; fi
    die "nginx rejected the site config: $out"
  fi
  [ -z "$backup" ] || rm -f "$backup"
  systemctl enable nginx >/dev/null 2>&1 || true
  if systemctl is-active --quiet nginx; then
    systemctl reload nginx
  else
    systemctl start nginx
  fi
}

if [ -n "$acme" ] && [ ! -s "$cert" ]; then
  # First only port 80, which certbot needs to prove the domain is this server's.
  install_conf "$(http_block)"
fi

if [ -n "$acme" ]; then
  command -v certbot >/dev/null 2>&1 || pkg_install certbot ||
    die "certbot is not available (on RHEL-likes it is in EPEL); install it or pass a certificate and key"
  contact=(--register-unsafely-without-email)
  [ -z "$email" ] || contact=(--email "$email")
  out=$(certbot certonly --webroot -w "$site" -d "$domain" --non-interactive --agree-tos \
    "${contact[@]}" --keep-until-expiring --deploy-hook 'systemctl reload nginx' 2>&1) ||
    die "certbot could not get a certificate for $domain (is port 80 open to the internet and does $domain point here?): $out"
  [ -s "$cert" ] || die "certbot finished but $cert is missing"
  echo "certificate: $cert from Let's Encrypt"
  if systemctl list-timers --all 2>/dev/null | grep -q certbot || [ -e /etc/cron.d/certbot ]; then
    echo "renewal: certbot renews it on its own timer and reloads nginx"
  else
    echo "renewal: found no certbot timer or cron job; run \`certbot renew\` regularly"
  fi
else
  echo "certificate: $cert (renew it yourself, then reload nginx)"
fi

install_conf "$(http_block)
$(https_block)"
echo "nginx: https://$domain on 127.0.0.1:$port ($conf)"
