#!/bin/sh
# Installs the RMMZit server on an existing Linux server: PostgreSQL,
# the newest signed RMMZit release, a database with a random password
# and the configuration. Run as root on Debian 12+, Ubuntu 22.04+,
# AlmaLinux / Rocky Linux 9+:
#
#   curl -fsSL https://github.com/Max-Zit/rmmzit/releases/latest/download/install.sh | sudo sh
#
# Options (sh -s -- OPTIONS when piped):
#   --version X        install release X instead of the newest one
#   --db URL           use an existing PostgreSQL database (postgres://…)
#                      instead of installing PostgreSQL locally
#   --no-auto-updates  do not switch on automatic security updates of the OS
#   --source URL       release location (default: the official GitHub releases)
#
# Running it again on an installed server updates RMMZit and keeps the
# configuration and the data.
set -eu

SOURCE=https://github.com/Max-Zit/rmmzit/releases
VERSION=""
DB_URL=""
AUTO_UPDATES=1
# Release signing keys (base64 Ed25519), as in internal/update.TrustedKeys.
KEYS="PN4k0FwwUIjaVht58ouaDRmO6TzJPZiISY1TB47KmzI="

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION=${2:?}; shift 2 ;;
        --db) DB_URL=${2:?}; shift 2 ;;
        --no-auto-updates) AUTO_UPDATES=0; shift ;;
        --source) SOURCE=${2:?}; shift 2 ;;
        -h|--help) sed -n '2,19p' "$0" 2>/dev/null || true; exit 0 ;;
        *) die "unknown option $1" ;;
    esac
done

[ "$(id -u)" = 0 ] || die "run as root (sudo sh)"
[ "$(uname -m)" = x86_64 ] || die "the RMMZit server packages are built for x86_64 (amd64)"
[ -r /etc/os-release ] || die "unknown Linux distribution"
OS_IDS=$(. /etc/os-release; echo "${ID:-} ${ID_LIKE:-}")
OS_NAME=$(. /etc/os-release; echo "${PRETTY_NAME:-$ID}")
case " $OS_IDS " in
    *" debian "*|*" ubuntu "*) PM=apt; FORMAT=deb ;;
    *" rhel "*|*" fedora "*|*" centos "*|*" almalinux "*|*" rocky "*) PM=dnf; FORMAT=rpm ;;
    *) die "unsupported distribution $OS_NAME; use Debian, Ubuntu, AlmaLinux or Rocky Linux" ;;
esac

say "Installing required packages"
if [ $PM = apt ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    PKGS="curl openssl ca-certificates postgresql-client"
    [ -z "$DB_URL" ] && PKGS="$PKGS postgresql"
    [ $AUTO_UPDATES = 1 ] && PKGS="$PKGS unattended-upgrades"
    # shellcheck disable=SC2086
    apt-get install -y -q $PKGS
else
    PKGS="curl openssl ca-certificates postgresql"
    [ -z "$DB_URL" ] && PKGS="$PKGS postgresql-server"
    [ $AUTO_UPDATES = 1 ] && PKGS="$PKGS dnf-automatic"
    # shellcheck disable=SC2086
    dnf install -y -q $PKGS
fi
openssl version | grep -q '^OpenSSL [3-9]' || die "OpenSSL 3 or newer is needed to check the release signature"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
case "$SOURCE" in
    https://github.com/*) if [ -n "$VERSION" ]; then BASE="$SOURCE/download/v$VERSION"; else BASE="$SOURCE/latest/download"; fi ;;
    *) BASE="$SOURCE" ;;
esac

say "Downloading the release from $BASE"
curl -fsSL -o "$WORK/manifest.json" "$BASE/manifest.json" || die "no release found at $BASE"
curl -fsSL -o "$WORK/manifest.json.sig" "$BASE/manifest.json.sig" || die "the release has no signature"

# The Ed25519 signature, checked with each trusted key (SubjectPublicKeyInfo
# prefix for Ed25519 + the raw key, in base64).
base64 -d "$WORK/manifest.json.sig" > "$WORK/sig.bin" 2>/dev/null || die "invalid release signature"
OK=0
for k in $KEYS; do
    printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' "$k" > "$WORK/key.pem"
    if openssl pkeyutl -verify -pubin -inkey "$WORK/key.pem" -rawin -in "$WORK/manifest.json" -sigfile "$WORK/sig.bin" >/dev/null 2>&1; then
        OK=1
        break
    fi
done
[ $OK = 1 ] || die "the release is not signed with an RMMZit release key"

# The server package of this distribution's format, with its checksum (the
# manifest has one "key": value per line).
# Read into variables without eval: each value is printed on its own line
# and only plain characters are accepted.
VALS=$(awk -v fmt="$FORMAT" '
    /^  "version":/ { ver = $2; gsub(/[",]/, "", ver) }
    /^    \{/ { name = kind = format = sum = "" }
    /"name":/ { name = $2; gsub(/[",]/, "", name) }
    /"kind":/ { kind = $2; gsub(/[",]/, "", kind) }
    /"format":/ { format = $2; gsub(/[",]/, "", format) }
    /"sha256":/ { sum = $2; gsub(/[",]/, "", sum) }
    /^    \}/ { if (kind == "server" && format == fmt) { pkg = name; pkgsum = sum } }
    END { printf "%s\n%s\n%s\n", ver, pkg, pkgsum }
' "$WORK/manifest.json")
REL_VERSION=$(printf '%s\n' "$VALS" | sed -n 1p)
PKG=$(printf '%s\n' "$VALS" | sed -n 2p)
PKG_SHA=$(printf '%s\n' "$VALS" | sed -n 3p)
case "$PKG" in *[!A-Za-z0-9._+-]*) die "the release lists a bad package name" ;; esac
case "$PKG_SHA" in *[!0-9a-f]*|"") die "the release lists a bad checksum" ;; esac
case "$REL_VERSION" in *[!0-9.]*|"") die "the release manifest has no valid version" ;; esac
case "$PKG" in ""|*/*|*..*) die "the release has no $FORMAT server package" ;; esac
say "RMMZit $REL_VERSION: $PKG"
curl -fsSL -o "$WORK/$PKG" "$BASE/$PKG" || die "download of $PKG failed"
echo "$PKG_SHA  $WORK/$PKG" | sha256sum -c - >/dev/null || die "the checksum of $PKG does not match the signed release"

FRESH=1
[ -f /etc/rmmzit/server.env ] && ! grep -q 'CHANGE_ME' /etc/rmmzit/server.env && FRESH=0

say "Installing RMMZit $REL_VERSION"
chmod 644 "$WORK/$PKG"
if [ $PM = apt ]; then
    apt-get install -y -q "$WORK/$PKG"
else
    dnf install -y -q "$WORK/$PKG"
fi

if [ $FRESH = 1 ]; then
    ENV=/etc/rmmzit/server.env
    if [ -z "$DB_URL" ]; then
        say "Setting up PostgreSQL"
        if [ $PM = dnf ] && [ ! -f /var/lib/pgsql/data/PG_VERSION ]; then
            postgresql-setup --initdb
            # Password sign-in over TCP (the default is ident).
            sed -i 's/^\(host[[:space:]].*127\.0\.0\.1\/32[[:space:]]*\)ident/\1scram-sha-256/; s/^\(host[[:space:]].*::1\/128[[:space:]]*\)ident/\1scram-sha-256/' /var/lib/pgsql/data/pg_hba.conf
        fi
        systemctl enable --now postgresql
        DB_PASS=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
        su postgres -s /bin/sh -c "cd /; psql -qc \"SET password_encryption = 'scram-sha-256'; CREATE USER rmmzit PASSWORD '$DB_PASS';\"" 2>/dev/null ||
            su postgres -s /bin/sh -c "cd /; psql -qc \"SET password_encryption = 'scram-sha-256'; ALTER USER rmmzit PASSWORD '$DB_PASS';\""
        su postgres -s /bin/sh -c "cd /; createdb -O rmmzit rmmzit" 2>/dev/null || true
        DB_URL="postgres://rmmzit:$DB_PASS@127.0.0.1:5432/rmmzit?sslmode=disable"
    fi
    tmp=$(mktemp)
    grep -v '^RMMZIT_DB=' "$ENV" > "$tmp" || true
    { cat "$tmp"; echo "RMMZIT_DB=$DB_URL"; } > "$ENV"
    rm -f "$tmp"
    chown root:rmmzit "$ENV"
    chmod 640 "$ENV"
fi

if [ $AUTO_UPDATES = 1 ]; then
    if [ $PM = apt ]; then
        printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
    else
        sed -i 's/^upgrade_type.*/upgrade_type = security/; s/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf 2>/dev/null || true
        systemctl enable --now dnf-automatic.timer >/dev/null 2>&1 || true
    fi
fi

# The console (8443) and the agent endpoint (8444).
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --permanent --add-port=8443/tcp --add-port=8444/tcp && firewall-cmd -q --reload
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    ufw allow 8443/tcp >/dev/null && ufw allow 8444/tcp >/dev/null
fi

# start_errors prints the console's last error lines since its restart
# (nothing when journalctl is missing, e.g. in a container).
start_errors() {
    command -v journalctl >/dev/null 2>&1 || return 0
    J=$(timeout 15 journalctl -u rmmzit-server --since "@$1" --no-pager -q -o cat -n 500 2>/dev/null) || return 0
    L=$(printf '%s\n' "$J" | grep -E '^error:|^(time=[^ ]+ )?level=ERROR( |$)' | uniq | tail -n 3) || true
    [ -n "$L" ] || L=$(printf '%s\n' "$J" | tail -n 5)
    [ -n "$L" ] || return 0
    echo "The console's last messages:" >&2
    printf '%s\n' "$L" | cut -c 1-300 | sed 's/^/    /' >&2
}

systemctl enable rmmzit-server >/dev/null 2>&1 || true
STARTED=$(date +%s)
systemctl restart rmmzit-server
for i in $(seq 60); do
    curl -fsk -o /dev/null https://127.0.0.1:8443/login && break
    sleep 1
done
if ! curl -fsk -o /dev/null https://127.0.0.1:8443/login; then
    start_errors "$STARTED"
    die "the console did not start; see: journalctl -u rmmzit-server"
fi

IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") print $(i + 1)}')
echo
say "RMMZit $REL_VERSION is running"
echo "  Web console:  https://${IP:-<this server>}:8443"
if [ -f /var/lib/rmmzit/setup-token.txt ]; then
    echo "  Setup token:  $(runuser -u rmmzit -- head -c 200 /var/lib/rmmzit/setup-token.txt)"
    echo "  Open the console, enter the setup token and create the first administrator."
fi
echo "  The browser warns about the certificate once; see Settings -> Certificate for a trusted one."
