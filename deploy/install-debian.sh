#!/usr/bin/env bash
# Stage a versioned shim release on the Debian guest.
set -euo pipefail

if (( EUID != 0 )); then
    echo "Run inside the Debian guest as root." >&2
    exit 1
fi
source /etc/os-release
if [[ "$ID" != debian ]]; then
    echo "This installer expects a Debian guest." >&2
    exit 1
fi

repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
prefix=/opt/verisure-shim
unit=/etc/systemd/system/verisure-shim.service
journal=/etc/systemd/journald@verisure-shim.conf.d/10-retention.conf
account=verisure-shim
exec 9>/run/lock/verisure-shim-install.lock
flock -x 9
release_version=$(cd "$repo" && python3 -c 'from shim import __version__; print(__version__)')
release_digest=$(cd "$repo" && sha256sum shim/*.py requirements.txt deploy/build-requirements.txt |
    sha256sum | cut -c1-16)
release="$prefix/releases/$release_version-$release_digest"

apt-get update
apt-get install --no-install-recommends -y ca-certificates python3-venv
if ! id "$account" >/dev/null 2>&1; then
    useradd --system --user-group --home-dir /var/lib/verisure-shim         --shell /usr/sbin/nologin "$account"
fi

install -d -m 0755 "$prefix/releases"
install -d -m 0750 -o root -g "$account" /etc/verisure-shim
install -d -m 0700 -o "$account" -g "$account" /var/lib/verisure-shim
if [[ ! -e /etc/verisure-shim/config.toml ]]; then
    install -m 0600 -o "$account" -g "$account" "$repo/deploy/config.example.toml"         /etc/verisure-shim/config.toml
fi

if [[ ! -e "$release/.ready" ]]; then
    mkdir -p -- "$release/shim"
    install -m 0644 "$repo"/shim/*.py "$release/shim"
    python3 -m venv "$release/.venv"
    "$release/.venv/bin/python" -m pip install --no-cache-dir --require-hashes         --only-binary=:all: -r "$repo/deploy/build-requirements.txt"
    "$release/.venv/bin/python" -m pip install --no-cache-dir --require-hashes         --no-build-isolation -r "$repo/requirements.txt"
    "$release/.venv/bin/python" -m pip check
    (cd "$release" && "$release/.venv/bin/python" -m shim --help >/dev/null)
    touch "$release/.ready"
fi

# An existing service stays on its current release until the operator explicitly
# requests activation and has prepared the forward-compatible session.
if systemctl is-active --quiet verisure-shim && [[ ${1:-} != --activate ]]; then
    printf 'Staged %s. Run with --activate after preparing its session.\n' "$release"
    exit 0
fi

active=false
if systemctl is-active --quiet verisure-shim; then
    active=true
    (cd "$release" && runuser -u "$account" -- .venv/bin/python -m shim check-config)
fi
previous=$(readlink "$prefix/current" || true)
backup=$(mktemp -d "$prefix/.update.XXXXXXXX")
activation_started=false
restart_requested=false

link_release() {
    ln -sfn -- "$1" "$backup/current" &&
        mv -Tf -- "$backup/current" "$prefix/current"
}

restore_file() {
    if [[ -f "$1" ]]; then
        cp -p -- "$1" "$2"
    else
        rm -f -- "$2"
    fi
}

restore_activation() {
    local failed=0
    if [[ -n "$previous" ]]; then
        link_release "$previous" || failed=1
    else
        rm -f -- "$prefix/current" || failed=1
    fi
    restore_file "$backup/unit" "$unit" || failed=1
    restore_file "$backup/journal" "$journal" || failed=1
    systemctl daemon-reload || failed=1
    if $restart_requested; then
        systemctl restart verisure-shim || failed=1
    fi
    return "$failed"
}

cleanup_activation() {
    local status=$?
    if (( status != 0 )) && $activation_started; then
        if restore_activation; then
            echo "Activation failed. Restored the previous service configuration." >&2
        else
            echo "Rollback incomplete. Previous service files are in $backup." >&2
            return
        fi
    fi
    rm -rf -- "$backup"
}

trap cleanup_activation EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ -f "$unit" ]]; then cp -p -- "$unit" "$backup/unit"; fi
if [[ -f "$journal" ]]; then cp -p -- "$journal" "$backup/journal"; fi
activation_started=true
link_release "$release"
install -m 0644 "$repo/deploy/verisure-shim.service" "$unit"
install -D -m 0644 "$repo/deploy/journald-verisure-shim.conf" "$journal"
systemctl daemon-reload
if $active; then
    restart_requested=true
    systemctl restart verisure-shim
    for attempt in 1 2 3 4 5; do
        if (cd "$release" && runuser -u "$account" -- .venv/bin/python -m shim health); then
            printf 'Active: %s\n' "$release"
            exit 0
        fi
        sleep 2
    done
    echo "New release failed its listener check." >&2
    exit 1
fi
printf 'Installed %s. Configure TLS, enroll Verisure, then enable the service.\n' "$release"
