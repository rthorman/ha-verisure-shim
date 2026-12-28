#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
revision=${1:-production}
case "$revision" in
    production|early) ;;
    *) printf 'Usage: %s [production|early]\n' "$0" >&2; exit 2 ;;
esac
shift "$(( $# > 0 ? 1 : 0 ))"

idf.py -C "$root" -B "$root/build-$revision" \
    -D "IDF_TARGET=esp32p4" \
    -D "SDKCONFIG=$root/sdkconfig.generated.$revision" \
    -D "SDKCONFIG_DEFAULTS=$root/sdkconfig.defaults;$root/sdkconfig.$revision" \
    "$@" build
