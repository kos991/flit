#!/bin/sh
set -eu
case "$1" in
    status) echo '{"management":{"connected":false}}' ;;
    version) echo mock ;;
    up)
        test "$(id -u)" = 0
        test "$NB_SETUP_KEY" = synthetic-only
        case "$*" in *synthetic-only*) exit 44;; esac
        test "$*" = 'up --management-url https://nb.example.test/ --disable-dns'
        touch /run/mock-connected ;;
    down) test -e /run/mock-connected; unlink /run/mock-connected ;;
    *) exit 3 ;;
esac
