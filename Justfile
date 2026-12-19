default: check

check:
    just -f rust/Justfile check
    just -f python/Justfile check

format:
    just -f rust/Justfile format
    just -f python/Justfile format

lint:
    just -f rust/Justfile lint
    just -f python/Justfile lint

test:
    just -f rust/Justfile test
    just -f python/Justfile test

check-package:
    just -f rust/Justfile check-package
    just -f python/Justfile check-package

check-secrets:
    just -f rust/Justfile check-secrets

check-workflow:
    actionlint

[positional-arguments]
release component *args:
    @case "$1" in rust|python) ;; *) echo "usage: just release <rust|python> [curtains arguments]" >&2; exit 2 ;; esac
    @component="$1"; shift; LEFTHOOK=0 curtains --config "$component/scripts/release.json" "$@"
