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
    arbitre

[positional-arguments]
release component *args:
    @case "$1" in all|rust|python) ;; *) echo "usage: just release <all|rust|python> [curtains arguments]" >&2; exit 2 ;; esac
    @component="$1"; shift; if [ "$component" = all ]; then exec "{{just_executable()}}" --justfile "{{justfile()}}" release-all "$@"; fi; LEFTHOOK=0 curtains --config "$component/scripts/release.json" "$@"

[private]
[positional-arguments]
release-all *args:
    #!/usr/bin/env bash
    case "$*" in "" | --dry-run) ;; *) echo "usage: just release all [--dry-run]" >&2; exit 2 ;; esac
    release() { "{{just_executable()}}" --justfile "{{justfile()}}" release "$@"; }
    names() { if [ "$#" -gt 0 ]; then echo "$*"; else echo none; fi; }
    ready=()
    for component in rust python; do
        status=0
        preview=$(release "$component" --dry-run 2>&1) || status=$?
        if [ "$status" -eq 3 ]; then
            echo "$component: nothing to release"
        elif [ "$status" -ne 0 ]; then
            printf '%s\n' "$preview" >&2
            echo "$component: preview failed; nothing was released" >&2
            exit "$status"
        elif printf '%s\n' "$preview" | grep -q "no automatic bump"; then
            echo "$component: maintenance changes only; release it with: just release $component VERSION"
        else
            printf '%s\n' "$preview" | sed '/^Dry run:/d'
            ready+=("$component")
        fi
    done
    echo
    if [ "${#ready[@]}" -eq 0 ]; then
        echo "Nothing to release."
        exit 0
    fi
    if [ "${1:-}" = --dry-run ]; then
        echo "Dry run: would release ${ready[*]}."
        exit 0
    fi
    read -r -p "Release ${ready[*]}? [y/N] " answer < /dev/tty || answer=
    case "$answer" in y | Y | yes) ;; *) echo "Cancelled; nothing was released."; exit 130 ;; esac
    for index in "${!ready[@]}"; do
        component=${ready[$index]}
        echo "== Releasing $component"
        if ! release "$component" --yes; then
            echo "Released: $(names "${ready[@]:0:index}"). Failed: $component. Not started: $(names "${ready[@]:index+1}")." >&2
            exit 1
        fi
    done
    echo "Released ${ready[*]}."
