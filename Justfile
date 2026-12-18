default: check

check:
    just -f rust/Justfile check

format:
    just -f rust/Justfile format

lint:
    just -f rust/Justfile lint

test:
    just -f rust/Justfile test

check-package:
    just -f rust/Justfile check-package

check-secrets:
    just -f rust/Justfile check-secrets

check-workflow:
    actionlint

[positional-arguments]
release *args:
    @LEFTHOOK=0 curtains --config rust/scripts/release.json "$@"
