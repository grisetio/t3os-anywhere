default: check

format:
  alejandra --quiet .
  ruff format --quiet .
  @find . -path './.git' -prune -o -path './.direnv' -prune -o -path './.work' -prune -o -name '*.sh' -type f -exec shfmt -w -i 2 -ci {} +

format-check:
  alejandra --check --quiet .
  ruff format --check --quiet .
  @find . -path './.git' -prune -o -path './.direnv' -prune -o -path './.work' -prune -o -name '*.sh' -type f -exec shfmt -d -i 2 -ci {} +

lint: format-check
  ruff check .
  actionlint
  @find . -path './.git' -prune -o -path './.direnv' -prune -o -path './.work' -prune -o -name '*.sh' -type f -exec shellcheck {} +
  python3 scripts/check-comments.py
  python3 scripts/check-docs.py

test *args:
  python3 tests/run.py {{args}}

check *args: lint (test args)
