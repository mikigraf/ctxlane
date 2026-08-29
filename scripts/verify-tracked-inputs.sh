#!/usr/bin/env bash
set -euo pipefail

require_tracked() {
  local source
  while IFS= read -r -d '' source; do
    git ls-files --error-unmatch -- "$source" > /dev/null
  done
}

# Cargo packages only source inputs tracked by Git. Keep every Rust module,
# SQL migration, schema/example fixture, and documentation input in that set.
find src tests -type f -name '*.rs' -print0 | require_tracked
find src -type f -name '*.sql' -print0 | require_tracked
find schemas -type f ! -name '.DS_Store' -print0 | require_tracked
find tests -type f ! -name '.DS_Store' -print0 | require_tracked
find docs -type f ! -name '.DS_Store' -print0 | require_tracked
find .github -type f -print0 | require_tracked
find . -maxdepth 1 -type f -name '*.md' -print0 | require_tracked
