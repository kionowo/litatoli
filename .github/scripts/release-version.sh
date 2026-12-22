#!/usr/bin/env bash
# Pure preflight: no publication or network requests. Shared with the regression tests.
set -euo pipefail
manifest=${1:-Cargo.toml}
version=$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$manifest")
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  echo "expected exactly one package version in $manifest" >&2
  exit 1
fi
if [[ "${GITHUB_REF:-}" == refs/tags/* && "${GITHUB_REF}" != "refs/tags/v$version" ]]; then
  echo "tag ${GITHUB_REF} does not match manifest version $version" >&2
  exit 1
fi
echo "version=$version" >> "${GITHUB_ENV:?GITHUB_ENV must name the step output file}"
