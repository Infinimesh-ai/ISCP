#!/usr/bin/env bash

set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "${script_dir}/common.sh"

cd "${ISCP_REPO_ROOT}"

patterns=(
    'BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY'
    "refresh[_-]?credential[\"']?[[:space:]]*[:=][[:space:]]*[\"'][^\"']{8,}"
    "access[_-]?token[\"']?[[:space:]]*[:=][[:space:]]*[\"'][^\"']{8,}"
    "session[_-]?key[\"']?[[:space:]]*[:=][[:space:]]*[\"'][^\"']{8,}"
)

# Deliberate public test vectors whose shape matches a credential pattern.
# Each entry is one file and one exact line (surrounding whitespace ignored),
# written as '<path>|<line>'. Any other matching line in that file, including
# the same field with a different value, still fails the scan.
allowed_vectors=(
    # Frozen duplex conformance vector: the authenticate and reauthenticate
    # frames carry the literal input of the published access_token_sha256.
    './conformance/fixtures/relay.duplex.v1.vectors.json|"access_token": "test-token",'
)

is_allowed_vector() {
    local file="$1"
    local line="$2"
    local entry
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    for entry in "${allowed_vectors[@]}"; do
        if [[ "${entry}" == "${file}|${line}" ]]; then
            return 0
        fi
    done
    return 1
}

has_unallowed_match() {
    local file="$1"
    local pattern="$2"
    local line
    while IFS= read -r line; do
        if ! is_allowed_vector "${file}" "${line}"; then
            return 0
        fi
    done < <(grep -E -- "${pattern}" "${file}" 2>/dev/null || true)
    return 1
}

hits=0
while IFS= read -r -d '' file; do
    for pattern in "${patterns[@]}"; do
        if grep -Iq . "${file}" 2>/dev/null && grep -Eq "${pattern}" "${file}" 2>/dev/null &&
            has_unallowed_match "${file}" "${pattern}"; then
            printf '%s: %s\n' "${ISCP_REPO_ROOT}/${file#./}" "${pattern}" >&2
            hits=1
        fi
    done
done < <(
    find . -type f \
        ! -path './.git/*' \
        ! -path './go.sum' \
        ! -path './conformance/report.json' \
        ! -path './scripts/secret-scan.ps1' \
        ! -path './scripts/secret-scan.sh' \
        ! -path './pkg/iscp/logging/redact.go' \
        -print0
)

if [[ "${hits}" -ne 0 ]]; then
    printf 'secret scan failed\n' >&2
    exit 1
fi

printf 'secret scan passed\n'
