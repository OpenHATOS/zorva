#!/usr/bin/env bash
set -euo pipefail

: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
: "${GITHUB_SHA:?GITHUB_SHA is required}"
attempts=${ZORVA_CI_WAIT_ATTEMPTS:-120}
interval=${ZORVA_CI_WAIT_SECONDS:-15}
[[ $attempts =~ ^[1-9][0-9]*$ && $interval =~ ^[0-9]+$ ]] || {
    printf 'Invalid CI wait configuration\n' >&2
    exit 1
}

for ((attempt = 1; attempt <= attempts; attempt++)); do
    head=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq '.object.sha')
    if [[ $head != "$GITHUB_SHA" ]]; then
        printf 'The selected commit is no longer main; skip publication.\n' >&2
        exit 1
    fi
    result=$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs" \
        -f head_sha="$GITHUB_SHA" -f event=push -F per_page=100 \
        --jq '.workflow_runs | max_by(.id) | if . == null then "missing" else (.status + ":" + (.conclusion // "")) end')
    case "$result" in
        completed:success)
            printf 'CI passed for the selected main commit.\n'
            exit 0
            ;;
        completed:*)
            printf 'CI did not pass for the selected commit (%s).\n' "$result" >&2
            exit 1
            ;;
        *)
            printf 'Waiting for CI (%s), attempt %s of %s.\n' "$result" "$attempt" "$attempts"
            if (( attempt < attempts )); then sleep "$interval"; fi
            ;;
    esac
done
printf 'Timed out waiting for CI; publication is disabled for this run.\n' >&2
exit 1
