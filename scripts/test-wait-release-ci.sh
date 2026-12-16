#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export GITHUB_REPOSITORY=fixture/repo GITHUB_SHA=fixture-sha
export ZORVA_CI_WAIT_ATTEMPTS=2 ZORVA_CI_WAIT_SECONDS=0
export FAKE_HEAD=fixture-sha FAKE_RESULT=completed:success
gh() {
    case "$*" in
        *git/ref/heads/main*) printf '%s\n' "$FAKE_HEAD" ;;
        *actions/workflows/ci.yml/runs*)
            [[ " $* " == *" head_sha=$GITHUB_SHA "* && " $* " == *" event=push "* ]] || return 1
            [[ $FAKE_RESULT != api-error ]] || return 1
            printf '%s\n' "$FAKE_RESULT"
            ;;
        *) return 1 ;;
    esac
}
export -f gh

bash scripts/wait-release-ci.sh >/dev/null
for result in completed:failure completed:cancelled missing in_progress: api-error; do
    if FAKE_RESULT=$result bash scripts/wait-release-ci.sh >/dev/null 2>&1; then
        printf 'CI gate accepted %s\n' "$result" >&2
        exit 1
    fi
done
if FAKE_HEAD=other-sha bash scripts/wait-release-ci.sh >/dev/null 2>&1; then
    printf 'CI gate accepted a stale commit\n' >&2
    exit 1
fi
printf 'Release CI gate checks passed.\n'
