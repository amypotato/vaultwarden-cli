#!/usr/bin/env bash
set -euo pipefail

if ! git merge-base --is-ancestor "$GITHUB_SHA" "refs/remotes/origin/$DEFAULT_BRANCH"; then
  echo "::error::Release commit must be on $DEFAULT_BRANCH"
  exit 1
fi

# A branch and tag pushed together can register their workflows in either order.
for ((attempt = 1; attempt <= 90; attempt++)); do
  ready=true
  for workflow in ci.yml codeql.yml; do
    result=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs" \
      --method GET -f event=push -f "branch=$DEFAULT_BRANCH" -f "head_sha=$GITHUB_SHA" |
      jq -er --arg branch "$DEFAULT_BRANCH" --arg sha "$GITHUB_SHA" '
        .workflow_runs
        | map(select(.event == "push" and .head_branch == $branch and .head_sha == $sha))
        | max_by(.run_number)
        | if . == null then "missing"
          elif .status != "completed" then "pending"
          elif .conclusion == "success" then "success:\(.id)"
          else .conclusion end')
    echo "$workflow ($GITHUB_SHA): $result"
    case "$result" in
      success:*)
        if [[ $workflow == ci.yml ]]; then
          ci_run=${result#success:}
        fi ;;
      pending) ready=false ;;
      missing)
        if ((attempt >= 5)); then
          echo "::error::No $workflow push run found on $DEFAULT_BRANCH for $GITHUB_SHA"
          exit 1
        fi
        ready=false ;;
      *) echo "::error::$workflow did not pass on $DEFAULT_BRANCH ($result)"; exit 1 ;;
    esac
  done
  if [[ $ready == true ]]; then
    # Documentation and pin-only runs can pass without running the build suite.
    if ! gh api "repos/$GITHUB_REPOSITORY/actions/runs/$ci_run/jobs?per_page=100" |
      jq -e 'any(.jobs[]; .name == "macOS (Apple Silicon)" and .conclusion == "success")' >/dev/null; then
      echo "::error::Release requires full CI including macOS tests and Swift CodeQL"
      exit 1
    fi
    exit 0
  fi
  sleep 30
done
echo "::error::Timed out waiting for checks on $GITHUB_SHA"
exit 1
