#!/usr/bin/env bash
set -euo pipefail

# Stub only the external commands. Exercise the actual polling and jq filters.
export GITHUB_SHA=abc DEFAULT_BRANCH=main GITHUB_REPOSITORY=owner/repo
git() { [[ $1 == merge-base && $2 == --is-ancestor && $3 == abc && $4 == refs/remotes/origin/main ]]; }
sleep() { :; }
gh() {
  local result=success id=42
  if [[ $2 == */runs/42/jobs\?per_page=100 ]]; then
    if [[ $scenario == reduced ]]; then result=skipped; fi
    jq -n --arg result "$result" '{jobs:[{name:"macOS (Apple Silicon)",conclusion:$result}]}'
    return
  fi
  if [[ $2 == */codeql.yml/runs ]]; then
    id=43
    if [[ $scenario != reduced ]]; then result=$scenario; fi
  elif [[ $2 != */ci.yml/runs ]]; then
    return 1
  fi
  local event=push branch=main sha=abc status=completed
  case $result in
    api-error) return 1 ;;
    wrong-event) event=pull_request; result=success ;;
    wrong-branch) branch=other; result=success ;;
    wrong-sha) sha=other; result=success ;;
    delayed)
      result=success
      # The polling loop defines attempt in the calling shell.
      # shellcheck disable=SC2154
      if ((attempt == 1)); then echo '{"workflow_runs":[]}'; return; fi
      if ((attempt == 2)); then status=in_progress; fi ;;
  esac
  jq -n --argjson id "$id" --arg event "$event" --arg branch "$branch" --arg sha "$sha" \
    --arg status "$status" --arg result "$result" '
    {id: $id, event: $event, head_branch: $branch, head_sha: $sha, run_number: 2,
     status: $status, conclusion: $result}
    | if $result == "failure" then [., (. + {run_number: 1, conclusion: "success"})]
      else [.] end
    | {workflow_runs: .}'
}
export -f git sleep gh
export scenario
for scenario in success delayed; do
  ./scripts/check-release-ci.sh
done
for scenario in reduced failure cancelled wrong-event wrong-branch wrong-sha api-error; do
  if ./scripts/check-release-ci.sh >/dev/null; then
    echo "Expected release checks to reject $scenario" >&2
    exit 1
  fi
done
