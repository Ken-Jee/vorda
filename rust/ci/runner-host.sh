#!/usr/bin/env bash
# Manage the self-hosted Actions runner on its host.
# Run as the runner's user, without sudo. Needs systemd --user and an authenticated gh.
set -euo pipefail
usage() {
  echo 'usage: runner-host.sh install SCRATCH | status | start | stop | disable | remove [SCRATCH] | use-hosted' >&2
  exit 2
}
here=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
unit=actions-runner-vorda
runner_dir=$HOME/actions-runner-vorda
unit_path=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/$unit.service
template=$here/runner/$unit.service
# The repository the runner serves: the one this checkout belongs to, unless overridden.
repo() {
  if [[ -n ${VORDA_RUNNER_REPO:-} ]]; then
    echo "$VORDA_RUNNER_REPO"
  else
    (cd "$here" && gh repo view --json nameWithOwner --jq .nameWithOwner)
  fi
}
# Repository variables the workflows read to pick self-hosted runners and build parallelism.
runner_vars=(VORDA_LINUX_RUNNER VORDA_LIGHT_RUNNER VORDA_CARGO_BUILD_JOBS)

case ${1:-} in
install)
  [[ $# -eq 2 && $2 == /* ]] || usage
  scratch=${2%/}
  [[ -x $runner_dir/bin/runsvc.sh ]] || {
    echo "runner-host: unpack actions/runner into $runner_dir and run config.sh first" >&2
    exit 1
  }
  mkdir -p "$(dirname "$unit_path")" "$scratch/$unit/home" "$scratch/$unit/target"
  sed "s|@SCRATCH@|$scratch|g" "$template" > "$unit_path"
  # The runner reads PATH for jobs from .path, not from the unit.
  sed -n 's/^Environment=PATH=//p' "$unit_path" > "$runner_dir/.path"
  # The runner passes .env to every job; the linux job uses this as a persistent CARGO_TARGET_DIR.
  touch "$runner_dir/.env"
  sed -i '/^VORDA_RUNNER_TARGET_DIR=/d' "$runner_dir/.env"
  echo "VORDA_RUNNER_TARGET_DIR=$scratch/$unit/target" >> "$runner_dir/.env"
  systemctl --user daemon-reload
  systemctl --user enable --now "$unit"
  # Lingering starts the service at boot without a login session.
  loginctl enable-linger "$USER"
  ;;
status)
  [[ $# -eq 1 ]] || usage
  systemctl --user status "$unit" --no-pager || true
  gh api "repos/$(repo)/actions/runners" --jq '.runners[] | [.name, .status] | @tsv'
  ;;
start | stop)
  [[ $# -eq 1 ]] || usage
  systemctl --user "$1" "$unit"
  ;;
disable)
  [[ $# -eq 1 ]] || usage
  systemctl --user disable --now "$unit"
  ;;
remove)
  [[ $# -le 2 ]] || usage
  systemctl --user disable --now "$unit" || true
  # The token goes straight to config.sh and is never printed.
  token=$(gh api -X POST "repos/$(repo)/actions/runners/remove-token" --jq .token)
  (cd "$runner_dir" && ./config.sh remove --token "$token")
  paths=("$unit_path" "$runner_dir")
  [[ $# -eq 2 ]] && paths+=("${2%/}/$unit")
  if command -v gio > /dev/null; then
    gio trash "${paths[@]}"
  else
    printf 'runner-host: move to the trash: %s\n' "${paths[@]}"
  fi
  systemctl --user daemon-reload
  ;;
use-hosted)
  # Deleting the variables makes every workflow fall back to its GitHub-hosted label and 2 build jobs.
  [[ $# -eq 1 ]] || usage
  slug=$(repo)
  # GitHub answers 404 both for an absent variable and for a repository the caller cannot see, so
  # a 404 never counts as reset. The variables are listed first (that must succeed), only listed
  # ones are deleted, and any failed request fails the command.
  if ! set_vars=$(gh api --paginate "repos/$slug/actions/variables" --jq '.variables[].name' 2>&1); then
    printf 'runner-host: could not list the repository variables of %s: %s\n' "$slug" "$set_vars" >&2
    echo "runner-host: use-hosted failed; workflows may still use the self-hosted runner" >&2
    exit 1
  fi
  failed=0
  for var in "${runner_vars[@]}"; do
    if ! grep -qxF "$var" <<< "$set_vars"; then
      echo "runner-host: $var was not set" >&2
    elif ! err=$(gh variable delete "$var" --repo "$slug" 2>&1 > /dev/null); then
      printf 'runner-host: could not delete %s: %s\n' "$var" "$err" >&2
      failed=1
    fi
  done
  if [[ $failed -ne 0 ]]; then
    echo "runner-host: use-hosted failed; workflows may still use the self-hosted runner" >&2
    exit 1
  fi
  echo "runner-host: none of ${runner_vars[*]} is set on $slug; workflows use GitHub-hosted runners" >&2
  ;;
*) usage ;;
esac
