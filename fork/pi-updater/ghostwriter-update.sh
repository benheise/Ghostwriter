#!/usr/bin/env bash
# Keep a Ghostwriter stack on a Raspberry Pi current with the benheise/Ghostwriter
# fork. Run by ghostwriter-update.timer; also safe to run by hand.
#
# The fork publishes no images, so each update builds the three images the fork
# changes (django, hasura, collab-server) from one pinned commit, and pulls the
# upstream postgres, redis and nginx images for the fork's VERSION, pinned by
# digest. The images are written to compose.override.yaml next to compose.yaml,
# so `docker compose` run by hand in the stack folder uses the same images.
#
# One update, in order:
#   1. Fetch the tracked branch (or newest matching tag) and pick its commit. It
#      is installed only once this machine has known it for
#      MIN_SOURCE_AGE_HOURS, counted from the delivered "new commit"
#      notification when NOTIFY_URL is set: a window to stop it (SKIP_SHA). A
#      commit that is not a descendant of the installed one is refused.
#   2. Check the running stack (step 6's checks). If it fails them now, the new
#      commit is not to blame, so nothing is changed.
#   3. Pull the upstream images (stopping if PostgreSQL's major version would
#      change), then build the three fork images while the old stack runs.
#   4. Stop the application services; save a database dump, a fingerprint of
#      every table's row count, and the media volume to backups/.
#   5. Switch compose.override.yaml to the new images and start the stack.
#   6. Every service must be up within WAIT_TIMEOUT_SECONDS (health checks
#      healthy, one-shot services exited 0) and stay up, with no restart, for
#      STABLE_SECONDS. Django must report no unapplied migrations and serve the
#      dashboard to a signed-in admin, the task queue must report a running
#      cluster, Hasura's metadata must be consistent, and the login page,
#      GraphQL and the collaboration server must answer through nginx.
#   7. Otherwise: save the containers' logs and the database as the failed
#      version left it, go back to the previous images, restore the database
#      from step 4's dump (checked against its fingerprint), start and check
#      again. The failed commit is skipped from then on.
# Each step that changes something is recorded first in .updater/state, so a
# run cut short (power loss, reboot, a timeout) is finished at the next boot
# (--resume, from ghostwriter-update-resume.service) or by the next run:
# a stack stopped for a backup is started again, a switch gets its checks, and
# a rollback is completed. A rollback that fails stops all further runs until
# a person has looked (.updater/ROLLBACK_FAILED says what to do).
#
# Settings, from the environment or from updater.env in the stack folder (the
# environment wins):
#   GW_REPO_URL            fork to build (default
#                          https://github.com/benheise/Ghostwriter.git)
#   GW_TRACK               branch:<name> (default branch:master) or
#                          tag:<glob>, the newest tag matching the glob by
#                          version order, e.g. tag:v*-benheise.*
#   MIN_SOURCE_AGE_HOURS   default 48; 0 installs a new commit at once
#   SKIP_SHA               commits never to install: full 40-character ids,
#                          several lines or space-separated. Failed commits
#                          are added to .updater/state automatically.
#   WAIT_TIMEOUT_SECONDS   default 1200 (a Pi's first start runs migrations)
#   STABLE_SECONDS         default 60: how long new containers must stay up
#   RUN_BUDGET_SECONDS     environment only, set by the unit to its
#                          TimeoutStartSec. A build that leaves too little of it
#                          to switch and roll back is kept, and the switch waits
#                          for the next run. Unset (hand runs): no limit.
#   MIN_FREE_GB            free space needed under Docker's root (default 8)
#   KEEP_BACKUPS           backups kept in backups/ (default 5)
#   BACKUP_MEDIA           1 (default) also saves the media volume; 0 skips it
#   BUILD_CACHE_PRUNE_HOURS  after an update, prune Docker build cache older
#                          than this (default 336, two weeks; 0 = never)
#   UPSTREAM_IMAGE_PREFIX  default ghcr.io/ghostmanager/ghostwriter_
#   COMPOSE_PROJECT        default: the stack folder's name (ghostwriter)
#   NOTIFY_URL             ntfy-style URL: new commits, updates, warnings and
#                          failures are POSTed there as plain text
#   HEALTHCHECK_URL        dead-man's switch such as healthchecks.io: pinged
#                          after a successful run, "<url>/fail" after a failure
#   GITHUB_TOKEN_FILE      only if the fork is private: a root-owned mode-600
#                          file with a read-only token
#   ALLOW_DOWNGRADE=1      environment only, for one run: install a commit that
#                          is not a descendant of the installed one
#   GW_STACK_DIR           default: the folder this script is in (install.sh
#                          puts it in the stack folder)
#   ROLLBACK_WITHOUT_BACKUP=1  environment only, with --retry-rollback: restore
#                          even though the current database could not be saved
#
# usage: ghostwriter-update.sh                  update when a commit is due
#        ghostwriter-update.sh --check          report and check; change nothing
#                                               (exit 0 ok, 1 problem, 3 busy)
#        ghostwriter-update.sh --rollback --yes go back to the previous images and
#                                               the dump taken before the current
#                                               ones were installed
#        ghostwriter-update.sh --retry-rollback finish a rollback that failed,
#                                               once its cause is fixed
#        ghostwriter-update.sh --mark-rolled-back  record a failed rollback that
#                                               was finished by hand (checks first)
#        ghostwriter-update.sh --resume         at boot: finish unfinished work and
#                                               check the stack; never updates
#        ghostwriter-update.sh --notify-failure send the update service's last
#                                               log lines to NOTIFY_URL
set -Eeuo pipefail
umask 077
export LC_ALL=C

SELF=$(readlink -f "$0")
DIR=$(realpath -m "${GW_STACK_DIR:-$(dirname "$SELF")}")
MODE=update
YES=0
for a in "$@"; do
  case "$a" in
    --check) MODE=check ;;
    --rollback) MODE=rollback ;;
    --retry-rollback) MODE=retry-rollback ;;
    --mark-rolled-back) MODE=mark-rolled-back ;;
    --resume) MODE=resume ;;
    --yes) YES=1 ;;
    --notify-failure) MODE=notify-failure ;;
    -h | --help) sed -n '2,/^set -/p' "$SELF" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $a (see --help)" >&2; exit 2 ;;
  esac
done

die() { echo "ghostwriter-update: $*" >&2; exit 1; }
# Seconds since boot. Deadlines use it, not bash's SECONDS, which follows the
# wall clock: at boot NTP can step the clock by hours in the middle of a wait.
mono() { local u; read -r u _ </proc/uptime; echo "${u%.*}"; }
RUN_START=$(mono)
[ -d "$DIR" ] || die "stack folder $DIR does not exist (set GW_STACK_DIR)"
cd "$DIR"
UPD="$DIR/.updater"
STATE="$UPD/state"
SRC="$UPD/src"
SETS="$UPD/sets"
LOCAL_REG=ghostwriter-fork.invalid   # never resolvable, so these images are never pulled

fileval() { # file key: last KEY=value line, surrounding quotes removed
  local v
  v=$( { sed -n "s/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}$2=//p" "$1" 2>/dev/null || true; } | tail -1)
  v=${v%$'\r'}
  case "$v" in
    \"*\") v=${v#\"}; v=${v%\"} ;;
    \'*\') v=${v#\'}; v=${v%\'} ;;
  esac
  printf '%s' "$v"
}
setting() { # name default
  local v=${!1:-}
  [ -n "$v" ] || v=$(fileval "$DIR/updater.env" "$1")
  printf '%s' "${v:-$2}"
}

# ---- alerts first, so that every later failure can be reported ----
NOTIFY_URL=$(setting NOTIFY_URL "")
HEALTHCHECK_URL=$(setting HEALTHCHECK_URL "")
bad_alert=""
[ -z "$NOTIFY_URL" ] || [[ "$NOTIFY_URL" =~ ^https?://[^[:space:]\"\\]+$ ]] || { bad_alert=NOTIFY_URL; NOTIFY_URL=""; }
[ -z "$HEALTHCHECK_URL" ] || [[ "$HEALTHCHECK_URL" =~ ^https?://[^[:space:]\"\\]+$ ]] || { bad_alert=HEALTHCHECK_URL; HEALTHCHECK_URL=""; }
# The URLs go to curl on stdin (-K -), so they never appear in a process list.
notify() { # text; returns curl's status
  [ -n "$NOTIFY_URL" ] || return 0
  printf 'url = "%s"\n' "$NOTIFY_URL" |
    curl -fsS -m 20 -K - -H "Title: ghostwriter-update on $(hostname)" --data-binary "$1" -o /dev/null 2>/dev/null ||
    { echo "could not send the notification to NOTIFY_URL" >&2; return 1; }
}
ping_hc() { # [/fail]
  [ -n "$HEALTHCHECK_URL" ] || return 0
  printf 'url = "%s"\n' "${HEALTHCHECK_URL%/}${1:-}" |
    curl -fsS -m 20 --retry 2 -K - -o /dev/null 2>/dev/null || true
}
if [ "$MODE" = notify-failure ]; then
  log=$(journalctl -u ghostwriter-update.service -u ghostwriter-update-resume.service -n 25 --no-pager -o cat 2>/dev/null || echo "(no journal access)")
  notify "The Ghostwriter update on $(hostname) failed. Last lines of its log (journalctl -u ghostwriter-update):

$log" || true
  exit 0
fi
LOCKED=0
GWU_WORK=""   # set from mktemp below; never a directory inherited from the environment
# shellcheck disable=SC2329  # called by the EXIT trap
on_exit() {
  local rc=$?
  [ -z "$GWU_WORK" ] || [ ! -d "$GWU_WORK" ] || rm -rf -- "$GWU_WORK"
  # Pings are for the nightly job; manual modes report on the terminal.
  [ "$rc" -eq 0 ] || [ "$MODE" != update ] || [ "$LOCKED" = 1 ] || ping_hc /fail
}
trap on_exit EXIT
trap 'echo "ghostwriter-update: stopped at line $LINENO (exit $?)" >&2' ERR
[ -f compose.yaml ] || die "$DIR has no compose.yaml: run the copy of this script in the stack folder, or set GW_STACK_DIR"
[ -z "$bad_alert" ] || die "updater.env: $bad_alert must be an http(s) URL"

# ---- settings ----
install -d -m 0700 "$UPD" "$SETS" "$DIR/backups"
[ -f "$STATE" ] || : >"$STATE"
st() { fileval "$STATE" "$1"; }
# Every change to the state is written whole to a new file and moved into
# place. Any failure (a full disk) stops the run: carrying on with a state that
# was not written would make the next run act on the wrong facts.
st_set() { # KEY value [KEY value ...], written at once; an empty value removes the key
  local k v cur
  cur=$(cat "$STATE") || die "cannot read $STATE"
  while [ $# -ge 2 ]; do
    k=$1 v=$2; shift 2
    [[ "$k" =~ ^[A-Z_]+$ ]] || die "internal: bad state key $k"
    [[ "$v" =~ ^[A-Za-z0-9._:@/+,-]*$ ]] || die "internal: bad state value for $k"
    cur=$(grep -v "^$k=" <<<"$cur" || true)
    [ -z "$v" ] || cur=$(printf '%s\n%s=%s' "$cur" "$k" "$v")
  done
  cur=$(sed '/^$/d' <<<"$cur")
  { [ -z "$cur" ] || printf '%s\n' "$cur"; } >"$STATE.tmp" || die "cannot write $STATE.tmp (disk full?); state left as it was"
  [ "$(sed '/^$/d' "$STATE.tmp")" = "$cur" ] || die "$STATE.tmp was not written completely; state left as it was"
  sync "$STATE.tmp" 2>/dev/null || true
  mv "$STATE.tmp" "$STATE" || die "cannot replace $STATE"
  sync -f "$STATE" 2>/dev/null || true
}

REPO_URL=$(setting GW_REPO_URL https://github.com/benheise/Ghostwriter.git)
TRACK=$(setting GW_TRACK branch:master)
MIN_AGE=$(setting MIN_SOURCE_AGE_HOURS 48)
WAIT_TIMEOUT=$(setting WAIT_TIMEOUT_SECONDS 1200)
STABLE=$(setting STABLE_SECONDS 60)
BUDGET=${RUN_BUDGET_SECONDS:-0}   # set by the unit (its TimeoutStartSec); 0 = no limit (hand runs)
MIN_FREE_GB=$(setting MIN_FREE_GB 8)
KEEP_BACKUPS=$(setting KEEP_BACKUPS 5)
BACKUP_MEDIA=$(setting BACKUP_MEDIA 1)
PRUNE_HOURS=$(setting BUILD_CACHE_PRUNE_HOURS 336)
PREFIX=$(setting UPSTREAM_IMAGE_PREFIX ghcr.io/ghostmanager/ghostwriter_)
PROJECT=$(setting COMPOSE_PROJECT "$(basename "$DIR")")
TOKEN_FILE=$(setting GITHUB_TOKEN_FILE "")
ALLOW_DOWNGRADE=${ALLOW_DOWNGRADE:-0}

[[ "$REPO_URL" =~ ^(https|file)://[^[:space:]]+$ ]] || die "updater.env: GW_REPO_URL must be an https:// URL"
[[ "$TRACK" =~ ^branch:[A-Za-z0-9._/-]+$ || "$TRACK" =~ ^tag:[A-Za-z0-9._*?-]+$ ]] ||
  die "updater.env: GW_TRACK must be branch:<name> or tag:<glob>"
for n in MIN_AGE WAIT_TIMEOUT STABLE BUDGET MIN_FREE_GB KEEP_BACKUPS PRUNE_HOURS; do
  [[ "${!n}" =~ ^[0-9]+$ ]] || die "updater.env: $n must be a whole number"
done
[ "$KEEP_BACKUPS" -ge 1 ] || die "updater.env: KEEP_BACKUPS must be at least 1"
[ "$STABLE" -lt "$WAIT_TIMEOUT" ] || die "updater.env: STABLE_SECONDS must be less than WAIT_TIMEOUT_SECONDS"
[[ "$BACKUP_MEDIA" =~ ^[01]$ ]] || die "updater.env: BACKUP_MEDIA must be 0 or 1"
[[ "$PREFIX" =~ ^[a-z0-9][a-z0-9.:/_-]*$ ]] || die "updater.env: UPSTREAM_IMAGE_PREFIX looks wrong: $PREFIX"
[[ "$PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "updater.env: COMPOSE_PROJECT must be lower case letters, digits, - and _"
# Commits never to install: every SKIP_SHA line of updater.env, the environment,
# and the commits that failed here (state, appended to, never replaced).
SKIPS=$( { { sed -n 's/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}SKIP_SHA=//p' "$DIR/updater.env" 2>/dev/null || true; } | sed 's/#.*//'; echo "${SKIP_SHA:-}"; st SKIPPED; } |
  tr ',"'"'"'\r' '    ' | tr -s '[:blank:]' '\n' | sed '/^$/d' | sort -u)
while read -r s; do
  [ -z "$s" ] || [[ "$s" =~ ^[0-9a-f]{40}$ ]] || die "updater.env: SKIP_SHA entries must be full 40-character commit ids (\"$s\" is not)"
done <<<"$SKIPS"
skipped() { grep -qxF "$1" <<<"$SKIPS"; }
skip_list_plus() { # sha: the SKIPPED list with it added
  local cur; cur=$(st SKIPPED)
  case ",$cur," in *",$1,"*) echo "$cur" ;; *) echo "${cur:+$cur,}$1" ;; esac
}

# ---- one run at a time ----
exec 9>"$UPD/lock"
if ! flock -n 9; then
  LOCKED=1
  echo "another ghostwriter-update.sh is running here; nothing done"
  case "$MODE" in update | resume) exit 0 ;; esac
  exit 3
fi
# Child processes must not keep the lock if this script is killed.
# shellcheck disable=SC2032  # timeout calls the binary on purpose (dc_limited)
docker() { command docker "$@" 9>&-; }
git() { command git "$@" 9>&-; }
GWU_WORK=$(mktemp -d)

# ---- preflight ----
for c in jq curl flock sha256sum gzip; do
  command -v "$c" >/dev/null 2>&1 || die "$c is not installed (sudo apt-get install -y jq git curl)"
done
type -P docker git >/dev/null 2>&1 || die "docker and git must be installed"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"
for f in compose.yaml .env; do [ -f "$f" ] || die "$DIR/$f is missing (see the README, \"Install\")"; done
# The timer runs as root with no capabilities: root must own what it reads.
for f in compose.yaml .env updater.env "$TOKEN_FILE"; do
  [ -n "$f" ] && [ -e "$f" ] || continue
  [ "$(stat -c %u "$f")" = 0 ] || die "$f must be owned by root (sudo chown root:root $f)"
  [ -z "$(find "$f" -maxdepth 0 -perm /022)" ] || die "$f must not be writable by group or others (sudo chmod 600 $f)"
done
# Only compose.yaml and compose.override.yaml may define the stack, so that the
# updater and `docker compose` run by hand see the same files.
for f in compose.yml docker-compose.yml docker-compose.yaml compose.override.yml docker-compose.override.yml docker-compose.override.yaml; do
  [ ! -e "$f" ] || die "$DIR/$f exists; keep the stack in compose.yaml only (the updater writes compose.override.yaml)"
done
[ -z "${COMPOSE_FILE:-}$(fileval .env COMPOSE_FILE)" ] || die "COMPOSE_FILE is set; remove it from .env and the environment"
dc() {
  local -a f=(-f compose.yaml)
  [ ! -f compose.override.yaml ] || f+=(-f compose.override.yaml)
  docker compose --project-name "$PROJECT" "${f[@]}" "$@"
}
# Run a command quietly; show what it printed only if it fails.
quiet() { "$@" >"$GWU_WORK/quiet.log" 2>&1 || { local rc=$?; tail -n 15 "$GWU_WORK/quiet.log" >&2; return "$rc"; }; }
docker version -f '{{.Server.Version}}' >/dev/null 2>&1 ||
  die "the Docker daemon is not reachable (is docker.service running?)"
# The stack must be run from this folder. Containers of this project created
# elsewhere (Portainer keeps its stacks under /data/compose/<id>) would be
# replaced by a stack that only half matches them.
others=$(docker ps -a --filter "label=com.docker.compose.project=$PROJECT" \
  --format '{{.Label "com.docker.compose.project.working_dir"}}' | sort -u | grep -vxF "$DIR" || true)
[ -z "$others" ] || die "containers of project $PROJECT were started from $others, not $DIR.
  Move the stack first (README, \"Install\", step 4): stop it there, then
  run: cd $DIR && sudo docker compose -p $PROJECT up -d --force-recreate"
docker volume inspect "${PROJECT}_postgres_data" >/dev/null 2>&1 ||
  die "volume ${PROJECT}_postgres_data does not exist: this is not an installed Ghostwriter (wrong COMPOSE_PROJECT?)"
dc config -q 2>"$GWU_WORK/config.err" || { cat "$GWU_WORK/config.err" >&2; die "docker compose rejects the stack's files"; }
CONFIG=$(dc config --format json) || die "docker compose config failed"

if [ -n "$TOKEN_FILE" ]; then
  [ -r "$TOKEN_FILE" ] || die "GITHUB_TOKEN_FILE $TOKEN_FILE is not readable"
  [ "$(stat -c %a "$TOKEN_FILE")" = 600 ] || die "$TOKEN_FILE must have mode 600"
  # Passed through git's environment, never on a command line; removed after the last git call.
  tok=$(tr -d '[:space:]' <"$TOKEN_FILE")
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.https://github.com/.extraHeader"
  GIT_CONFIG_VALUE_0="Authorization: Basic $(printf 'x-access-token:%s' "$tok" | base64 -w0)"
  export GIT_CONFIG_VALUE_0
  unset tok
fi
export GIT_TERMINAL_PROMPT=0

# ---- the services and which image each one runs ----
# Services not listed here are left alone (their compose.yaml image applies).
img_kind() {
  case "$1" in
    postgres) echo postgres ;; redis) echo redis ;; nginx) echo nginx ;;
    django | queue | tls-init | bootstrap) echo django ;;
    graphql_engine) echo hasura ;; collab-server) echo collab ;;
    *) echo "" ;;
  esac
}
SERVICES=$(jq -r '.services | keys[]' <<<"$CONFIG")
# The services stopped for a backup or a rollback: those of the list the stack has.
APP_SERVICES=""
for s in nginx collab-server graphql_engine queue django bootstrap tls-init; do
  ! grep -qx "$s" <<<"$SERVICES" || APP_SERVICES="$APP_SERVICES $s"
done
# One-shot services: no restart policy (compose's default is "no").
ONESHOTS=$(jq -r '.services | to_entries[] | select((.value.restart // "no") == "no") | .key' <<<"$CONFIG")
for s in postgres redis django queue graphql_engine collab-server nginx; do
  grep -qx "$s" <<<"$SERVICES" || die "compose.yaml has no $s service; this script expects the Ghostwriter Pi stack"
  ! grep -qx "$s" <<<"$ONESHOTS" || die "$s has no restart policy in compose.yaml; it needs restart: unless-stopped"
done
# A rollback waits for postgres to report healthy before it restores.
jq -e '.services.postgres.healthcheck // {} | (.disable != true) and ((.test // []) | length > 0) and (.test[0] != "NONE")' \
  <<<"$CONFIG" >/dev/null || die "postgres has no healthcheck in compose.yaml; the updater needs one (the fork's compose.yaml has it)"

cid() { dc ps -a -q "$1" 2>/dev/null | head -1; }
image_id_of() { local c; c=$(cid "$1"); [ -z "$c" ] || docker inspect -f '{{.Image}}' "$c"; }

# ---- image sets: .updater/sets/<id>.yaml, each a complete override ----
set_file() { echo "$SETS/$1.yaml"; }
write_set() { # id note < lines "kind ref"
  local f s k ref; f=$(set_file "$1")
  declare -A ref_of=()
  while read -r k ref; do [ -n "$k" ] && ref_of[$k]=$ref; done
  {
    echo "# Written by ghostwriter-update.sh: $2"
    echo "# Do not edit: the next update replaces this file. Make your own changes in compose.yaml."
    echo "services:"
    for s in $SERVICES; do
      k=$(img_kind "$s"); [ -n "$k" ] && [ -n "${ref_of[$k]:-}" ] || continue
      printf '  %s:\n    image: "%s"\n    pull_policy: never\n' "$s" "${ref_of[$k]}"
    done
  } >"$f.tmp"
  mv "$f.tmp" "$f"
}
set_refs() { [ -n "$1" ] && [ -f "$(set_file "$1")" ] && sed -n 's/^    image: "\(.*\)"$/\1/p' "$(set_file "$1")" | sort -u; }
set_missing() { # id: prints the set's images that are not on this machine
  local ref
  [ -f "$(set_file "$1")" ] || { echo "(no set $1)"; return; }
  set_refs "$1" | while read -r ref; do docker image inspect "$ref" >/dev/null 2>&1 || echo "$ref"; done
}
use_set() { # id: put the set in place, or stop the run
  { cp "$(set_file "$1")" compose.override.yaml.tmp && mv compose.override.yaml.tmp compose.override.yaml &&
    cmp -s "$(set_file "$1")" compose.override.yaml; } || die "could not put image set $1 in compose.override.yaml"
  sync -f compose.override.yaml 2>/dev/null || true
}
# Pin what runs now under names that are never pulled, so that a rollback
# returns to exactly these images (used when taking over a stack).
snapshot_set() { # id
  local s k img
  for s in postgres redis nginx django graphql_engine collab-server; do
    k=$(img_kind "$s")
    img=$(image_id_of "$s"); [ -n "$img" ] || continue
    docker tag "$img" "$LOCAL_REG/adopted_$k:$1" || return 1
    echo "$k $LOCAL_REG/adopted_$k:$1"
  done | write_set "$1" "the images that ran when the updater took over ($(date -u +%FT%TZ))"
}
# Remove sets no longer referenced by the state, and images only they used.
gc_sets() {
  local keep f id ref
  keep=" $(st CURRENT_SET) $(st PREVIOUS_SET) $(st PHASE_SET) $(st PHASE_FROM) "
  for f in "$SETS"/*.yaml; do
    [ -e "$f" ] || continue
    id=$(basename "$f" .yaml)
    case "$keep" in *" $id "*) continue ;; esac
    set_refs "$id" >"$GWU_WORK/gone"
    rm -f "$f"
    while read -r ref; do
      [ -n "$ref" ] || continue
      # Upstream images stay if another kept set or a container uses them.
      grep -qxF "$ref" <(for k in $keep; do set_refs "$k"; done) && continue
      docker image rm "$ref" >/dev/null 2>&1 || true
      # repo:tag@digest removes only the digest reference; drop the tag as well
      # unless a kept set names the same repo:tag.
      if [[ "$ref" == *@* ]] && ! grep -qxF "${ref%@*}" <(for k in $keep; do set_refs "$k" | sed 's/@.*//'; done); then
        docker image rm "${ref%@*}" >/dev/null 2>&1 || true
      fi
    done <"$GWU_WORK/gone"
  done
  # Dangling layers from rebuilds of the fork's images
  docker image prune -f --filter "label=org.opencontainers.image.source=$REPO_URL" >/dev/null 2>&1 || true
}

# ---- readiness and the functional checks ----
declare -A RESTARTS=()
ps_json() { dc ps -a --format json | jq -s 'if length > 0 and (.[0] | type) == "array" then .[0] else . end'; }
# One look at every service. Sets BAD (failed) and PENDING (not ready yet).
look() {
  local js s c state health code
  js=$(ps_json) || { BAD=" (docker compose ps failed)"; PENDING=""; return; }
  BAD="" PENDING=""
  for s in $SERVICES; do
    c=$(jq -c --arg s "$s" '[.[] | select(.Service == $s)][0] // empty' <<<"$js")
    if [ -z "$c" ]; then PENDING="$PENDING $s(no container)"; continue; fi
    state=$(jq -r '.State' <<<"$c"); health=$(jq -r '.Health // ""' <<<"$c"); code=$(jq -r '.ExitCode // 0' <<<"$c")
    # Every caller runs after `compose up` has returned, so a container still
    # "created" will not be started by anyone: compose gave up on it.
    if [ "$state" = created ]; then BAD="$BAD $s(created, never started)"; continue; fi
    if grep -qx "$s" <<<"$ONESHOTS"; then
      case "$state" in
        exited) [ "$code" = 0 ] || BAD="$BAD $s(exited $code)" ;;
        *) PENDING="$PENDING $s($state)" ;;
      esac
    else
      case "$state/$health" in
        running/healthy | running/) ;;
        */unhealthy) BAD="$BAD $s(unhealthy)" ;;
        exited/* | dead/*) BAD="$BAD $s($state, exit $code)" ;;
        *) PENDING="$PENDING $s($state${health:+/$health})" ;;
      esac
    fi
  done
}
restarts() {
  local s c
  for s in $SERVICES; do
    grep -qx "$s" <<<"$ONESHOTS" && continue
    c=$(cid "$s"); printf '%s=%s\n' "$s" "$(docker inspect -f '{{.RestartCount}}' "$c" 2>/dev/null)"
  done
}
# Services whose container was created at or after <epoch> and has restarted.
new_restarts() { # epoch
  local s c created n
  for s in $SERVICES; do
    grep -qx "$s" <<<"$ONESHOTS" && continue
    c=$(cid "$s"); [ -n "$c" ] || continue
    read -r created n < <(docker inspect -f '{{.Created}} {{.RestartCount}}' "$c" 2>/dev/null) || continue
    [ "$(date -d "$created" +%s 2>/dev/null || echo 0)" -ge "$1" ] || continue
    [ "$n" = 0 ] || printf '%s=%s ' "$s" "$n"
  done
}
# Wait until every service is up. With "new <epoch>": a container created since
# <epoch> must not have restarted at all, any other one (postgres and redis,
# which a switch on the same VERSION leaves running) must not restart now, and
# everything must stay up for STABLE_SECONDS.
wait_ready() { # seconds [new <epoch>]
  local deadline=$(($(mono) + $1)) since="" r0="" r s c bad
  while :; do
    look
    if [ -n "$BAD" ]; then echo "   failed:$BAD${PENDING:+ (not ready:$PENDING)}" >&2; return 1; fi
    if [ "${2:-}" = new ]; then
      bad=$(new_restarts "${3:-0}")
      [ -z "$bad" ] || { echo "   restarted since they were created: $bad" >&2; return 1; }
    fi
    if [ -z "$PENDING" ]; then
      [ "${2:-}" = new ] || break
      r=$(restarts)
      if [ -z "$since" ]; then
        since=$(mono) r0=$r
        [ "$deadline" -ge $(($(mono) + STABLE + 5)) ] || deadline=$(($(mono) + STABLE + 5))
      fi
      [ "$r" = "$r0" ] || { echo "   restarted while settling" >&2; return 1; }
      [ $(($(mono) - since)) -lt "$STABLE" ] || break
    elif [ -n "$since" ]; then
      echo "   went down while settling:$PENDING" >&2; return 1
    fi
    if [ "$(mono)" -ge "$deadline" ]; then echo "   not ready after $1 s:${PENDING:- (still settling)}" >&2; return 1; fi
    sleep 5
  done
  RESTARTS=()
  for s in $SERVICES; do
    grep -qx "$s" <<<"$ONESHOTS" && continue
    c=$(cid "$s"); RESTARTS[$s]=$(docker inspect -f '{{.RestartCount}}' "$c")
  done
}
# Where nginx is published, as compose resolves it.
nginx_target() {
  local port bind host
  port=$(jq -r '[.services.nginx.ports[]? | select(.target == 443)][0].published // empty' <<<"$CONFIG")
  bind=$(jq -r '[.services.nginx.ports[]? | select(.target == 443)][0].host_ip // empty' <<<"$CONFIG")
  host=$(jq -r '.services["tls-init"].environment.GW_HOST // empty' <<<"$CONFIG")
  [[ "$port" =~ ^[0-9]+$ ]] || return 1
  [ -n "$bind" ] && [ "$bind" != 0.0.0.0 ] || bind=127.0.0.1
  echo "$port $bind $host"
}
# Run in the django container: a signed-in admin (signed in with force_login,
# no password, and without recording a login) gets three pages, and the task
# queue's cluster reports in.
GATE_PY='
from django.conf import settings
from django.contrib.auth import user_logged_in
from django.contrib.auth.models import update_last_login
from django.test import Client
from django.urls import reverse
from django_q.status import Stat
from ghostwriter.users.models import User
user_logged_in.disconnect(update_last_login, dispatch_uid="update_last_login")
u = User.objects.filter(is_active=True, is_superuser=True).order_by("id").first()
if u is None:
    print("GATE no active superuser to sign in as")
else:
    hosts = [h.lstrip(".") for h in settings.ALLOWED_HOSTS if h not in ("*", "") and ":" not in h]
    host = "localhost" if "localhost" in hosts or not hosts else hosts[0]
    c = Client(HTTP_HOST=host)
    c.force_login(u)
    for name in ("home:dashboard", "reporting:reports", "rolodex:clients"):
        print("GATE page", name, c.get(reverse(name), secure=True).status_code)
    c.logout()
print("GATE queue clusters", len(Stat.get_all()))
'
# What a working Ghostwriter needs beyond healthy containers.
gate() {
  local rc=0 out code port addr host base s c
  if ! dc exec -T django python manage.py migrate --check --noinput >"$GWU_WORK/migrate.log" 2>&1; then
    echo "   Django has unapplied migrations or cannot reach its database:" >&2
    tail -n 5 "$GWU_WORK/migrate.log" | sed 's/^/     /' >&2; rc=1
  fi
  # A signed-in admin gets the dashboard and two list pages, and the task
  # queue's cluster reports in. No password is used (force_login).
  out=$(dc exec -T django python manage.py shell -c "$GATE_PY" 2>&1 || true)
  if [ "$(grep -c '^GATE page .* 200$' <<<"$out")" != 3 ]; then
    echo "   Django pages for a signed-in admin failed: $(grep '^GATE' <<<"$out" | tr '\n' ' ')$(grep -q '^GATE' <<<"$out" || tail -n 3 <<<"$out" | tr '\n' ' ')" >&2; rc=1
  fi
  if ! grep -Eq '^GATE queue clusters [1-9]' <<<"$out"; then
    echo "   the task queue reports no running cluster" >&2; rc=1
  fi
  # The admin secret goes to curl on stdin, so it is never in a process list.
  # shellcheck disable=SC2016  # expanded inside the container
  out=$(dc exec -T graphql_engine sh -c 'printf "X-Hasura-Admin-Secret: %s\n" "$HASURA_GRAPHQL_ADMIN_SECRET" |
    curl -sS -m 20 -H @- -H "Content-Type: application/json" \
      -d "{\"type\":\"get_inconsistent_metadata\",\"args\":{}}" http://127.0.0.1:8080/v1/metadata' 2>&1) || true
  if [ "$(jq -r '.is_consistent // empty' <<<"$out" 2>/dev/null)" != true ]; then
    echo "   Hasura's metadata is not consistent: $(head -c 400 <<<"$out" | tr '\n' ' ')" >&2; rc=1
  fi
  # Through nginx, as a browser reaches it, verifying the stack's own certificate.
  if ! read -r port addr host < <(nginx_target); then
    echo "   compose.yaml publishes no host port for nginx's 443" >&2; return 1
  fi
  # Never through a proxy: these requests are for this machine only.
  local -a res=(--noproxy '*' -m 20)
  if [[ "$host" =~ ^[0-9]+(\.[0-9]+){3}$ ]] || [ -z "$host" ]; then base="https://$addr:$port"
  else base="https://$host:$port"; res+=(--resolve "$host:$port:$addr"); fi
  if ! dc cp nginx:/ssl/ghostwriter.crt "$GWU_WORK/gw.crt" >/dev/null 2>&1; then
    echo "   could not read the certificate from the nginx container" >&2; rc=1
  else
    res+=(--cacert "$GWU_WORK/gw.crt")
    code=$(curl -sS -o "$GWU_WORK/login" -w '%{http_code}' "${res[@]}" "$base/accounts/login/" 2>"$GWU_WORK/curl.err" || true)
    if [ "$code" != 200 ] || ! grep -qi 'csrfmiddlewaretoken' "$GWU_WORK/login"; then
      echo "   the login page did not load through nginx ($base, HTTP ${code:-none}: $(head -c 200 "$GWU_WORK/curl.err"))" >&2; rc=1
    fi
    code=$(curl -sS -o "$GWU_WORK/gql" -w '%{http_code}' "${res[@]}" -H 'Content-Type: application/json' \
      --data '{"query":"{ __typename }"}' "$base/v1/graphql" 2>/dev/null || true)
    if [ "$code" != 200 ] || [ "$(jq -r '.data.__typename // empty' "$GWU_WORK/gql" 2>/dev/null)" != query_root ]; then
      echo "   GraphQL did not answer through nginx (HTTP ${code:-none})" >&2; rc=1
    fi
    code=$(curl -sS -o /dev/null -w '%{http_code}' "${res[@]}" "$base/ws-collab" 2>/dev/null || true)
    case "$code" in 101 | 200 | 400 | 426) ;; *)
      echo "   the collaboration server did not answer through nginx (HTTP ${code:-none})" >&2; rc=1 ;;
    esac
  fi
  for s in "${!RESTARTS[@]}"; do
    c=$(cid "$s")
    if [ -z "$c" ] || [ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$c" 2>/dev/null)" != "true ${RESTARTS[$s]}" ]; then
      echo "   $s stopped or restarted during the checks" >&2; rc=1
    fi
  done
  return "$rc"
}
gate_within() { # seconds: Hasura and the queue can need a moment after "healthy"
  local end=$(($(mono) + $1))
  while [ "$(mono)" -lt "$end" ]; do gate 2>/dev/null && return 0; sleep 10; done
  gate
}
stack_ok() { wait_ready "$@" && gate_within 180; }   # seconds [new <epoch>]

# ---- backups ----
# A fingerprint of the database: every table's exact row count. Taken with the
# application stopped, and compared after a restore.
db_counts() {
  # shellcheck disable=SC2016  # expanded inside the container
  dc exec -T postgres sh -c 'export PGHOST="$POSTGRES_HOST" PGPORT="$POSTGRES_PORT" PGUSER="$POSTGRES_USER" PGPASSWORD="$POSTGRES_PASSWORD"
    exec psql -X -q -At -v ON_ERROR_STOP=1 -d "$POSTGRES_DB"' <<'SQL'
SELECT format('SELECT %L || '' '' || count(*) FROM %I.%I', n.nspname || '.' || c.relname, n.nspname, c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%'
ORDER BY 1
\gexec
SELECT 'objects ' || n.nspname || ' constraints=' || (SELECT count(*) FROM pg_constraint x WHERE x.connamespace = n.oid)
  || ' indexes=' || (SELECT count(*) FROM pg_class x WHERE x.relnamespace = n.oid AND x.relkind = 'i')
  || ' triggers=' || (SELECT count(*) FROM pg_trigger x JOIN pg_class r ON r.oid = x.tgrelid WHERE r.relnamespace = n.oid AND NOT x.tgisinternal)
  || ' functions=' || (SELECT count(*) FROM pg_proc x WHERE x.pronamespace = n.oid)
  || ' views=' || (SELECT count(*) FROM pg_class x WHERE x.relnamespace = n.oid AND x.relkind IN ('v', 'm'))
FROM pg_namespace n
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%'
ORDER BY n.nspname;
SQL
}
drop_dump() { # name in the volume, host copy
  dc exec -T postgres rm -f "/backups/$1" >/dev/null 2>&1 || true
  rm -f "$2" "${2%.sql.gz}.counts"
}
# Backups come in sets: db-<label>-<time>.sql.gz, its .counts and
# media-<label>-<time>.tgz. The newest KEEP_BACKUPS sets are kept, and so is
# every set the state still names (the dumps a rollback would restore).
prune_backups() { # the dump just written to the volume
  local keep f stem m d newest kept="" dumps
  keep=" $(st LAST_COPY) $(st PHASE_COPY) "
  find backups -maxdepth 1 -name 'db-*.sql.gz' -printf '%T@ %p\n' | sort -rn | tail -n +$((KEEP_BACKUPS + 1)) |
    cut -d' ' -f2- | while read -r f; do
      case "$keep" in *" $f "*) continue ;; esac
      stem=${f%.sql.gz}
      rm -f "$f" "$stem.counts" "backups/media-${stem#backups/db-}.tgz"
    done
  for f in backups/db-*.counts; do [ ! -e "$f" ] || [ -e "${f%.counts}.sql.gz" ] || rm -f "$f"; done
  for f in backups/media-*.tgz; do
    [ -e "$f" ] || continue
    m=${f#backups/media-}
    [ -e "backups/db-${m%.tgz}.sql.gz" ] || rm -f "$f"
  done
  # The dumps this script left in the postgres_backups volume, likewise.
  dumps="$(st DUMPS),$1"
  keep=" $(st LAST_DUMP) $(st PHASE_DUMP) $1 "
  newest=$(tr ',' '\n' <<<"$dumps" | sed '/^$/d' | tail -n "$KEEP_BACKUPS")
  for d in $(tr ',' ' ' <<<"$dumps"); do
    if grep -qxF "$d" <<<"$newest" || [[ "$keep" == *" $d "* ]]; then
      case ",$kept," in *",$d,"*) ;; *) kept="${kept:+$kept,}$d" ;; esac
    else
      dc exec -T postgres rm -f "/backups/$d" >/dev/null 2>&1 || true
    fi
  done
  st_set DUMPS "$kept"
}
backup() { # label [nomedia]; the application must be stopped. Prints "<dump in the volume> <host copy> <fingerprint>"
  local out name ts host_copy media fp
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  out=$(dc exec -T postgres backup 2>&1) || { echo "$out" >&2; return 1; }
  name=$(grep -o "backup_[0-9_T]*\.sql\.gz" <<<"$out" | head -1)
  [ -n "$name" ] || { echo "$out" >&2; echo "   could not find the dump's name in the backup output" >&2; return 1; }
  host_copy="backups/db-$1-$ts.sql.gz"
  # A failed backup takes its files with it, in the volume too.
  if ! { quiet dc cp "postgres:/backups/$name" "$host_copy" && [ -s "$host_copy" ] && gzip -t "$host_copy"; }; then
    drop_dump "$name" "$host_copy"; echo "   the dump $name could not be copied out or is damaged" >&2; return 1
  fi
  db_counts >"${host_copy%.sql.gz}.counts" || { drop_dump "$name" "$host_copy"; echo "   could not count the database's rows" >&2; return 1; }
  fp=$(sha256sum <"${host_copy%.sql.gz}.counts" | cut -c1-64)
  chmod 600 "$host_copy" "${host_copy%.sql.gz}.counts"
  if [ "$BACKUP_MEDIA" = 1 ] && [ "${2:-}" != nomedia ]; then
    media="backups/media-$1-$ts.tgz"
    docker run --rm --pull never --network none --user 0 --entrypoint tar \
      -v "${PROJECT}_media:/m:ro" -v "$DIR/backups:/out" "$(image_id_of django)" \
      czf "/out/${media#backups/}" -C /m . >/dev/null 2>&1 ||
      { rm -f "$media"; drop_dump "$name" "$host_copy"; echo "   the media volume could not be saved" >&2; return 1; }
    chmod 600 "$media"
  fi
  prune_backups "$name"
  echo "$name $host_copy $fp"
}
# Load a dump into an empty database, stopping at the first error, then check
# the row counts against the fingerprint taken with it.
restore_db() { # name in the volume, host copy, fingerprint
  [[ "$1" =~ ^backup_[0-9_T]+\.sql\.gz$ ]] || { echo "   bad dump name $1" >&2; return 1; }
  if ! dc exec -T postgres gzip -t "/backups/$1" 2>/dev/null; then
    { gzip -t "$2" 2>/dev/null && quiet dc cp "$2" "postgres:/backups/$1"; } ||
      { echo "   the dump $1 is missing or damaged, in the volume and in $2" >&2; return 1; }
  fi
  # shellcheck disable=SC2016  # expanded inside the container
  dc exec -T -e GWU_DUMP="$1" postgres sh -c 'set -eu
    export PGHOST="$POSTGRES_HOST" PGPORT="$POSTGRES_PORT" PGUSER="$POSTGRES_USER" PGPASSWORD="$POSTGRES_PASSWORD"
    case "$POSTGRES_DB" in "" | *[!A-Za-z0-9_]*) echo "unexpected POSTGRES_DB" >&2; exit 9 ;; esac
    # --force also ends a restore that a killed run left connected.
    dropdb --if-exists --force "$POSTGRES_DB"
    createdb --owner="$POSTGRES_USER" "$POSTGRES_DB"
    gunzip -c "/backups/$GWU_DUMP" | psql -X -q -v ON_ERROR_STOP=1 --single-transaction -d "$POSTGRES_DB" >/dev/null' \
    >"$GWU_WORK/restore.log" 2>&1 || { tail -n 8 "$GWU_WORK/restore.log" >&2; return 1; }
  if [ -n "$3" ]; then
    local now; now=$(db_counts | sha256sum | cut -c1-64) || { echo "   could not count the restored rows" >&2; return 1; }
    [ "$now" = "$3" ] || { echo "   the restored database does not match the fingerprint taken with the dump" >&2; return 1; }
  fi
}

# ---- starting, switching, settling and rolling back ----
# A run killed in the middle of `compose up` leaves containers that compose
# had renamed (<id>_<name>) or created but not started; the next `up` can wait
# on them forever. Remove them first, and never let one `up` run unbounded.
clean_leftovers() {
  docker ps -a --filter "label=com.docker.compose.project=$PROJECT" --format '{{.ID}} {{.Names}} {{.State}}' |
    while read -r id name state; do
      if [[ "$name" =~ ^[0-9a-f]{12}_ ]] || [ "$state" = created ]; then
        echo "   removing a container that compose renamed or never started: $name ($state)"
        docker rm -f "$id" >/dev/null 2>&1 || true
      fi
    done
}
# docker compose with a time limit (seconds first). timeout runs the docker
# binary itself, so the lock descriptor is closed here as the wrapper does.
# timeout puts compose in a process group of its own; if this script is
# interrupted, that group is stopped too, so no compose outlives the lock.
CHILD_PG=""
trap 'if [ -n "$CHILD_PG" ]; then kill -TERM -- "-$CHILD_PG" 2>/dev/null || true; fi; exit 130' INT TERM HUP
dc_limited() {
  local limit=$1 rc=0; shift
  local -a f=(-f compose.yaml)
  [ ! -f compose.override.yaml ] || f+=(-f compose.override.yaml)
  # shellcheck disable=SC2033  # deliberately the binary, not the wrapper function
  timeout --kill-after=60 "$limit" docker compose --project-name "$PROJECT" "${f[@]}" "$@" 9>&- </dev/null &
  CHILD_PG=$!
  wait "$CHILD_PG" || rc=$?
  CHILD_PG=""
  return "$rc"
}
start_stack() {
  clean_leftovers
  dc_limited "$((WAIT_TIMEOUT + 600))" up -d --pull never >"$GWU_WORK/up.log" 2>&1 || { tail -n 15 "$GWU_WORK/up.log" >&2; return 1; }
}
# Pi-hole's own updater replaces the DNS container; don't stop services or
# swap images while it runs (best effort: needs systemd).
wait_for_pihole_update() {
  local end=$(($(mono) + 1800))
  while command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet pihole-update.service 2>/dev/null; do
    [ "$(mono)" -lt "$end" ] || die "pihole-update.service has been running for 30 minutes; not touching the stack now"
    echo "waiting for pihole-update.service to finish"
    sleep 15
  done
}

rollback_failed() { # reason
  local sha from dump copy saved steps save=""
  sha=$(st PHASE_SHA) from=$(st PHASE_FROM) dump=$(st PHASE_DUMP) copy=$(st PHASE_COPY) saved=$(st PHASE_SAVED)
  if [ "$(st PHASE_KIND)" = auto ] && [ -z "$saved" ]; then
    save="
  sudo docker compose -p $PROJECT exec -T postgres backup
    (saves the database as the failed version left it, in the ${PROJECT}_postgres_backups
    volume; if it fails and what was written since the update matters, save it
    some other way before going on)"
  fi
  if [ "$(st PHASE_RESTORED)" = 1 ]; then
    steps="The database was already restored from the dump and checked: don't restore it again.
  cd $DIR
  sudo cp $(set_file "$from") compose.override.yaml
  sudo docker compose -p $PROJECT up -d --pull never postgres redis"
  else
    steps="  cd $DIR
  sudo docker compose -p $PROJECT stop $APP_SERVICES$save
  sudo cp $(set_file "$from") compose.override.yaml
  sudo docker compose -p $PROJECT up -d --pull never postgres redis
  sudo docker compose -p $PROJECT exec -T postgres sh -c 'until pg_isready -U \"\$POSTGRES_USER\"; do sleep 2; done'
  sudo docker compose -p $PROJECT cp $copy postgres:/backups/$dump
  sudo docker compose -p $PROJECT exec -T postgres sh -c 'dropdb --if-exists --force -U \"\$POSTGRES_USER\" \"\$POSTGRES_DB\" && createdb -U \"\$POSTGRES_USER\" \"\$POSTGRES_DB\" && gunzip -c /backups/$dump | psql -X -q -v ON_ERROR_STOP=1 --single-transaction -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" >/dev/null'"
  fi
  cat >"$UPD/ROLLBACK_FAILED" <<EOF_RB
A rollback failed at $(date -u +%FT%TZ): $1
It was going back from ${sha:-?} to the image set $from, restoring the database
from $dump ($DIR/$copy). The updater does nothing more until this is sorted out.${saved:+
The database as the failed version left it is saved in $DIR/$saved.}

Find the cause (journalctl -u ghostwriter-update, and $UPD/failed-*.log), fix it,
then finish the rollback with (preferred; it repeats what is left and checks it):
  sudo $SELF --retry-rollback

Only if that cannot work, by hand, in this order (leave the other services stopped):
$steps
and then let the updater compare the database with the dump, start the rest,
check it and record it (do not start the stack or edit the state yourself):
  sudo $SELF --mark-rolled-back
EOF_RB
  echo "THE ROLLBACK FAILED: $1. What to do is in $UPD/ROLLBACK_FAILED." >&2
  notify "Ghostwriter on $(hostname) needs attention: a rollback failed ($1). The updater has stopped, and the application services are stopped. See $UPD/ROLLBACK_FAILED on the Pi." || true
  # Recorded last: if even this write fails (a full disk), the next run comes
  # back here, since the rollback is still recorded as unfinished.
  st_set ROLLBACK_FAILED 1
}
# The keys of an unfinished step, and the arguments that clear them all.
CLEAR_PHASE=(PHASE "" PHASE_KIND "" PHASE_SHA "" PHASE_SET "" PHASE_FROM "" PHASE_DUMP "" PHASE_COPY "" PHASE_FP "" PHASE_AT ""
  PHASE_RESTORED "" PHASE_SAVED "")
# Record a finished rollback (also used by --mark-rolled-back).
finish_rollback() {
  local kind from sha v
  kind=$(st PHASE_KIND) from=$(st PHASE_FROM) sha=$(st PHASE_SHA)
  if [ "$kind" = manual ]; then
    # The version left behind is skipped, so nothing is kept for it.
    st_set CURRENT_SET "$from" CURRENT_SHA "$(st PREVIOUS_SHA)" CURRENT_VERSION "$(st PREVIOUS_VERSION)" \
      PREVIOUS_SET "" PREVIOUS_SHA "" PREVIOUS_VERSION "" LAST_DUMP "" LAST_COPY "" LAST_FP "" \
      ROLLBACK_FAILED "" "${CLEAR_PHASE[@]}"
  else
    st_set ROLLBACK_FAILED "" "${CLEAR_PHASE[@]}"
  fi
  rm -f "$UPD/ROLLBACK_FAILED"
  gc_sets
  v=$(st CURRENT_VERSION)
  echo "rolled back to ${v:-$(st CURRENT_SET)} (from ${sha:0:12}); every check passes"
}
# Go back to the image set PHASE_FROM and the dump PHASE_DUMP, as recorded in
# the state by whoever started the rollback. Safe to run again after a crash:
# what is not recorded as done is repeated. SAVED is set to the dump of the
# database as the failed version left it, if one was taken.
SAVED=""
do_rollback() {
  local from dump copy fp missing end base bk at age
  from=$(st PHASE_FROM) dump=$(st PHASE_DUMP) copy=$(st PHASE_COPY) fp=$(st PHASE_FP) SAVED=$(st PHASE_SAVED)
  [ -n "$from" ] && [ -n "$dump" ] || { rollback_failed "the state records no image set or dump to go back to"; return 1; }
  missing=$(set_missing "$from")
  [ -z "$missing" ] || { rollback_failed "the images to go back to are missing: $(tr '\n' ' ' <<<"$missing")"; return 1; }
  wait_for_pihole_update
  base=$(date +%s)
  if [ "$(st PHASE_RESTORED)" = 1 ]; then
    # Restored and checked before the run was cut short: the previous images may
    # have been serving since, so the restore is not repeated.
    echo "   the database was already restored from $copy and checked"
    use_set "$from"
  else
    # shellcheck disable=SC2086  # word splitting is intended
    quiet dc stop $APP_SERVICES || { rollback_failed "the application services did not stop"; return 1; }
    # The failed version may have served people for hours (a switch that only a
    # later run could check), so what it holds is saved before the restore, on
    # every attempt until a save succeeds. (A manual rollback saved first.)
    if [ "$(st PHASE_KIND)" = auto ] && [ -z "$SAVED" ]; then
      if bk=$(backup pre-rollback nomedia); then
        read -r _ SAVED _ <<<"$bk"
        st_set PHASE_SAVED "$SAVED"
        echo "   the database as the failed version left it is saved in $DIR/$SAVED"
      else
        at=$(st PHASE_AT); age=$(( $(date +%s) - ${at:-0} ))
        if [ "$age" -gt 3600 ] && [ "${ROLLBACK_WITHOUT_BACKUP:-0}" != 1 ]; then
          rollback_failed "the database could not be saved before the restore, and the failed version has been running for $((age / 3600)) h, so the restore would lose what was written since. To restore anyway: sudo ROLLBACK_WITHOUT_BACKUP=1 $SELF --retry-rollback"
          return 1
        fi
        if [ "$age" -gt 3600 ]; then
          echo "   could not save the database first; going on without it (ROLLBACK_WITHOUT_BACKUP=1)" >&2
        else
          echo "   could not save the database first; going on, since the failed version ran only $((age / 60)) min" >&2
        fi
      fi
    fi
    use_set "$from"
    clean_leftovers
    quiet dc_limited 600 up -d --pull never postgres redis || { rollback_failed "postgres and redis did not start on the previous images"; return 1; }
    end=$(($(mono) + 300))
    until [ "$(docker inspect -f '{{.State.Health.Status}}' "$(cid postgres)" 2>/dev/null)" = healthy ]; do
      [ "$(mono)" -lt "$end" ] || { rollback_failed "postgres did not become healthy on the previous image"; return 1; }
      sleep 5
    done
    echo "   restoring the database from $copy"
    restore_db "$dump" "$copy" "$fp" || { rollback_failed "the database restore failed"; return 1; }
    st_set PHASE_RESTORED 1
    echo "   the database matches the dump and its fingerprint"
  fi
  start_stack || { rollback_failed "the previous images did not start"; return 1; }
  stack_ok "$WAIT_TIMEOUT" new "$base" || { rollback_failed "the previous images started but fail the checks"; return 1; }
  finish_rollback
}

# Check what the switch put in place, and roll back if it fails. Returns 0 when
# the update is in place, 2 when the switch never happened (the old stack is
# running again and nothing was lost), 1 after a rollback.
settle() {
  local sha set from dump copy fp at reason="" logf cur new_django ran=0
  sha=$(st PHASE_SHA) set=$(st PHASE_SET) from=$(st PHASE_FROM) dump=$(st PHASE_DUMP) copy=$(st PHASE_COPY) fp=$(st PHASE_FP)
  at=$(st PHASE_AT)
  if ! cmp -s compose.override.yaml "$(set_file "$set")"; then
    if cmp -s compose.override.yaml "$(set_file "$from")"; then
      # Cut short before the override was replaced: the old images never
      # stopped being the stack's, and the database has not changed since.
      echo "the switch to $set never happened; starting the stack as it was"
      { start_stack && wait_ready "$WAIT_TIMEOUT"; } ||
        die "the stack does not come up again on the images it ran; it is as the cut-short run left it"
      st_set "${CLEAR_PHASE[@]}"
      return 2
    fi
    reason="the switch to the new images did not complete"
  elif ! wait_ready "$WAIT_TIMEOUT" new "${at:-0}"; then reason="the stack did not come up"
  elif ! gate_within 180; then reason="the stack came up but Ghostwriter does not work"; fi
  if [ -z "$reason" ]; then
    cur=$(st CURRENT_VERSION)
    st_set PREVIOUS_SET "$from" PREVIOUS_SHA "$(st CURRENT_SHA)" PREVIOUS_VERSION "$cur" \
      CURRENT_SET "$set" CURRENT_SHA "$sha" CURRENT_VERSION "$set" LAST_DUMP "$dump" LAST_COPY "$copy" LAST_FP "$fp" \
      "${CLEAR_PHASE[@]}"
    gc_sets
    [ "$PRUNE_HOURS" = 0 ] || docker builder prune -f --filter "until=${PRUNE_HOURS}h" >/dev/null 2>&1 || true
    echo "updated: ${cur:-the images that ran before} -> $set; every check passes"
    notify "Ghostwriter on $(hostname) updated: ${cur:-<adopted>} -> $set" || true
    return 0
  fi
  echo "$set failed after the update: $reason" >&2
  # A commit whose own containers ran and failed is skipped from now on. One
  # that never got its containers (the switch itself failed) may be retried.
  new_django=$(set_refs "$set" | grep "ghostwriter_django:" | head -1) || true
  if [ -n "$new_django" ] && [ "$(image_id_of django)" = "$(docker image inspect -f '{{.Id}}' "$new_django" 2>/dev/null)" ]; then
    ran=1
  fi
  # The verdict is recorded before anything else: a run cut short from here on
  # finishes the rollback, and never checks the failed images again.
  if [ "$ran" = 1 ]; then
    st_set PHASE rolling-back PHASE_KIND auto SKIPPED "$(skip_list_plus "$sha")"
    SKIPS=$(printf '%s\n%s\n' "$SKIPS" "$sha" | sed '/^$/d' | sort -u)
    echo "   ${sha:0:12} will not be installed again on this machine" >&2
  else
    st_set PHASE rolling-back PHASE_KIND auto
  fi
  logf="$UPD/failed-${sha:0:12}.log"
  { dc ps -a; echo; dc logs --no-color --timestamps --tail 200; } >"$logf" 2>&1 || true
  find "$UPD" -maxdepth 1 -name 'failed-*.log' -printf '%T@ %p\n' | sort -rn | tail -n +6 | cut -d' ' -f2- | xargs -r rm -f
  echo "   the stack's logs from the failed attempt: $logf" >&2
  echo "rolling back" >&2
  if do_rollback; then
    notify "Ghostwriter update on $(hostname) to $set failed: $reason. Rolled back; the database was restored from the dump taken just before.$( [ "$ran" = 0 ] || echo " The commit is skipped from now on.")${SAVED:+ The database as the failed version left it is saved in $DIR/$SAVED.}" || true
  fi
  return 1
}

# ---- unfinished work from an earlier run comes first ----
if [ "$(st ROLLBACK_FAILED)" = 1 ]; then
  case "$MODE" in
    retry-rollback)
      st_set ROLLBACK_FAILED ""
      rm -f "$UPD/ROLLBACK_FAILED"
      echo "retrying the rollback recorded in $STATE"
      do_rollback || exit 1
      exit 0 ;;
    mark-rolled-back)
      # After the steps in ROLLBACK_FAILED were done by hand: check the database
      # against the dump with nothing writing to it, then start, check, record.
      cmp -s compose.override.yaml "$(set_file "$(st PHASE_FROM)")" ||
        die "compose.override.yaml is not the image set $(st PHASE_FROM) the rollback was going back to"
      if [ "$(st PHASE_RESTORED)" != 1 ]; then
        # shellcheck disable=SC2086
        quiet dc stop $APP_SERVICES || die "could not stop the application services"
        if [ -n "$(st PHASE_FP)" ]; then
          now_fp=$(db_counts | sha256sum | cut -c1-64) || die "could not count the database's rows (is postgres running?)"
          [ "$now_fp" = "$(st PHASE_FP)" ] ||
            die "the database does not match the dump $(st PHASE_COPY); restore it again as $UPD/ROLLBACK_FAILED says, then run this again"
          echo "the database matches the dump and its fingerprint"
        else
          echo "warning: no fingerprint was recorded with this dump, so the database was not compared with it" >&2
        fi
        st_set PHASE_RESTORED 1
        printf '\nAt %s the database was compared with the dump and recorded as restored: do not restore it again.\n' \
          "$(date -u +%FT%TZ)" >>"$UPD/ROLLBACK_FAILED" 2>/dev/null || true
      fi
      base=$(date +%s)
      start_stack || die "the stack did not start (the restored database is recorded); fix that and run this again"
      stack_ok "$WAIT_TIMEOUT" new "$base" || die "the stack does not pass its checks yet (the restored database is recorded); fix that and run this again"
      finish_rollback
      exit 0 ;;
  esac
  cat "$UPD/ROLLBACK_FAILED" >&2 2>/dev/null || true
  die "an earlier rollback failed; see $UPD/ROLLBACK_FAILED"
fi
case "$MODE" in retry-rollback | mark-rolled-back) die "there is no failed rollback to finish" ;; esac
if [ "$MODE" = rollback ] && [ "$YES" != 1 ] && [ -n "$(st PHASE)" ]; then
  echo "note: an earlier run left unfinished work (PHASE $(st PHASE)); with --yes it is finished first"
elif [ "$MODE" != check ]; then
  pending=$(st PHASE)
  # With --rollback --yes, unfinished work is finished first; what to roll back
  # to may then differ from what was shown, so the run stops there.
  finished_first() { echo "an earlier run's unfinished work was finished first; run --rollback again to see what it would do now"; exit "$1"; }
  case "$(st PHASE)" in
    stopped)
      echo "the last run stopped the stack for a backup and was cut short; starting it again"
      { start_stack && wait_ready "$WAIT_TIMEOUT"; } || die "the stack does not come up again; it is as the cut-short run left it"
      st_set PHASE ""
      notify "Ghostwriter on $(hostname): a run was cut short while the stack was stopped for a backup. It is running again; nothing else changed." || true ;;
    switching)
      if skipped "$(st PHASE_SHA)"; then
        echo "the last update to $(st PHASE_SET) had already failed when it was cut short; finishing its rollback"
        st_set PHASE rolling-back PHASE_KIND auto
      else
        echo "the last update to $(st PHASE_SET) was cut short before its checks; checking it now"
        start_stack || true
        rc=0; settle || rc=$?
        [ "$rc" = 0 ] || [ "$rc" = 2 ] || { [ "$MODE" != rollback ] || finished_first 1; exit 1; }
      fi ;;
  esac
  if [ "$(st PHASE)" = rolling-back ]; then
    kind=$(st PHASE_KIND) set=$(st PHASE_SET)
    echo "the last run was cut short while rolling back; finishing the rollback"
    do_rollback || exit 1
    if [ "$kind" = manual ]; then
      notify "Ghostwriter on $(hostname): a rollback by hand was cut short, and a later run finished it." || true
      # The nightly run carries on with its usual work and checks.
      [ "$MODE" != rollback ] || finished_first 0
      [ "$MODE" = update ] || exit 0
    else
      notify "Ghostwriter update on $(hostname) to ${set:-?} failed and was rolled back. The run was cut short, and a later run finished the rollback; the database was restored from the dump taken just before.${SAVED:+ The database as the failed version left it is saved in $DIR/$SAVED.}" || true
      [ "$MODE" != rollback ] || finished_first 0
      exit 1
    fi
  fi
  [ -z "$(st PHASE)" ] || die "unknown PHASE in $STATE"
  [ "$MODE" != rollback ] || [ -z "$pending" ] || finished_first 0
fi
# Every run, nightly or not, says so if the stack is down. A stack still
# starting (after a reboot) gets a few minutes.
ensure_up() {
  wait_ready 300 || die "the stack is not running normally (above), and the updater did not stop it. Start it with: cd $DIR && sudo docker compose -p $PROJECT up -d --pull never"
}
if [ "$MODE" = resume ]; then
  ensure_up
  echo "nothing left unfinished, and the stack is running"
  exit 0
fi

# ---- manual rollback ----
if [ "$MODE" = rollback ]; then
  prev=$(st PREVIOUS_SET) dump=$(st LAST_DUMP) copy=$(st LAST_COPY) fp=$(st LAST_FP)
  [ -n "$prev" ] && [ -n "$dump" ] || die "there is no previous version with a dump recorded to roll back to"
  missing=$(set_missing "$prev")
  [ -z "$missing" ] || die "the previous images are no longer on this machine ($(tr '\n' ' ' <<<"$missing")); nothing was changed"
  dc exec -T postgres gzip -t "/backups/$dump" 2>/dev/null || gzip -t "$copy" 2>/dev/null ||
    die "the dump $copy is missing or damaged; nothing was changed"
  cur_ver=$(st CURRENT_VERSION) prev_ver=$(st PREVIOUS_VERSION)
  echo "This goes back from ${cur_ver:-?} to ${prev_ver:-the images that ran before the first update}, and restores"
  echo "the database from the dump taken just before ${cur_ver:-?} was installed ($copy)."
  echo "Everything written to Ghostwriter since then is lost (a dump of it is saved first); media files are kept."
  [ "$YES" = 1 ] || { echo "add --yes to go ahead"; exit 0; }
  wait_for_pihole_update
  st_set PHASE stopped
  # shellcheck disable=SC2086
  quiet dc stop $APP_SERVICES
  if ! bk=$(backup pre-rollback); then
    if start_stack && wait_ready "$WAIT_TIMEOUT"; then
      st_set PHASE ""
      die "could not save the current database first; the stack was started again and nothing was changed"
    fi
    die "could not save the current database first, and the stack did not start again; the next run retries the start"
  fi
  read -r _ pre _ <<<"$bk"
  echo "the current database is saved in $DIR/$pre"
  sha=$(st CURRENT_SHA)
  skips=$(st SKIPPED)
  [ -z "$sha" ] || skips=$(skip_list_plus "$sha")
  st_set PHASE rolling-back PHASE_KIND manual PHASE_SHA "$sha" PHASE_FROM "$prev" PHASE_DUMP "$dump" \
    PHASE_COPY "$copy" PHASE_FP "$fp" SKIPPED "$skips"
  do_rollback || exit 1
  [ -z "$sha" ] || echo "${sha:0:12} is skipped from now on (SKIPPED in $STATE)."
  notify "Ghostwriter on $(hostname) was rolled back by hand: ${cur_ver:-?} -> ${prev_ver:-earlier images}" || true
  exit 0
fi

check_report() { # the last line of --check
  if stack_ok 30; then echo "the running stack passes every check"; exit 0; fi
  echo "the running stack FAILS the checks above"; exit 1
}

# ---- which commit should run ----
# The checkout is the build context, and COPY keeps file modes: it must be
# readable by the non-root users the images run as.
if [ ! -d "$SRC/.git" ]; then
  rm -rf "$SRC"
  (umask 022; git clone --quiet --filter=blob:none --no-checkout "$REPO_URL" "$SRC") || die "could not clone $REPO_URL"
fi
git -C "$SRC" remote set-url origin "$REPO_URL"
case "$TRACK" in
  branch:*)
    b=${TRACK#branch:}
    git -C "$SRC" fetch --quiet --filter=blob:none origin "+refs/heads/$b:refs/remotes/origin/$b" ||
      die "could not fetch branch $b from $REPO_URL"
    target=$(git -C "$SRC" rev-parse --verify --quiet "refs/remotes/origin/$b^{commit}") || die "branch $b not found"
    what="$b"
    ;;
  tag:*)
    # --prune-tags: a tag deleted on GitHub (an approval taken back) disappears here too.
    git -C "$SRC" fetch --quiet --filter=blob:none --force --prune --prune-tags --tags origin ||
      die "could not fetch tags from $REPO_URL"
    t=$(git -C "$SRC" tag -l "${TRACK#tag:}" --sort=-v:refname | head -1)
    if [ -z "$t" ]; then
      echo "no tag matches ${TRACK#tag:} yet; nothing to install"
      [ "$MODE" != check ] || check_report
      ensure_up; ping_hc; exit 0
    fi
    target=$(git -C "$SRC" rev-parse --verify --quiet "refs/tags/$t^{commit}") || die "tag $t has no commit"
    what="tag $t"
    ;;
esac
cur_sha=$(st CURRENT_SHA)
cur_ver=$(st CURRENT_VERSION)
subject=$(git -C "$SRC" log -1 --format=%s "$target" | tr -cd '[:print:]' | head -c 120) || subject="?"
now=$(date +%s)

if [ "$MODE" = check ]; then
  echo "stack:     $DIR (project $PROJECT)"
  echo "installed: ${cur_ver:-unknown (not installed by this script yet)} ${cur_sha:+(${cur_sha:0:12})}"
  echo "tracking:  $what at ${target:0:12}: $subject"
  if [ -n "$(st PREVIOUS_SET)" ]; then
    if [ -z "$(set_missing "$(st PREVIOUS_SET)")" ] && [ -n "$(st LAST_COPY)" ] && [ -f "$(st LAST_COPY)" ]; then
      echo "previous:  $(st PREVIOUS_SET) (kept for --rollback)"
    else
      echo "previous:  $(st PREVIOUS_SET) (--rollback is not possible: its images or its dump are gone)"
    fi
  fi
  [ -z "$(st PHASE)" ] || echo "unfinished: $(st PHASE) (the next update run finishes it)"
fi

if [ "$target" = "$cur_sha" ]; then
  echo "up to date: ${cur_ver:-$what} (${target:0:12})"
  [ "$MODE" != check ] || check_report
  ensure_up; ping_hc; exit 0
fi
if skipped "$target"; then
  echo "not installing ${target:0:12}: it is skipped (it failed here before, was rolled back, or is a SKIP_SHA)."
  echo "Staying on ${cur_ver:-the running images}. To try it again, remove it from SKIPPED in $STATE and from updater.env."
  [ "$MODE" != check ] || check_report
  ensure_up; ping_hc; exit 0
fi
if [ -n "$cur_sha" ] && [ "$ALLOW_DOWNGRADE" != 1 ] &&
   ! git -C "$SRC" merge-base --is-ancestor "$cur_sha" "$target" 2>/dev/null; then
  die "${target:0:12} is not a descendant of the installed ${cur_sha:0:12} (history rewritten, or an older commit).
  Refusing to move to it; run once with ALLOW_DOWNGRADE=1 in the environment if that is intended."
fi
# The soak window counts from when this machine first saw the commit (not the
# commit's own date, which whoever pushed it chooses), and, when NOTIFY_URL is
# set, from when the notice about it was delivered.
if [ "$(st SEEN_SHA)" != "$target" ]; then
  if [ "$MODE" = check ]; then
    seen=$now
  else
    if [ "$MIN_AGE" -gt 0 ]; then
      notify "New Ghostwriter fork commit on $what: ${target:0:12}
Subject (from the commit): $subject
$(hostname) installs it in about $MIN_AGE h. To stop it:
sudo sh -c 'echo SKIP_SHA=$target >> $DIR/updater.env'" ||
        die "the notice about the new commit ${target:0:12} could not be delivered; its soak starts once it is"
    fi
    st_set SEEN_SHA "$target" SEEN_AT "$now"
    seen=$now
  fi
else
  seen=$(st SEEN_AT)
fi
age_h=$(( (now - seen) / 3600 ))
if [ "$age_h" -lt "$MIN_AGE" ]; then
  echo "${target:0:12} was first seen here ${age_h} h ago; it is installed once it is ${MIN_AGE} h old (MIN_SOURCE_AGE_HOURS)."
  [ "$MODE" != check ] || check_report
  ensure_up; ping_hc; exit 0
fi
if [ "$MODE" = check ]; then
  echo "due: the next run builds and installs ${target:0:12}"
  check_report
fi

# A broken stack would fail the checks after any update, and the new commit
# would be blamed. Find out now, before an hour of building.
stack_ok 60 || die "the running stack fails the checks above. That is not the new commit's fault; not updating."

# ---- what to build: read from git, never through the filesystem ----
for f in VERSION compose/production/django/Dockerfile compose/production/hasura/Dockerfile compose/production/collab-server/Dockerfile; do
  mode=$(git -C "$SRC" ls-tree "$target" -- "$f" | awk '{print $1}')
  [ "$mode" = 100644 ] || die "$f at ${target:0:12} is not a regular file (mode ${mode:-missing}); not building it"
done
ver=$(git -C "$SRC" show "$target:VERSION" | head -1 | tr -d '[:space:]') || die "could not read VERSION at ${target:0:12}"
[[ "$ver" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "VERSION at ${target:0:12} is not vX.Y.Z"
tag="$ver-g${target:0:12}"
(umask 022; git -C "$SRC" -c advice.detachedHead=false checkout --quiet --force --detach "$target" &&
  git -C "$SRC" clean -fdxq) || die "checkout of $target failed"
[ "$(git -C "$SRC" rev-parse HEAD)" = "$target" ] || die "the checkout is not at $target"
unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0
[ -n "$(find "$SRC/manage.py" "$SRC/hasura-docker" -maxdepth 0 -perm -o=r)" ] ||
  die "the checkout in $SRC is not world-readable; remove $SRC and run again"
free_gb() { df -P -B1 "$1" | awk 'NR==2 {printf "%d", $4 / 1073741824}'; }
root=$(docker info -f '{{.DockerRootDir}}') || die "docker info failed"
[ "$(free_gb "$root")" -ge "$MIN_FREE_GB" ] || die "only $(free_gb "$root") GB free under $root; the build needs $MIN_FREE_GB GB (MIN_FREE_GB)"
[ "$(free_gb "$DIR")" -ge 1 ] || die "less than 1 GB free for $DIR/backups"

# The updater itself is never replaced automatically: it runs as root here.
new_self="$SRC/fork/pi-updater/ghostwriter-update.sh"
if [ -f "$new_self" ] && [ ! -L "$new_self" ] && ! cmp -s "$new_self" "$SELF"; then
  inst="sudo $SRC/fork/pi-updater/install.sh --dir $DIR"
  echo "note: the fork ships a different ghostwriter-update.sh; install it with: $inst"
  if [ "$(st SELF_NOTIFIED)" != "$target" ]; then
    if notify "The fork at ${target:0:12} ships a different ghostwriter-update.sh than the one installed in $DIR on $(hostname). Updates keep working with the installed one. To install the new one: $inst"; then
      st_set SELF_NOTIFIED "$target"
    fi
  fi
fi

declare -A NEWREF=()
# Upstream images first: they are quick, and a PostgreSQL major upgrade stops
# the update before an hour of building.
for k in postgres redis nginx; do
  repo="${PREFIX}$k"
  docker pull -q "$repo:$ver" >/dev/null 2>"$GWU_WORK/pull.err" ||
    { cat "$GWU_WORK/pull.err" >&2; die "could not pull $repo:$ver; nothing was changed"; }
  dig=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$repo:$ver" | sed -n "s|^$repo@||p" | head -1) || true
  [[ "$dig" =~ ^sha256:[0-9a-f]{64}$ ]] || die "no registry digest for $repo:$ver"
  NEWREF[$k]="$repo:$ver@$dig"
done
# A new PostgreSQL major version cannot open the old data directory; that
# upgrade (dump and restore into a new volume) is a job for a person.
pgmajor() { docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$1" | sed -n 's/^PG_MAJOR=//p'; }
old_img=$(image_id_of postgres) || old_img=""
old_pg=""
if [ -n "$old_img" ]; then old_pg=$(pgmajor "$old_img") || die "could not inspect the running postgres image"; fi
new_pg=$(pgmajor "${NEWREF[postgres]}") || die "could not inspect ${NEWREF[postgres]}"
if [ -n "$old_pg" ] && [ "$old_pg" != "$new_pg" ]; then
  die "$ver moves PostgreSQL from $old_pg to ${new_pg:-unknown}. Upgrade the database by hand (dump, new volume, restore); not updating."
fi

echo "building ${target:0:12} as $tag: $subject"
build_start=$(mono)
for k in django hasura collab; do
  case "$k" in
    django) df_=compose/production/django/Dockerfile; n=ghostwriter_django ;;
    hasura) df_=compose/production/hasura/Dockerfile; n=ghostwriter_hasura ;;
    collab) df_=compose/production/collab-server/Dockerfile; n=ghostwriter_collab_server ;;
  esac
  name="$LOCAL_REG/$n:$tag"
  start=$(mono)
  if ! docker build --pull --progress=plain -f "$SRC/$df_" -t "$name" \
       --label "org.opencontainers.image.revision=$target" \
       --label "org.opencontainers.image.source=$REPO_URL" \
       --label "org.opencontainers.image.version=$tag" "$SRC" >"$GWU_WORK/build-$k.log" 2>&1; then
    tail -n 30 "$GWU_WORK/build-$k.log" >&2
    die "building the $k image failed; nothing was changed (the next run tries again)"
  fi
  [ "$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$name")" = "$target" ] ||
    die "the $k image does not carry revision $target"
  echo "   $name built in $(($(mono) - start)) s"
  NEWREF[$k]=$name
done
# Leave enough of the run's time for the switch and a rollback; if the build
# took too long, the next run switches with these images (rebuilt from cache).
# After the build come, at worst: two waits for Pi-hole's updater (1800 s each),
# the second check (300), the backup (600), two compose ups (WAIT + 600 each),
# settle's and the rollback's checks (WAIT + STABLE + 180 each), the dump before
# the restore (600), postgres starting on the old image (900) and the restore (600).
reserve=$((2 * 1800 + 300 + 600 + 2 * (WAIT_TIMEOUT + 600) + 2 * (WAIT_TIMEOUT + STABLE + 180) + 600 + 900 + 600))
if [ "$BUDGET" -gt 0 ] && [ $(($(mono) - RUN_START + reserve)) -gt "$BUDGET" ]; then
  echo "the build took $(($(mono) - build_start)) s, which leaves too little of the run's time to switch safely; the next run switches"
  ensure_up; ping_hc; exit 0
fi
for k in "${!NEWREF[@]}"; do echo "$k ${NEWREF[$k]}"; done | write_set "$tag" "$ver, fork commit $target ($(date -u +%FT%TZ))"
docker compose --project-name "$PROJECT" -f compose.yaml -f "$(set_file "$tag")" config -q ||
  die "docker compose rejects the new image set"

# ---- back up, switch, check ----
wait_for_pihole_update
stack_ok 60 || die "the running stack stopped passing its checks during the build; not updating."
from=$(st CURRENT_SET)
if [ -z "$from" ] || [ ! -f "$(set_file "$from")" ]; then
  from="adopted-$(date -u +%Y%m%dT%H%M%SZ)"
  snapshot_set "$from" || die "could not record the running images"
  st_set CURRENT_SET "$from"
fi
st_set PHASE stopped
# shellcheck disable=SC2086
quiet dc stop $APP_SERVICES
if ! bk=$(backup "${cur_ver:-adopted}"); then
  if start_stack && wait_ready "$WAIT_TIMEOUT"; then
    st_set PHASE ""
    die "the backup failed; the old stack was started again and nothing else changed"
  fi
  die "the backup failed, and the old stack did not start again; the next run retries the start"
fi
read -r dump copy fp <<<"$bk"
echo "database saved: $DIR/$copy$([ "$BACKUP_MEDIA" = 0 ] || echo " (and the media volume)")"
st_set PHASE switching PHASE_KIND auto PHASE_SHA "$target" PHASE_SET "$tag" PHASE_FROM "$from" \
  PHASE_DUMP "$dump" PHASE_COPY "$copy" PHASE_FP "$fp" PHASE_AT "$(date +%s)"
use_set "$tag"
echo "switching: ${cur_ver:-the running images} -> $tag"
start_stack || echo "   docker compose up reported an error; checking what runs" >&2
if settle; then ping_hc; exit 0; fi
exit 1
