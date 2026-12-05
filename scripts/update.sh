#!/usr/bin/env bash
# CVEngine updater: brings a running install to the latest master without losing work.
#
# It fetches the new code and builds images while everything keeps running, pauses the scheduler
# and the workers' queue consumers, lets active tasks finish, applies migrations, recreates the
# application containers, and waits until the site, every worker queue and the scheduler answer.
# It never stops host services, never replaces the database or Redis, and never deletes a volume.
#
# Usage: scripts/update.sh [--check] [--stop-scans] [--force] [--sentinels internal|both|external] [--help]
#   --check       Preflight only. Shows the Compose layout, port owners, database volumes, workers
#                 and scans, and says whether an update can run now. Changes nothing.
#   --stop-scans  Stop running and queued discovery scans cleanly instead of waiting for them,
#                 and queue them again once the update is done.
#   --force       Do not wait for anything: stop discovery scans (and queue them again afterwards, as
#                 --stop-scans), stop the workers without draining them, then migrate and restart. A
#                 worker that cannot be inspected or paused does not stop the update. Any other task
#                 running at that moment is lost and runs again only when its schedule next fires. The
#                 database, Redis and volumes are still never replaced, and a failed migration still stops.
#
#   --sentinels PLAN  Which scanners run, the three choices install.sh asks: internal (the built-in scanner only), both (your Sentinels and the built-in
#                     scanner), external (your own Sentinels only: the built-in scanner is removed). The same as CVENGINE_INSTALL_SENTINELS=PLAN in the
#                     environment. Without it nothing is asked and nothing waits: the host-size rule gives a host under 7 GB a 1g scanner limit when
#                     SCANNER_MEM_LIMIT is not set, and a scanner is never removed without an answer (docs/UPGRADE.md, "From the command line").
#                     The Update button in Settings > Updates asks the same question in a dialog and hands the answer to the updater.
#
# Settings, from the environment or the same keys in .env:
#   CVENGINE_COMPOSE_FILES         Compose files, comma separated (default docker-compose.yml).
#                                  For example: docker-compose.yml,docker-compose.override-host.yml
#   CVENGINE_COMPOSE_ENV_FILE      Compose --env-file, for example .env.production
#   CVENGINE_COMPOSE_PROJECT       Compose project name (-p)
#   CVENGINE_UPDATE_DRAIN_SECONDS  Longest wait for active tasks, 1 to 10800 (default 10800)
#   CVENGINE_UPDATE_RESTARTABLE_TASKS  Active tasks the drain does not wait for; the worker stop ends them and they resume from their
#                                  watermark (default recover_cve_feed_window,backfill_cve_now_feed)
#   CVENGINE_UPDATE_READY_SECONDS  Longest wait for readiness, 1 to 900 (default 600)
#   CVENGINE_UPDATE_POLL_SECONDS   Pause between checks while waiting, in seconds (default 5; the tests use a shorter one)
#   CVENGINE_UPDATE_STOP_SCANS=1   Same as --stop-scans
#   CVENGINE_UPDATE_MISSING_POLLS  Drain polls in a row a worker may miss before it counts as gone (default 12)
#   CVENGINE_UPDATE_BACKUPS        Database dumps to keep, taken just before the migrations (default 3; 0 takes none). A dump that fails stops
#                                  the update before the database is touched. They are in .git/cvengine-update/backups.
#   CVENGINE_UPDATE_REQUIRE_SIGNED 1 refuses a commit that `git verify-commit` does not accept (needs the signer's key in the keyring of the
#                                  user running this; default 0)
# CVENGINE_COMPOSE_FILE (a single file) is still accepted.
set -Eeuo pipefail

self_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$self_dir/.." && pwd)
[[ -d $repo_root/web ]] || repo_root=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
cd "$repo_root"
# root (cron, a systemd unit) in a checkout owned by whoever cloned it: git refuses it ("dubious ownership") unless this one is named. Root
# already runs this checkout's scripts, so naming it adds no trust.
export GIT_CONFIG_COUNT=$(( ${GIT_CONFIG_COUNT:-0} + 1 ))
export "GIT_CONFIG_KEY_$((GIT_CONFIG_COUNT - 1))=safe.directory" "GIT_CONFIG_VALUE_$((GIT_CONFIG_COUNT - 1))=$PWD"
self="$repo_root/scripts/update.sh"
started_at=$SECONDS

usage() { sed -n '2,/^set -Eeuo/p' "$self" | sed '$d' | sed -E 's/^# ?//'; }

check_only=0
after_fetch=0
stop_scans=0
force=0
sentinel_plan=${CVENGINE_INSTALL_SENTINELS:-}
while (( $# )); do
    arg=$1; shift
    case $arg in
        --check) check_only=1 ;;
        --stop-scans) stop_scans=1 ;;
        --force) force=1; stop_scans=1 ;;
        --after-fetch) after_fetch=1 ;;
        --sentinels) (( $# )) || { echo "--sentinels needs internal, both or external." >&2; exit 2; }; sentinel_plan=$1; shift ;;
        --sentinels=*) sentinel_plan=${arg#--sentinels=} ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $arg" >&2; usage >&2; exit 2 ;;
    esac
done
case $sentinel_plan in ''|internal|both|external) ;; *) echo "--sentinels (CVENGINE_INSTALL_SENTINELS) must be internal, both or external, not '$sentinel_plan'." >&2; exit 2 ;; esac
forward_args=()
(( stop_scans )) && forward_args+=(--stop-scans)
(( force )) && forward_args+=(--force)
[[ -z $sentinel_plan ]] || forward_args+=(--sentinels "$sentinel_plan")

from_commit=${CVENGINE_UPDATE_FROM:-unknown}
from_sha=${CVENGINE_UPDATE_FROM_SHA:-}
database_migrated=0
images_built=0  # 1 once this update's images exist: from then on the commands that load the application run in them (celery_cli, web_python)
# The fetched script runs preflight again before it reaches the migration path. If any of those
# checks fail, put the checkout back before the old containers read new bind-mounted code.
revert_unmigrated() {
    (( database_migrated )) && return 0
    [[ -n $from_sha ]] || return 0
    [[ $(git rev-parse HEAD 2>/dev/null) != "$from_sha" ]] || return 0
    if git reset --keep "$from_sha" >/dev/null 2>&1; then
        echo "Returned the checkout to $from_commit because the update stopped before the database was migrated." >&2
    else
        echo "Could not return the checkout to $from_commit; run: git reset --keep $from_sha" >&2
    fi
}
if (( after_fetch )); then
    trap 'code=$?; trap - EXIT; (( code == 0 )) || revert_unmigrated; exit "$code"' EXIT
fi

die() {
    echo "ERROR: $*" >&2
    [[ -z ${diagnostic_log:-} || ! -s $diagnostic_log ]] || echo "Command diagnostics: $diagnostic_log (private; review before sharing)." >&2
    exit 1
}
step() { echo; echo "==> $*"; }

# Pause between checks while waiting for workers and readiness. Five seconds is right for a real update; the tests lower it.
poll_seconds=${CVENGINE_UPDATE_POLL_SECONDS:-5}
[[ $poll_seconds =~ ^[0-9]+([.][0-9]+)?$ ]] && [[ $poll_seconds != *[1-9]* ]] && poll_seconds=5  # 0 would busy-loop
[[ $poll_seconds =~ ^[0-9]+([.][0-9]+)?$ ]] || die 'CVENGINE_UPDATE_POLL_SECONDS must be a number of seconds.'
failure() {
    local status=$?
    trap - ERR
    echo "Update failed at $(git rev-parse --short HEAD 2>/dev/null || echo unknown). No database rollback was attempted." >&2
    [[ -z ${diagnostic_log:-} || ! -s $diagnostic_log ]] || echo "Command diagnostics: $diagnostic_log (private; review before sharing)." >&2
    if declare -p compose >/dev/null 2>&1; then
        "${compose[@]}" ps >&2 || true
    fi
    exit "$status"
}
trap failure ERR

# A setting from the environment, else the last matching line of .env. .env is never sourced.
setting() {
    local name=$1 value=${!1:-}
    if [[ -z $value && -f .env ]]; then
        value=$(grep -E "^${name}=" .env 2>/dev/null | tail -n1 | cut -d= -f2- | tr -d '\r') || value=''
        value=${value#[\"\']}; value=${value%[\"\']}
    fi
    printf '%s' "$value"
}

for command in git docker flock curl python3; do
    command -v "$command" >/dev/null || die "Missing command: $command"
done
[[ -f .env ]] || die "Missing .env in $(pwd)."
[[ -d web ]] || die "Run this script from a CVEngine checkout."
(( stop_scans )) || [[ $(setting CVENGINE_UPDATE_STOP_SCANS) != 1 ]] || { stop_scans=1; forward_args+=(--stop-scans); }

# The Compose layout: every file, plus the env file and project name when the install uses them.
compose_files=$(setting CVENGINE_COMPOSE_FILES)
[[ -n $compose_files ]] || compose_files=$(setting CVENGINE_COMPOSE_FILE)
compose=(docker compose)
compose_env_file=$(setting CVENGINE_COMPOSE_ENV_FILE)
compose_project=$(setting CVENGINE_COMPOSE_PROJECT)
# With no files named, the update recreates the stack the way the running one was started (an overlay that moves a published port, an env
# file), the same as the in-app updater does; recreating it from docker-compose.yml alone can take a host with a proxy of its own down.
if [[ -z $compose_files ]]; then
    running_web=$(docker ps -a --filter "label=com.docker.compose.project.working_dir=$(pwd)" --filter "label=com.docker.compose.service=web" --format '{{.ID}}' 2>/dev/null | head -n1) || running_web=''
    if [[ -n $running_web ]]; then
        labels=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$running_web" 2>/dev/null) || labels=''
        for path in ${labels//,/ }; do
            file=$(basename "$path")
            [[ $file =~ ^[A-Za-z0-9._-]+\.ya?ml$ && -f $file && $(dirname "$path") == "$(pwd)" ]] ||
                die "The running stack was started with $path, which is not a Compose file in $(pwd). Set CVENGINE_COMPOSE_FILES (and CVENGINE_COMPOSE_ENV_FILE) in .env to the files it uses."
            compose_files="${compose_files:+$compose_files,}$file"
        done
        if [[ -n $compose_files ]]; then
            if [[ -z $compose_env_file ]]; then
                compose_env_file=$(basename "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.environment_file"}}' "$running_web" 2>/dev/null)" 2>/dev/null || true)
                [[ -f $compose_env_file ]] || compose_env_file=''
            fi
            [[ -n $compose_project ]] || compose_project=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$running_web" 2>/dev/null || true)
            echo "Using the Compose layout the running stack was started with: $compose_files${compose_env_file:+ (env file $compose_env_file)}."
        fi
    fi
fi
[[ -n $compose_files ]] || compose_files=docker-compose.yml
if [[ -n $compose_env_file ]]; then
    [[ $compose_env_file =~ ^[A-Za-z0-9._-]+$ && -f $compose_env_file ]] ||
        die 'CVENGINE_COMPOSE_ENV_FILE must name an existing file in the repository root.'
    compose+=(--env-file "$compose_env_file")
fi
if [[ -n $compose_project ]]; then
    [[ $compose_project =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die 'CVENGINE_COMPOSE_PROJECT must be a lowercase Compose project name.'
    compose+=(-p "$compose_project")
fi
dev_stack=0
file_names=()
IFS=', ' read -r -a requested_files <<< "${compose_files//:/,}"
for file in "${requested_files[@]}"; do
    [[ -n $file ]] || continue
    [[ $file =~ ^[A-Za-z0-9._-]+\.ya?ml$ && -f $file ]] ||
        die "Compose file '$file' must be a .yml file in the repository root (CVENGINE_COMPOSE_FILES)."
    [[ $file == docker-compose.dev.yml ]] && dev_stack=1
    compose+=(-f "$file")
    file_names+=("$file")
done
(( ${#file_names[@]} )) || die 'No Compose file selected.'

[[ "$(git branch --show-current)" == master ]] || die "Checkout must be on master."
[[ -z "$(git status --porcelain --untracked-files=no)" ]] ||
    die "Tracked files have local changes; commit or stash them first."
# Older installations tracked .env. Do not let a pull remove their configuration.
if git ls-files --error-unmatch .env >/dev/null 2>&1; then
    die ".env is still tracked; migrate it using scripts/apply-update.sh first."
fi
docker info >/dev/null
docker compose version >/dev/null

# Run a Django snippet in the web container. Prints nothing when web is not running.
web_python() {
    local code=$1; shift
    [[ -n $("${compose[@]}" ps -q --status running web 2>/dev/null) ]] || return 0
    if (( images_built )); then
        "${compose[@]}" run --rm --no-deps -T "$@" --entrypoint python3 web manage.py shell -c "$code" 2>>"${diagnostic_log:-/dev/null}" || true
    else
        "${compose[@]}" exec -T "$@" web python3 manage.py shell -c "$code" 2>>"${diagnostic_log:-/dev/null}" || true
    fi
}

# Celery's command line, run in a throwaway container of the image built for this update. The checkout is fast-forwarded before the build and ./web is
# bind-mounted, so the running (old) containers already read the NEW code on their old image; the CLI imports the whole application (cvengine.tasks
# loads every installed app), so inside a running old container it dies on whatever the new code needs and the old image lacks (1.3.x to 1.4:
# ModuleNotFoundError cvengine_scanner) and every inspection reads as "worker state unknown". The one-off container has an image and code that agree,
# and asks the same broker, so it sees the same workers. A worker that cannot be inspected still fails the command: nothing here hides an error.
celery_cli() { "${compose[@]}" run --rm --no-deps -T --entrypoint celery celery -A cvengine.tasks "$@"; }

# consumer_control add_consumer|cancel_consumer WORKER QUEUE. A worker busy with CPU work (the correlation and template passes right
# after it starts) can miss a short reply window, so it is asked up to three times with a longer wait each time. Both commands are safe
# to repeat: a worker that already stopped (or started) consuming the queue just says so.
consumer_control() {
    local verb=$1 worker=$2 queue=$3 wait
    for wait in 5 15 30; do
        celery_cli control -j -t "$wait" -d "$worker" "$verb" "$queue" \
            >/dev/null 2>>"${diagnostic_log:-/dev/null}" && return 0
        echo "No reply from $worker to $verb $queue within ${wait}s." >>"${diagnostic_log:-/dev/null}"
    done
    return 1
}

scan_count_code=$(cat <<'PY'
from startScan.models import ScanHistory
print("SCANS", ScanHistory.objects.filter(scan_status=1).count(), ScanHistory.objects.filter(scan_status=-1).count())
PY
)

# Snapshot running and queued discovery scans with their bbot mode, then stop them through the
# app's own stop path: the stop flag ends each scanner cleanly and frees its memory and claims.
scan_stop_code=$(cat <<'PY'
import base64, json
from django.contrib.auth import get_user_model
from agentapi.services import _abort_scan
from cvengine.celery import app
from startScan.models import ScanActivity, ScanHistory
modes = {}
def note(args):
    if args:
        modes[int(args[0])] = args[1] if len(args) > 1 else None
try:
    with app.connection_for_read() as conn:
        for raw in conn.default_channel.client.lrange("discovery_queue", 0, -1):
            message = json.loads(raw)
            if str(message.get("headers", {}).get("task", "")).endswith("run_bbot_discovery"):
                note(json.loads(base64.b64decode(message["body"]))[0])
except Exception:
    pass
try:
    for tasks in (app.control.inspect(timeout=5).active() or {}).values():
        for task in tasks:
            if str(task.get("name", "")).endswith("run_bbot_discovery"):
                note(task.get("args") or [])
except Exception:
    pass
user = get_user_model().objects.filter(is_superuser=True).order_by("id").first()
rows = []
for scan in ScanHistory.objects.filter(scan_status__in=(-1, 1)).select_related("domain").order_by("id"):
    if ScanActivity.objects.filter(scan_of=scan, name="bbot_discovery").exists():
        rows.append({"scan": scan.id, "domain": scan.domain_id, "mode": modes.get(scan.id)})
    _abort_scan(scan, user)
print("REQUEUE_JSON " + json.dumps(rows))
PY
)

scan_requeue_code=$(cat <<'PY'
import json, os
from collections import defaultdict
from cveFeed.discovery import start_discoveries
from targetApp.models import Domain
by_mode = defaultdict(list)
for row in json.loads(os.environ["CVENGINE_REQUEUE"]):
    domain = Domain.objects.filter(id=row["domain"]).first()
    if domain:
        by_mode[row.get("mode") or "standard"].append(domain)
queued = sum(len(start_discoveries(domains, mode=mode, quiet=True)) for mode, domains in by_mode.items())
print("REQUEUED", queued)
PY
)
# Pending scan work is host-private; a writable web mount must not control
# files that the host updater reads and rewrites as its own user.
requeue_file=$(git rev-parse --git-path cvengine-update/requeue.json)

# Published host ports that something other than Docker already holds, from the Compose config
# and the kernel's listening sockets. One line per conflict: service, address, port, owner.
port_conflicts() {
    command -v ss >/dev/null || { echo 'Note: ss is not installed; skipped the port ownership check.'; return 0; }
    local config listeners
    config=$("${compose[@]}" config --format json 2>>"${diagnostic_log:-/dev/null}") || return 0
    listeners=$(ss -ltnpH 2>/dev/null) || listeners=''
    # Run as an ordinary user (a member of the docker group), ss cannot name the process behind docker's own listeners: those say "an unknown
    # process" and must not be taken for a stranger. The ports Docker itself publishes are known from docker, whoever runs this.
    local docker_ports project own_ports=''
    docker_ports=$(docker ps --format '{{.Ports}}' 2>/dev/null) || docker_ports=''
    # With "userland-proxy": false in daemon.json there is no docker-proxy: dockerd holds the published port itself (or nothing listens and
    # the kernel forwards it), so ss names dockerd. A port that a running container of THIS Compose project publishes is ours either way.
    project=$(printf '%s' "$config" | python3 -c 'import json, sys
try: print(json.load(sys.stdin).get("name") or "")
except ValueError: pass' 2>/dev/null) || project=''
    if [[ -n $project ]]; then
        own_ports=$(docker ps --filter "label=com.docker.compose.project=$project" --format '{{.Ports}}' 2>/dev/null) || own_ports=''
    fi
    printf '%s\0%s\0%s\0%s' "$config" "$listeners" "$docker_ports" "$own_ports" | python3 -c '
import json, re, sys
config, listeners, docker_ports, own_ports = sys.stdin.buffer.read().split(b"\0", 3)
docker_published = set(re.findall(r"(\d+)->\d+/", docker_ports.decode(errors="replace")))
# (host address, port) pairs the project publishes, from entries like 0.0.0.0:443->443/tcp or [::]:443->443/tcp
own_published = {(ip.strip("[]"), port) for ip, port in re.findall(r"([^\s,]*):(\d+)->\d+/", own_ports.decode(errors="replace"))}
try:
    services = json.loads(config).get("services") or {}
except ValueError:
    sys.exit(0)
wild = {"", "0.0.0.0", "::", "*", "[::]"}
def ours(address, port):
    return any(p == port and (ip in wild or address in wild or ip == address) for ip, p in own_published)
held = []
for line in listeners.decode(errors="replace").splitlines():
    parts = line.split()
    if len(parts) < 4:
        continue
    address, _, port = parts[3].rpartition(":")
    owner = re.search(r"\(\(\"([^\"]+)\",pid=(\d+)", line)
    held.append((address.strip("[]"), port, owner.group(1) if owner else "an unknown process", owner.group(2) if owner else ""))
for name, service in services.items():
    for mapping in service.get("ports") or []:
        published, host_ip = str(mapping.get("published") or ""), str(mapping.get("host_ip") or "")
        for address, port, process, pid in held:
            if port != published or process == "docker-proxy":
                continue
            if not pid and port in docker_published:  # an owner ss could not name, on a port one of the Docker containers publishes
                continue
            if process in ("dockerd", "an unknown process") and ours(address, port):  # Docker holds it for this project, proxy or not
                continue
            if address in wild or host_ip in wild or address == host_ip:
                print(name + "|" + (host_ip or "0.0.0.0") + "|" + published + "|" + process + ((" (pid " + pid + ")") if pid else ""))
'
}

# The local URL that proves the stack answers: the proxy's published HTTPS port, else web's port.
ready_url_from_config() {
    local config
    config=$("${compose[@]}" config --format json 2>>"${diagnostic_log:-/dev/null}") || return 0
    printf '%s' "$config" | python3 -c '
import json, sys
try:
    services = json.load(sys.stdin).get("services") or {}
except ValueError:
    sys.exit(0)
def host(mapping):
    ip = str(mapping.get("host_ip") or "")
    return "127.0.0.1" if ip in ("", "0.0.0.0", "::") else ip
for target in (443, 8443):  # 8443 is the proxy listener a tunnel overlay publishes instead of 443 (docs/HOSTING-ONLINE.md)
    for mapping in (services.get("proxy") or {}).get("ports") or []:
        if int(mapping.get("target") or 0) == target and mapping.get("published"):
            print("https://" + host(mapping) + ":" + str(mapping["published"]) + "/"); sys.exit(0)
for mapping in (services.get("web") or {}).get("ports") or []:
    if int(mapping.get("target") or 0) == 8000 and mapping.get("published"):
        print("http://" + host(mapping) + ":" + str(mapping["published"]) + "/"); sys.exit(0)
'
}

# Warn when the running containers were started from other Compose files than this update uses.
layout_drift() {
    local id labels
    id=$("${compose[@]}" ps -q web 2>/dev/null | head -n1) || return 0
    [[ -n $id ]] || return 0
    labels=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$id" 2>/dev/null) || return 0
    [[ -n $labels ]] || return 0
    local running wanted
    running=$(tr ',' '\n' <<< "$labels" | xargs -n1 basename 2>/dev/null | sort | paste -sd, -)
    wanted=$(printf '%s\n' "${file_names[@]}" | sort | paste -sd, -)
    [[ $running == "$wanted" ]] && return 0
    echo "Note: the running containers were started with $running; this update recreates them with $wanted."
}

# Point out Compose files in the repository root that this install has but the update does not use.
unused_overlays() {
    local file used
    for file in docker-compose*.yml docker-compose*.yaml compose*.yml compose*.yaml; do
        [[ -f $file ]] || continue
        git ls-files --error-unmatch "$file" >/dev/null 2>&1 && continue
        used=0
        for wanted in "${file_names[@]}"; do [[ $wanted == "$file" ]] && used=1; done
        (( used )) || echo "Note: $file is not part of this update. If your install uses it, add it to CVENGINE_COMPOSE_FILES."
    done
}

legacy_database_volume() {
    local volume_names
    volume_names=$("${compose[@]}" config --format json | python3 -c '
import json, sys
config = json.load(sys.stdin)
project = config["name"]
volume = config["volumes"]["postgres18_data"].get("name") or project + "_postgres18_data"
print(project + "_postgres_data")
print(volume)
') || die 'Could not identify database volumes safely.'
    mapfile -t database_volumes <<< "$volume_names"
    docker volume inspect "${database_volumes[0]}" >/dev/null 2>&1 &&
        ! docker volume inspect "${database_volumes[1]}" >/dev/null 2>&1
}
upgrade_command='scripts/upgrade-postgres.sh'
(( dev_stack )) && upgrade_command='scripts/upgrade-postgres.sh --dev'

if (( check_only )); then
    trap - ERR
    problems=0
    echo "CVEngine update preflight (changes nothing)"
    echo "  Checkout:  $(git rev-parse --short HEAD) on master"
    latest=$(git ls-remote origin refs/heads/master 2>/dev/null | cut -f1) || latest=''
    if [[ -z $latest ]]; then echo "  GitHub:    could not reach origin"; problems=1
    elif git cat-file -e "$latest^{commit}" 2>/dev/null && git merge-base --is-ancestor "$latest" HEAD; then
        # a checkout with commits of its own is level with master once it has merged it: its HEAD never equals master's
        note=''
        own=$(git rev-list --count "$latest..HEAD" 2>/dev/null) || own=0
        if (( own > 0 )); then note=" ($own commits of this checkout's own on top)"; fi
        echo "  GitHub:    up to date$note"
    else
        note=''
        own=$(git rev-list --count origin/master..HEAD 2>/dev/null) || own=0
        if (( own > 0 )); then note=" (this checkout has $own commits that are not on origin/master, so it has to be merged by hand: git fetch origin && git merge origin/master)"; fi
        echo "  GitHub:    ${latest:0:8} is available$note"
    fi
    echo "  Compose:   ${compose[*]}"
    if ! "${compose[@]}" config --quiet 2>/dev/null; then echo "  Config:    INVALID"; problems=1; fi
    layout_drift
    unused_overlays
    conflicts=$(port_conflicts)
    if [[ $conflicts == Note:* ]]; then echo "  Ports:     ${conflicts#Note: }"
    elif [[ -n $conflicts ]]; then
        while IFS='|' read -r service address port owner; do
            echo "  Ports:     $service publishes $address:$port, which $owner already holds"
        done <<< "$conflicts"; problems=1
    else echo "  Ports:     free or already Docker's"; fi
    if legacy_database_volume; then echo "  Database:  PostgreSQL 12 volume needs $upgrade_command first"; problems=1
    else echo "  Database:  ready"; fi
    scans=$(web_python "$scan_count_code" | grep '^SCANS ' || true)
    if [[ -n $scans ]]; then
        read -r _ running queued <<< "$scans"
        echo "  Scans:     $running running, $queued queued$( (( running + queued )) && { (( stop_scans )) && echo ' (they will be stopped and queued again)' || echo ' (the drain waits for running ones; --stop-scans stops and re-queues them)'; })"
    else echo "  Scans:     web is not running, so scans could not be counted"; fi
    [[ ! -s $requeue_file ]] || echo "  Pending:   $requeue_file holds scans to queue again after the next successful update"
    if [[ -f scripts/host-fit.sh ]]; then
        # shellcheck source=host-fit.sh
        . scripts/host-fit.sh
        fit_kb=$(cvengine_fit_mem_kb); fit_file=$(_cv_fit_env_file "${compose[@]}")
        fit_own=$(cvengine_fit_value SCANNER_MEM_LIMIT "$fit_file"); fit_rule=$(cvengine_fit_scanner_limit "$fit_kb")
        if (( fit_kb > 0 )); then
            if [[ -n $fit_own ]]; then echo "  Memory:    $(cvengine_fit_gb "$fit_kb") host; SCANNER_MEM_LIMIT=$fit_own is yours and stays"
            elif [[ -n $fit_rule && -z $(cvengine_fit_value CVENGINE_BUILTIN_SCANNER "$fit_file") ]]; then echo "  Memory:    $(cvengine_fit_gb "$fit_kb") host; the update will write SCANNER_MEM_LIMIT=$fit_rule (hosts under 7 GB)"
            else echo "  Memory:    $(cvengine_fit_gb "$fit_kb") host; the scanner keeps its default limit"; fi
        fi
        fit_live=$(CV_FIT_ASK=exec cvengine_fit_externals "${compose[@]}")
        if [[ -n $fit_live ]]; then echo "  Sentinels: $fit_live of your own live; scanners: $(cvengine_fit_plan_words "$(cvengine_fit_value CVENGINE_SENTINEL_PLAN "$fit_file" | grep -E '^(internal|both|external)$' || echo internal)")"
        else echo "  Sentinels: the running server could not say how many of your own are live (an older version cannot; the update asks again with the new image); nothing is changed now"; fi
    fi
    if (( problems )); then echo "Result: fix the items above before updating."; exit 1; fi
    echo "Result: ready. Run scripts/update.sh${forward_args[*]:+ ${forward_args[*]}}"
    exit 0
fi

STATE=$(python3 scripts/update-state.py directory)
requeue_file="$STATE/requeue.json"
if (( after_fetch )); then
    # Re-exec of the just-fetched script, still holding descriptor 9 and the updater lock.
    flock -n 9 || die "Updater lock was not inherited."
else
    exec 9>"$STATE/update.lock"
    flock -n 9 || die "Another update is running."
    step "Fetching the latest master"
    from_commit=$(git rev-parse --short HEAD)
    from_sha=$(git rev-parse HEAD)
    git fetch origin master
    if [[ $(setting CVENGINE_UPDATE_REQUIRE_SIGNED) == 1 ]]; then
        git verify-commit origin/master || die 'CVENGINE_UPDATE_REQUIRE_SIGNED=1 and origin/master has no valid signature from a key this user trusts; nothing was merged.'
    fi
    if ! git merge-base --is-ancestor HEAD origin/master && ! git merge-base --is-ancestor origin/master HEAD; then
        die "This checkout has $(git rev-list --count origin/master..HEAD) commit(s) that are not on origin/master, and origin/master has $(git rev-list --count HEAD..origin/master) that it lacks, so it cannot be fast-forwarded. Merge it by hand (git merge origin/master), then run this again."
    fi
    git merge --ff-only origin/master
    trap 'code=$?; trap - EXIT; (( code == 0 )) || revert_unmigrated; exit "$code"' EXIT
    CVENGINE_UPDATE_FROM="$from_commit" CVENGINE_UPDATE_FROM_SHA="$from_sha" exec bash "$self" --after-fetch "${forward_args[@]}"
fi
# The checkout was fast-forwarded before the build and the migration, and ./web is bind-mounted into web, celery and
# Beat. Until the migration succeeds, a failed or interrupted update puts the previous commit back, so restarted
# workers and Beat never run new code on the old schema (Beat's "migrate --check" would then fail forever).
trap 'code=$?; trap - EXIT; (( code == 0 )) || revert_unmigrated; exit "$code"' EXIT
python3 scripts/update-state.py migrate-requeue "$requeue_file"
# An install made before 1.5.0 has the old names in its own files (.env, an overlay, its certificates): the new ones are added beside them before
# Compose reads anything, and the old ones go once the update is verified (scripts/legacy_names.py)
if [[ -f scripts/legacy_names.py ]]; then
    python3 scripts/legacy_names.py migrate -- "${compose[@]}" || die 'Could not move this install to the 1.5.0 names (see the line above).'
fi
"${compose[@]}" config --quiet
diagnostic_log=$(mktemp /tmp/cvengine-update.XXXXXX)
chmod 600 "$diagnostic_log"
echo "Updating $from_commit -> $(git rev-parse --short HEAD) with: ${compose[*]}"
layout_drift
unused_overlays

conflicts=$(port_conflicts)
if [[ -n $conflicts && $conflicts != Note:* ]]; then
    while IFS='|' read -r service address port owner; do
        echo "ERROR: $service would publish $address:$port, but $owner already holds it." >&2
    done <<< "$conflicts"
    die 'A published port is taken. If a host proxy fronts CVEngine, add its Compose overlay with CVENGINE_COMPOSE_FILES; otherwise free the port.'
fi
[[ $conflicts != Note:* ]] || echo "$conflicts"
# proxy_network's fixed subnet must be free before anything is stopped (scripts/client-address.sh); a clash would stop `up` half way
if [[ -f scripts/client-address.sh ]] && . scripts/client-address.sh && ! clash=$(cvengine_proxy_network_check "${compose[@]}"); then
    die "$clash"
fi

# A former PostgreSQL 12 installation needs an explicit dump/restore. Compose would
# otherwise create an empty PostgreSQL 18 volume and make a successful HTTP response
# look like a successful update with the old data missing.
if legacy_database_volume; then
    die "Legacy PostgreSQL volume exists without a PostgreSQL 18 volume. Run and verify $upgrade_command before this routine update."
fi

# Do the expensive, fallible build while the old workers are still processing work.
# Only then pause dispatch and perform a bounded drain before migration/recreation.
step 'Building application images while everything keeps running'
# The proxy image is pinned by digest (scripts/image_pins.py); a moved pin arrives with the commit. Fetch it now, while nothing is stopped:
# an unreachable registry only keeps the image already on the host, where a pull inside `up` after the migration would fail the update.
if grep -qx proxy < <("${compose[@]}" config --services 2>/dev/null); then
    "${compose[@]}" pull --quiet proxy || echo 'Could not pull the newest proxy image (offline, or the registry is limiting pulls); the one on this host is kept.' >&2
fi
# Redis and Postgres are pinned by digest too (redis:alpine, postgres:18-alpine). Fetched now (the production stack only, as for the proxy);
# recreated below only when their pin moved.
if grep -qx proxy < <("${compose[@]}" config --services 2>/dev/null); then
    "${compose[@]}" pull --quiet db redis || echo 'Could not pull the newest Redis and Postgres images (offline, or the registry is limiting pulls); the ones on this host are kept.' >&2
fi
"${compose[@]}" build web celery celery-beat  # the Sentinel library is the commit web/requirements.txt pins: nothing is resolved at build time
# The AI reviewer has its own small image (docs/AI-REVIEWER.md); an install whose compose file has it builds it here too. A failed build
# never fails the update: the reviewer is not needed for scanning, and the next update builds it again.
if grep -qx reviewer < <("${compose[@]}" config --services 2>/dev/null); then
    "${compose[@]}" build reviewer || echo 'Could not build the AI reviewer image; scanning is not affected (the next update tries again).' >&2
fi
images_built=1
# an install made before 1.5.0: its database and Redis are still on the old network until they are recreated below; the one-off containers of the
# new images (celery_cli, web_python) join only the new one (scripts/legacy_names.py bridge)
if [[ -f scripts/legacy_names.py ]]; then python3 scripts/legacy_names.py bridge -- "${compose[@]}" || true; fi
# The application runs as its own account (uid 10002): the paths it writes are handed to it before anything of the new image runs, and again
# right before the application is recreated (scripts/app-ownership.sh; idempotent, one line each time).
if [[ -f scripts/app-ownership.sh ]]; then
    . scripts/app-ownership.sh
    cvengine_app_ownership "${compose[@]}"
fi
# Counted after the build, in the new image: the running containers read the new code on the old image (see celery_cli), so they cannot count.
scans=$(web_python "$scan_count_code" | grep '^SCANS ' || true)
if [[ -n $scans ]]; then
    read -r _ running_scans queued_scans <<< "$scans"
    echo "Scans: $running_scans running, $queued_scans queued."
    if (( running_scans > 0 && ! stop_scans )); then
        echo "The drain waits for running scans to finish. Use --stop-scans to stop them now and queue them again after the update."
    fi
fi

# What fits this host, before anything is stopped and before the scanner's image is fetched (it removes the scanner when the answer is external): scripts/host-fit.sh,
# the rules the Update button's dialog and install.sh use too. After the build because the count of Sentinels is read with the new image. An answer given
# with --sentinels is applied; otherwise the host-size rule and the automatic default, which never removes a scanner and never asks.
if [[ -f scripts/host-fit.sh ]]; then
    # shellcheck source=host-fit.sh
    . scripts/host-fit.sh
    cvengine_fit_run "$sentinel_plan" "${compose[@]}"
fi
# The built-in scanner's pinned image (scanner.lock.json), pulled while everything keeps running. It never fails the update (scripts/scanner.sh).
if [[ -f scripts/scanner.sh ]]; then
    # shellcheck source=scanner.sh
    . scripts/scanner.sh
    cvengine_scanner_fetch "${compose[@]}"
fi

# Freeze consumers, not producers: requests arriving during maintenance stay in Redis for
# the restarted workers. Each worker's original queues are captured so a failed update can
# restore precisely its prior routing. Beat is stopped before the drain to prevent new sweeps.
step 'Checking the workers'
if ! queue_snapshot=$(celery_cli inspect -j -t 5 active_queues 2>>"$diagnostic_log"); then
    # An absent managed worker can be repaired by recreating it. A running container
    # whose workers cannot be inspected is different: its active jobs are unknown.
    running_celery=$("${compose[@]}" ps -q --status running celery) || die 'Could not inspect the Celery container.'
    if [[ -n $running_celery ]] && (( ! force )); then
        die 'Celery is running but worker state is unknown; cannot drain active jobs safely (--force stops the workers anyway).'
    fi
    queue_snapshot='{}'
    if [[ -n $running_celery ]]; then
        echo 'Force: worker state is unknown; the workers will be stopped without a drain.' >&2
    else
        echo 'Celery container is stopped; queued broker work will be preserved while workers are repaired.'
    fi
fi
snapshot_records=$(printf '%s' "$queue_snapshot" | python3 -c '
import json, sys
try:
    workers = json.load(sys.stdin)
    if not isinstance(workers, dict): raise ValueError("invalid worker snapshot")
    for name, queues in workers.items():
        if not isinstance(name, str) or not isinstance(queues, list): raise ValueError("invalid worker snapshot")
        print("W|" + name)
        for queue in queues:
            if not isinstance(queue, dict) or not isinstance(queue.get("name"), str): raise ValueError("invalid queue")
            print("Q|" + name + "|" + queue["name"])
except (ValueError, TypeError, KeyError, AttributeError):
    sys.exit(1)
') || die 'Worker queue snapshot is invalid; cannot drain active jobs safely.'
consumer_pairs=()
worker_names=()
if [[ -n $snapshot_records ]]; then
    while IFS= read -r record; do
        if [[ $record == W\|* ]]; then
            worker_names+=("${record#W|}")
        elif [[ $record == Q\|* ]]; then
            consumer_pairs+=("${record#Q|}")
        fi
    done <<< "$snapshot_records"
fi
if (( ${#worker_names[@]} < 4 )); then
    echo "Only ${#worker_names[@]} of four expected worker processes responded; the update will repair missing workers after draining reachable ones." >&2
fi
# A silent worker may still be running a scan even though it does not answer Celery
# inspect. Read only process identities inside the managed container; if any named
# worker is unresponsive, stopping the container could kill unknown active work.
running_celery=$("${compose[@]}" ps -q --status running celery) || die 'Could not inspect the Celery container.'
if [[ -n $running_celery ]]; then
    process_workers=$("${compose[@]}" exec -T celery python3 -c '
import os
for pid in os.listdir("/proc"):
    if not pid.isdecimal() or int(pid) == os.getpid():
        continue
    try:
        parts = open("/proc/" + pid + "/cmdline", "rb").read().split(b"\0")
    except (OSError, ValueError):
        continue
    if b"celery" not in os.path.basename(parts[0]) or b"worker" not in parts:
        continue
    for index, part in enumerate(parts[:-1]):
        if part == b"-n":
            print(parts[index + 1].decode("utf-8", "replace").split("@", 1)[0])
            break
' 2>/dev/null) || die 'Could not inspect managed Celery processes; active work is unknown.'
    while IFS= read -r process_worker; do
        [[ -n $process_worker ]] || continue
        found=0
        for worker in "${worker_names[@]}"; do
            [[ ${worker%%@*} == "$process_worker" ]] && found=1
        done
        if (( ! found )); then
            (( force )) || die "Worker process $process_worker is running but does not answer inspection; active work is unknown (--force stops it anyway)."
            echo "Force: worker process $process_worker does not answer inspection; it will be stopped without a drain." >&2
        fi
    done <<< "$process_workers"
fi
dispatch_paused=0
workers_stopped=0
database_migrated=0
app_recreated=0
beat_was_running=$("${compose[@]}" ps -q --status running celery-beat) || die 'Could not inspect Celery Beat container state.'
restore_dispatch() {
    local code=$?
    trap - EXIT
    (( code == 0 )) || revert_unmigrated  # first, so anything restarted below runs the code that matches the schema
    if [[ -s $requeue_file ]] && (( code != 0 )); then
        echo "Stopped scans are saved in $requeue_file; the next successful update queues them again." >&2
    fi
    if (( dispatch_paused )); then
        if (( database_migrated )); then
            # The new worker fleet may be healthy even when HTTP/proxy readiness failed.
            # Do not leave periodic dispatch stopped in that case: Docker's "restart:
            # always" does not undo an explicit compose stop.
            if (( app_recreated )) && worker_queues_ready; then
                echo 'Updated workers are ready; restoring Celery Beat despite the incomplete HTTP readiness check...' >&2
                if "${compose[@]}" up -d --no-deps celery-beat >/dev/null 2>>"$diagnostic_log"; then
                    for attempt in {1..6}; do
                        if beat_ready; then
                            echo 'Celery Beat is running. The update still failed; inspect the reported readiness issue.' >&2
                            exit "$code"
                        fi
                        sleep "$poll_seconds"
                    done
                fi
                echo 'Celery Beat could not be restored. Inspect its container log and start it after fixing the reported issue.' >&2
            else
                echo 'Migration was applied but updated workers are not ready; Beat remains paused to avoid dispatch to an incomplete topology.' >&2
            fi
            "${compose[@]}" stop celery-beat >/dev/null 2>&1 || true
            exit "$code"
        fi
        echo 'Restoring prior worker consumers and Celery Beat after an incomplete update...' >&2
        if (( workers_stopped )); then
            "${compose[@]}" start celery >/dev/null 2>&1 || echo 'Could not restart Celery workers.' >&2
        fi
        for pair in "${consumer_pairs[@]}"; do
            worker=${pair%%|*}; queue=${pair#*|}
            consumer_control add_consumer "$worker" "$queue" || echo "Could not restore consumer $worker/$queue; inspect worker queues." >&2
        done
        if [[ -n $beat_was_running ]]; then
            "${compose[@]}" start celery-beat >/dev/null 2>&1 || echo 'Could not restart Celery Beat.' >&2
        fi
    fi
    exit "$code"
}
trap restore_dispatch EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
drain_seconds=${CVENGINE_UPDATE_DRAIN_SECONDS:-$(setting CVENGINE_UPDATE_DRAIN_SECONDS)}
drain_seconds=${drain_seconds:-10800}
# Tasks the drain does not wait for (comma separated task names): long maintenance walks that resume from their own watermark. The first CVE
# catalog fill of a new install runs for hours, and waiting for it kept scans stopped that long.
export CVENGINE_UPDATE_RESTARTABLE_TASKS=${CVENGINE_UPDATE_RESTARTABLE_TASKS:-recover_cve_feed_window,backfill_cve_now_feed}
[[ $drain_seconds =~ ^[0-9]+$ ]] && (( drain_seconds >= 1 && drain_seconds <= 10800 )) ||
    die 'CVENGINE_UPDATE_DRAIN_SECONDS must be from 1 to 10800.'
# checked now, before anything is paused or migrated; it is only used once the new containers start
ready_seconds=${CVENGINE_UPDATE_READY_SECONDS:-$(setting CVENGINE_UPDATE_READY_SECONDS)}
ready_seconds=${ready_seconds:-600}
[[ $ready_seconds =~ ^[0-9]+$ ]] && (( ready_seconds >= 1 && ready_seconds <= 900 )) ||
    die 'CVENGINE_UPDATE_READY_SECONDS must be from 1 to 900.'

if (( stop_scans )); then
    step 'Stopping scans so the drain is quick; they are queued again after the update'
    stopped=$(web_python "$scan_stop_code" | grep '^REQUEUE_JSON ' | head -n1 || true)
    stopped=${stopped#REQUEUE_JSON }
    if [[ -n $stopped && $stopped != '[]' ]]; then
        merged=$(python3 -c '
import json, sys, os
old = json.load(open(sys.argv[1])) if os.path.exists(sys.argv[1]) and os.path.getsize(sys.argv[1]) else []
seen = {row["domain"] for row in old}
print(json.dumps(old + [row for row in json.loads(sys.argv[2]) if row["domain"] not in seen]))
' "$requeue_file" "$stopped")
        (umask 077; printf '%s\n' "$merged" > "$requeue_file")
        echo "Stopped $(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1])))' "$stopped") discovery scan(s); saved them to $requeue_file."
    else
        echo 'No discovery scans were running or queued.'
    fi
fi

dispatch_paused=1
step 'Pausing Beat and worker consumers; new requests remain queued in Redis'
if [[ -n $beat_was_running ]]; then "${compose[@]}" stop -t 30 celery-beat; fi
last_consumer_worker=''
for pair in "${consumer_pairs[@]}"; do
    worker=${pair%%|*}; queue=${pair#*|}
    if [[ $worker != "$last_consumer_worker" ]]; then
        echo "Pausing queue consumers on $worker..."
        last_consumer_worker=$worker
    fi
    if ! consumer_control cancel_consumer "$worker" "$queue"; then
        (( force )) || die "Could not pause $worker/$queue."
        echo "Force: could not pause $worker/$queue; continuing." >&2
    fi
done
if (( force )); then
    step 'Force: stopping the workers now, without a drain'
    echo 'Tasks still running are lost and run again when their schedule next fires; stopped discovery scans are queued again after the update.'
else
    step "Letting active work finish (up to ${drain_seconds}s)"
    drain_deadline=$((SECONDS + drain_seconds))
    drain_started=$SECONDS
    last_drain_report=-30
    missing_polls=0
    consuming_polls=0
    drain_missing_limit=${CVENGINE_UPDATE_MISSING_POLLS:-12}  # consecutive polls without a worker's reply before it counts as gone
    [[ $drain_missing_limit =~ ^[0-9]+$ ]] && (( drain_missing_limit >= 1 )) || die 'CVENGINE_UPDATE_MISSING_POLLS must be a positive integer.'

    while :; do
        if (( ${#worker_names[@]} == 0 )); then
            echo 'No managed Celery workers are reachable; there are no managed active tasks to drain.'
            break
        fi
        # Busy workers (a gevent worker parsing templates, a long CPU step) can miss a broadcast reply, and a worker that restarted
        # resumes its queues: one poll proves neither "gone" nor "still consuming", so both must persist before the update stops.
        activity=$(celery_cli inspect -j -t 10 active 2>>"$diagnostic_log") ||
            die 'Could not inspect active tasks during drain.'
        reserved=$(celery_cli inspect -j -t 10 reserved 2>>"$diagnostic_log") ||
            die 'Could not inspect reserved tasks during drain.'
        scheduled=$(celery_cli inspect -j -t 10 scheduled 2>>"$diagnostic_log") ||
            die 'Could not inspect scheduled tasks during drain.'
        queue_state=$(celery_cli inspect -j -t 10 active_queues 2>>"$diagnostic_log") ||
            die 'Could not inspect queue consumers during drain.'
        worker_list=$(IFS=,; echo "${worker_names[*]}")
        drain_state=$(printf '%s\0' "$activity" "$reserved" "$scheduled" "$queue_state" "$worker_list" | python3 -c '
import json, sys
try:
    parts = sys.stdin.buffer.read().split(b"\0")
    replies = [json.loads(x) for x in parts[:4]]
    expected = sorted(filter(None, parts[4].decode().split(",")))
    if any(not isinstance(x, dict) for x in replies): raise ValueError("invalid reply")
    active, reserved, scheduled, queues = replies
    clean = lambda s: "".join(c for c in str(s) if c.isalnum() or c in "_.-@")[:120]
    missing = [name for name in expected if any(name not in part for part in replies)]
    if missing:
        print("MISSING|" + ",".join(clean(name) for name in missing)); sys.exit(0)
    consuming = [(name, q.get("name")) for name in expected for q in queues[name] if isinstance(q, dict) and q.get("name")]
    if consuming:
        print("CONSUMING|" + " ".join(clean(name) + "|" + clean(queue) for name, queue in consuming)); sys.exit(0)
    # A restartable task (CVENGINE_UPDATE_RESTARTABLE_TASKS) keeps a watermark and continues from it on its next run, so the drain does not wait
    # for it: the worker stop below ends it, and Beat queues it again after the update. Only an active one is skipped; reserved and scheduled count.
    import os
    restartable = set(filter(None, os.environ.get("CVENGINE_UPDATE_RESTARTABLE_TASKS", "").split(",")))
    waits = lambda task: not (isinstance(task, dict) and task.get("name") in restartable)
    counts = [sum(len([t for t in part[name] if part is not active or waits(t)]) for name in expected) for part in (active, reserved, scheduled)]
    names = sorted({str(task.get("name", "unknown")) + ("(restartable)" if part is active and not waits(task) else "")
                    for part in (active, reserved, scheduled) for name in expected for task in part[name] if isinstance(task, dict)})
    names = ["".join(c for c in name if c.isalnum() or c in "_.-()")[:92] for name in names[:6]]
    print("|".join(["COUNTS", *(str(count) for count in counts), ",".join(names)]))
except (ValueError, TypeError, KeyError):
    sys.exit(1)
') || die 'Worker inspection replies could not be read during drain.'
        case $drain_state in
            MISSING\|*)
                missing_polls=$((missing_polls + 1)); consuming_polls=0
                echo "Drain poll: no reply from ${drain_state#MISSING|} (${missing_polls}/${drain_missing_limit})" >>"$diagnostic_log"
                if (( missing_polls >= drain_missing_limit )); then
                    die "A worker disappeared: ${drain_state#MISSING|} did not answer ${missing_polls} inspections in a row; update paused."
                fi
                if (( SECONDS - last_drain_report >= 30 )); then
                    echo "Drain: waiting for ${drain_state#MISSING|} to answer (a busy worker can miss a reply)."
                    last_drain_report=$SECONDS
                fi
                (( SECONDS < drain_deadline )) || die 'The bounded drain ended while a worker was not answering; update aborted without killing work.'
                sleep "$poll_seconds"; continue;;
            CONSUMING\|*)
                consuming_polls=$((consuming_polls + 1)); missing_polls=0
                echo "Drain poll: still consuming ${drain_state#CONSUMING|} (${consuming_polls}/3)" >>"$diagnostic_log"
                if (( consuming_polls >= 3 )); then
                    die "A worker still consumes new tasks after being paused three times (${drain_state#CONSUMING|}); update paused."
                fi
                # a restarted worker resumes its queues: pause them again
                for pair in ${drain_state#CONSUMING|}; do
                    consumer_control cancel_consumer "${pair%%|*}" "${pair#*|}" || die "Could not pause ${pair%%|*}/${pair#*|} again."
                done
                sleep "$poll_seconds"; continue;;
        esac
        missing_polls=0; consuming_polls=0
        drain_state=${drain_state#COUNTS|}
        IFS='|' read -r active_count reserved_count scheduled_count task_names <<< "$drain_state"
        remaining=$((active_count + reserved_count + scheduled_count))
        [[ $remaining =~ ^[0-9]+$ ]] || die 'Could not count active tasks.'
        if (( SECONDS - last_drain_report >= 30 )); then
            echo "Drain: $active_count active, $reserved_count reserved, $scheduled_count scheduled; $((SECONDS - drain_started))s elapsed, ${drain_seconds}s maximum${task_names:+; tasks: $task_names}."
            last_drain_report=$SECONDS
        fi
        (( remaining == 0 )) && break
        if (( SECONDS >= drain_deadline )); then
            die "$remaining task(s) still active after the bounded drain; update aborted without killing them."
        fi
        sleep "$poll_seconds"
    done
    echo 'All active and reserved worker tasks finished; stopping workers without replacing Redis...'
fi
stop_grace=$(( force ? 10 : 60 ))
"${compose[@]}" stop -t "$stop_grace" celery
workers_stopped=1

step 'Applying migrations; the broker container stays in place (the database container is recreated only when its compose definition changed)'
if . scripts/redis-password.sh && cvengine_ensure_redis_password "$compose_env_file"; then
    # an installation without a broker password gets one: Redis is recreated with it now, and every client below with the new address
    echo 'The Redis broker had no password: generated one (REDIS_PASSWORD in .env) and recreating Redis with it; queued tasks are lost once.'
    "${compose[@]}" up -d --no-recreate db
    "${compose[@]}" up -d --no-deps --force-recreate redis
else
    "${compose[@]}" up -d --no-recreate db redis
fi
# The least privilege database role the server runs as (scripts/db-app-role.sh): its password is generated when there is none; the migrate below
# (as the owner role) creates the role and grants it, and the application recreated after it runs as it.
if [[ -f scripts/db-app-role.sh ]] && . scripts/db-app-role.sh && cvengine_ensure_db_app_password "$compose_env_file"; then
    echo 'The server had no database role of its own: generated its password (CVENGINE_DB_APP_PASSWORD in .env); the migration creates the role.'
fi
# The upstream secret a host nginx sends so the proxy believes its X-Forwarded-For (scripts/client-address.sh): generated when there is none; the
# proxy recreated below loads it. Until the host nginx sends it nothing changes (docs/DEPLOYMENT.md, "Client addresses behind a host proxy").
if [[ -f scripts/client-address.sh ]] && . scripts/client-address.sh && cvengine_ensure_upstream_secret "$compose_env_file"; then
    echo 'Generated the upstream secret (CVENGINE_UPSTREAM_SECRET in .env). A host nginx in front of the proxy needs it: scripts/client-address-check.sh --snippet'
fi
# This server's own public addresses for the self exclusion (scripts/self-addresses.sh): written to .env as a managed line when nobody set them, and
# replaced when a managed value is stale; an operator's own value is kept. web, celery and celery-beat, recreated below, read .env. Never fails.
if [[ -f scripts/self-addresses.sh ]] && . scripts/self-addresses.sh; then
    cvengine_ensure_self_addresses || true
fi
# The database's own settings are in the compose file (max_connections). `up -d --no-deps db` recreates the db container only when its
# definition changed since it was created (once, on the update that brings the change: a restart of a few seconds), and is a no-op otherwise.
"${compose[@]}" up -d --no-deps db
"${compose[@]}" up -d --no-deps redis  # recreated only when a newer image was pulled above
for _ in $(seq 1 60); do "${compose[@]}" exec -T db pg_isready -q >/dev/null 2>&1 && break; sleep 1; done
# One source for the database's settings: an ALTER SYSTEM value of a setting the compose files pass is removed (scripts/db-settings.sh; never fails)
if [[ -f scripts/db-settings.sh ]] && . scripts/db-settings.sh; then
    cvengine_db_settings_one_source "${compose[@]}"
fi
# A dump of the database first: a migration is never rolled back. A dump that fails stops the update here, before anything is changed (the
# previous workers are resumed and the checkout is put back). CVENGINE_UPDATE_BACKUPS=0 skips it.
if backup_file=$(scripts/db-backup.sh "$STATE" -- "${compose[@]}"); then
    [[ -z $backup_file ]] || echo "Backed up the database to $(tail -n1 <<< "$backup_file") before migrating."
else
    die 'The database backup failed, so the database was not migrated and nothing was changed. Fix that (disk space, the database container), or set CVENGINE_UPDATE_BACKUPS=0 to update without one.'
fi
# The database owner's commands run in a one-off container of the migrate service (docker-compose.yml, web/migrate-entrypoint.sh), the only
# container with the owner's password; a Compose layout without that service keeps the old way (a one-off web container as the owner).
owner_service=migrate
if owner_listed=$("${compose[@]}" config --services 2>/dev/null) && [[ -n $owner_listed ]] && ! grep -qx migrate <<< "$owner_listed"; then
    owner_service=web
fi
owner_run() {  # owner_run [-T] manage.py ARGS...
    local tty=()
    if [[ ${1:-} == -T ]]; then tty=(-T); shift; fi
    if [[ $owner_service == migrate ]]; then
        "${compose[@]}" run --rm --no-deps ${tty[@]+"${tty[@]}"} migrate python3 "$@"
    else
        "${compose[@]}" run --rm --no-deps ${tty[@]+"${tty[@]}"} -e CVENGINE_DB_ROLE=owner --entrypoint python3 web "$@"
    fi
}
# Before the database is migrated and the application recreated: the application must run without the owner's password. No overlay may still
# hand it to another service, and the app role must be created, granted and able to log in (manage.py db_app_role gate in the migrate service).
# When it is not, the update stops here with the one-line fix and the previous version keeps running (CVENGINE_DB_ALLOW_OWNER_FALLBACK=1 in .env is
# the explicit way to run on the owner role instead).
if [[ $owner_service == migrate && -f scripts/db-app-role.sh ]]; then
    . scripts/db-app-role.sh
    cvengine_owner_password_check "${compose[@]}" || die 'The update stopped before migrating: an overlay still gives the database owner password to the application (the Fix: line above says what to change).'
    cvengine_db_gate "${compose[@]}" || die 'The update stopped before migrating: the database role the server runs as cannot be used, and the server is not started with the owner password instead (the Fix: line above says what to do).'
fi
applied_migrations() {
    local plan
    plan=$(owner_run -T manage.py showmigrations --plan 2>/dev/null) || return 1
    grep -c '^\[X\]' <<< "$plan" || true
}
migrations_before=$(applied_migrations) || migrations_before=''
if ! owner_run manage.py migrate --noinput; then
    # Each migration runs in a transaction of its own, so a failed batch can leave the first ones applied. The previous code must not be put back on a
    # schema that is part migrated: when the count of applied migrations changed (or cannot be read) the checkout stays on the new commit.
    migrations_after=$(applied_migrations) || migrations_after=''
    if [[ -z $migrations_before || $migrations_before != "$migrations_after" ]]; then
        database_migrated=1
        echo "The migration failed after it had started changing the database (or the database cannot be read), so the previous version is NOT put back on it: the checkout stays on the new commit and Beat stays paused. Restore the dump above, or fix the cause and run this again." >&2
        [[ -z ${backup_file:-} ]] || echo "The dump taken before it: $(tail -n1 <<< "$backup_file")" >&2
    fi
    false
fi
database_migrated=1
# The proxy reads a shared static volume. Refresh it before the new web/JS is served.
echo 'Publishing current static assets to the proxy volume...'
"${compose[@]}" run --rm --no-deps --entrypoint python3 celery manage.py collectstatic --noinput  # celery: the one service that writes it
services=(web celery celery-beat)
ready_url=http://127.0.0.1:8000/
if grep -qx proxy < <("${compose[@]}" config --services); then
    services+=(proxy)
    ready_url=https://127.0.0.1/
fi
configured_url=$(ready_url_from_config || true)
[[ -z $configured_url ]] || ready_url=$configured_url
# Source is bind-mounted; recreate application processes, but never recreate the broker here.
step "Recreating application processes: ${services[*]}"
# The web interface certificate is renewed first when its check is due, so the proxy started below has the new one (scripts/renew-certs.sh;
# a failure never stops the update)
if [[ -f scripts/renew-certs.sh ]]; then
    scripts/renew-certs.sh --if-due --no-reload >/dev/null 2>&1 || echo 'The certificate check failed (see Settings > Updates); the update goes on.' >&2
fi
[[ ! -f scripts/app-ownership.sh ]] || cvengine_app_ownership "${compose[@]}"  # what the old containers, which ran as root, wrote since the first pass
"${compose[@]}" up -d --no-deps --force-recreate "${services[@]}"
app_recreated=1
# The old in-stack OpenVAS containers, which docker-compose.yml no longer defines, are stopped and removed; their volumes are kept (scripts/retire-openvas.sh).
if [[ -f scripts/retire-openvas.sh ]]; then
    # shellcheck source=scripts/retire-openvas.sh
    . scripts/retire-openvas.sh
    cvengine_retire_openvas || true
fi
# The AI reviewer is recreated after the application (it waits for the server's token on its own); its failing to start never fails the update.
if grep -qx reviewer < <("${compose[@]}" config --services 2>/dev/null); then
    "${compose[@]}" up -d --no-deps --force-recreate reviewer || echo 'Could not start the AI reviewer: docker compose up -d reviewer; scanning is not affected.' >&2
fi
# The Tailscale sidecar (tailscale profile) is not recreated here: it runs in the built-in scanner's network namespace, not celery's, and is put back
# into it when the scanner is started below (scripts/scanner.sh, cvengine_scanner_sidecar), including on an install that had it in celery's.

worker_queues_ready() {
    local queues
    queues=$("${compose[@]}" exec -T celery celery -A cvengine.tasks inspect active_queues -j -t 5 2>/dev/null) || return 1
    printf '%s' "$queues" | python3 -c '
import json, sys
try:
    workers = json.load(sys.stdin)
    expected = {"discovery_worker": "discovery_queue", "cve_feed_worker": "cve_feed_queue",
                "validation_priority_worker": "validation_priority_queue", "classic_worker": "api_queue"}
    # Celery may report either the configured node name or celery@<node>.
    def owns(name, worker):
        return name == worker or name.startswith(worker + "@") or name.endswith("@" + worker)
    ok = all(any(owns(name, worker) and any(q.get("name") == queue for q in listed)
                 for name, listed in workers.items()) for worker, queue in expected.items())
except (ValueError, TypeError, AttributeError):
    ok = False
sys.exit(0 if ok else 1)
' >/dev/null
}

beat_ready() {
    "${compose[@]}" exec -T celery-beat python3 -c \
        "import sys; a=[x for x in open('/proc/1/cmdline','rb').read().split(b'\\0') if x]; n=[x.rsplit(b'/',1)[-1] for x in a]; sys.exit(0 if b'celery' in n and b'beat' in a and not any(x.endswith(b'-entrypoint.sh') for x in n) else 1)" \
        >/dev/null 2>&1
}

# The legacy Celery entrypoint still prepares optional scanners at startup. Its
# bounded network retries can exceed three minutes before all workers answer.
step "Waiting up to ${ready_seconds}s for $ready_url, all worker queues and Celery Beat"
deadline=$((SECONDS + ready_seconds))
status=unknown
while (( SECONDS < deadline )); do
    status=$(curl -k -s --max-time 5 -o /dev/null -w '%{http_code}' \
        "$ready_url" || true)
    if [[ "$status" =~ ^[23][0-9][0-9]$ ]] && worker_queues_ready && beat_ready; then
        python3 scripts/update-state.py commit "$(git rev-parse HEAD)"
        # The built-in scanner, now that the server answers: recreated on its own network (the Tailscale sidecar follows it), kept on the new image
        # only once a heartbeat of it reaches the server, else put back on the previous one. It never fails the update.
        if declare -F cvengine_scanner_start >/dev/null; then
            step 'Starting the built-in scanner'
            cvengine_scanner_start "${compose[@]}"
        fi
        if declare -F cvengine_fit_budget >/dev/null; then cvengine_fit_budget "${compose[@]}" || true; fi
        dispatch_paused=0
        requeued=''
        if [[ -s $requeue_file ]]; then
            plan=$(cat "$requeue_file")
            requeued=$(web_python "$scan_requeue_code" -e "CVENGINE_REQUEUE=$plan" | grep '^REQUEUED ' | head -n1 || true)
            if [[ -n $requeued ]]; then rm -f "$requeue_file"; else
                echo "Could not queue the stopped scans again; they stay in $requeue_file for the next update." >&2; fi
        fi
        echo
        echo "Updated $from_commit -> $(git rev-parse --short HEAD) in $(( (SECONDS - started_at) / 60 ))m $(( (SECONDS - started_at) % 60 ))s."
        echo "Local HTTP returned $status at $ready_url; every worker queue and Celery Beat are running."
        [[ -z $requeued ]] || echo "Queued ${requeued#REQUEUED } stopped scan(s) again."
        echo "This local check does not validate the public hostname, TLS certificate or task execution."
        # which database role web, celery and celery-beat run as, with a warning when any still uses the owner role (scripts/db-app-role.sh)
        if declare -F cvengine_db_role_report >/dev/null; then cvengine_db_role_report "${compose[@]}" || true; fi
        # whether the real client address reaches the server (scripts/client-address.sh); a report, never a failure
        if declare -F cvengine_client_address_report >/dev/null; then cvengine_client_address_report "${compose[@]}" || true; fi
        # accounts the abuse guard of releases before 1.5.0 disabled, enabled again (web/cveFeed/guard_reenable.py: only those; tokens stay revoked)
        "${compose[@]}" exec -T web python3 manage.py reenable_guard_disabled_users --apply 2>/dev/null | tail -n 50 | sed 's/^/guard accounts: /' || true
        if [[ -f scripts/legacy_names.py ]]; then python3 scripts/legacy_names.py cleanup -- "${compose[@]}" || true; fi
        "${compose[@]}" ps
        rm -f "$diagnostic_log"
        # An install that never had the update watcher cannot act on Approve in Settings > Updates. This is the one manual update such an
        # install needs: leave the watcher behind so every later update is one click. Best effort, and not where automatic deployment
        # already applies updates.
        if command -v crontab >/dev/null 2>&1 && ! crontab -l 2>/dev/null | grep -q 'cvengine-auto-update' \
                && ! crontab -l 2>/dev/null | grep -q 'cvengine-auto-deploy' && ! systemctl is-enabled cvengine-auto-deploy.timer >/dev/null 2>&1 \
                && [[ -x $repo_root/scripts/install-updater.sh ]]; then
            # the watcher deploys with the layout this update used, so it never recreates the stack without an overlay or env file
            if CVENGINE_COMPOSE_FILES=$(IFS=,; echo "${file_names[*]}") CVENGINE_COMPOSE_ENV_FILE=$compose_env_file CVENGINE_COMPOSE_PROJECT=$compose_project \
                    "$repo_root/scripts/install-updater.sh" >/dev/null 2>&1; then
                echo "Installed the update watcher: from now on Approve in Settings > Updates applies an update within seconds."
            else
                echo "Could not install the update watcher; run scripts/install-updater.sh to enable one-click updates." >&2
            fi
        fi
        exit 0
    fi
    sleep "$poll_seconds"
done
echo "Readiness failed: last local HTTP status $status; check worker queues and Beat before treating the update as complete." >&2
false
