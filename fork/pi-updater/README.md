# Ghostwriter Pi updater

Keeps the Ghostwriter stack on the Raspberry Pi 5 current with this fork, the way
`pihole-hardened`'s `update.sh` keeps Pi-hole current. It runs nightly from a
systemd timer and can be run by hand.

The fork publishes no images. So each update builds the three images the fork
changes (django, hasura, collab-server) from one pinned commit, and pulls the
upstream postgres, redis and nginx images for the fork's `VERSION`, pinned by
digest. The built images are named `ghostwriter-fork.invalid/…`, a host that
never resolves, and every service is set to `pull_policy: never`, so nothing is
ever pulled in their place. The images are written to `compose.override.yaml`
next to the stack's `compose.yaml`, so `docker compose` run by hand in that
folder uses the same images.

## What one run does

1. **Fetches** the tracked branch (`master` by default) or the newest matching
   tag, and picks its commit.
   - You get a notification when a commit is first seen. It is installed only
     once this Pi has known about it for `MIN_SOURCE_AGE_HOURS` (48 by default).
   - With `NOTIFY_URL` set, the hours count from the delivered notification. A
     notice that can't be delivered holds the update back, so a commit never
     lands without you having been told.
   - A commit that is not a descendant of the installed one (a force-push, or an
     older commit) is refused.
   - The soak window restarts whenever the branch moves, so a branch that
     changes more often than every 48 hours is never installed.
2. **Checks the running stack** with the checks in step 6. If it already fails
   them, the new commit isn't to blame, so nothing changes.
3. **Pulls** the upstream images, and stops if PostgreSQL's major version would
   change (that upgrade is a manual job). Then it **builds** the three fork
   images while the old stack keeps running. `VERSION` and the Dockerfiles must
   be regular files in the commit (a symlink is refused). A failure here changes
   nothing, and the next run tries again. If the build leaves too little of the
   run's six hours (the unit's `TimeoutStartSec`) for a switch and a rollback,
   the images are kept and the next run switches, rebuilding from cache.
4. **Stops** the application services and **saves** to `backups/` (the newest
   five of each are kept):
   - a database dump;
   - a fingerprint of the database, every table's exact row count;
   - the media volume.
5. **Switches** `compose.override.yaml` to the new images and starts the stack.
6. **Checks the result.** It passes only if all of these hold:
   - every service is up within `WAIT_TIMEOUT_SECONDS`, and tls-init and
     bootstrap exited 0;
   - no container the switch created has restarted, no other one (postgres and
     redis stay up when the upstream version doesn't change) restarts, and
     everything stays up for `STABLE_SECONDS`;
   - Django reports no unapplied migrations;
   - Django serves the dashboard, the reports list and the clients list to the
     first active superuser. The check signs in without a password, inside the
     container, and doesn't record a login. If that account can't open those
     pages (for example, MFA is required but not set up), every check fails.
   - the task queue reports a running cluster;
   - Hasura's metadata is consistent;
   - the login page, GraphQL and the collaboration server answer through nginx,
     verified against the stack's own certificate.
7. **On failure**, it saves the containers' logs to
   `.updater/failed-<commit>.log`, then rolls back:
   - it saves the database as the failed version left it, to
     `backups/db-pre-rollback-…`, on every attempt until a save works (this
     matters most when a later run checks a switch that had been serving
     people for hours);
   - it puts the previous images back and starts postgres and redis on them;
   - it restores the database from step 4's dump, stopping at the first error,
     and checks the result against the fingerprint;
   - it starts the rest and checks again.

   A commit whose new containers ran and failed is skipped from then on. That
   includes a failure caused by the machine (a port taken, a full disk) once the
   new containers exist; to retry it, remove it from `SKIPPED`.

Each step that changes something is recorded in `.updater/state` before it
starts. A run cut short by a power loss, a reboot or the timeout is finished at
the next boot (`ghostwriter-update-resume.timer`, two minutes after boot) or by
the next nightly run:
- a stack stopped for the backup is started again;
- a switch gets its checks (and a rollback if it fails);
- a rollback is completed. A restore that had already been checked is not
  repeated; one that hadn't is repeated from the start.

The boot unit never fetches or builds. With nothing unfinished, it only checks
that the stack came back after the boot, and notifies you if it didn't.

A rollback that a later run finished is reported as a failed update.

If a rollback itself fails, the updater writes what happened and what to do to
`.updater/ROLLBACK_FAILED`, notifies you, and does nothing more until you have
looked. Once the cause is fixed, `--retry-rollback` finishes it. If you finish
it by hand instead (the file lists the steps), stop before starting the stack:
`--mark-rolled-back` compares the database with the dump's fingerprint while
nothing writes to it, then starts the stack, checks it and records it. Don't
edit the state yourself.

If the database can't be saved before a restore, and the failed version has
been running for more than an hour, the rollback stops rather than lose what
was written since. That leaves the application services stopped, and
`--retry-rollback` tries the save again. Once you've saved the database some
other way (or decided it doesn't matter),
`sudo ROLLBACK_WITHOUT_BACKUP=1 /opt/stacks/ghostwriter/ghostwriter-update.sh --retry-rollback`
restores without the save.

Every run, including a quiet night with nothing to install, fails (and alerts)
if the stack is not running normally. Before it stops or swaps a container, it
waits for `pihole-update.service` if that is running.

## Trust

The Pi builds and runs whatever the tracked ref points to once the soak window
has passed. No signature is checked: the fork signs nothing, and the upstream
images are pinned by the digest seen at pull time.

With `GW_TRACK=branch:master`, a commit pushed to `master` by anyone who can push
reaches the Pi 48 hours after you are notified, unless you skip it. That
includes an agent session, or the scheduled upstream-sync task when it merges a
new Ghostwriter release. To make every install a deliberate act, set
`GW_TRACK=tag:v*-benheise.*` and push a tag such as `v7.3.9-benheise.1` (the tag
form "Maintaining the Fork" already suggests) when you want the Pi to move.
Deleting the tag on GitHub withdraws it. Agent sessions in this project are
refused tag pushes by policy; that is a session setting, not a GitHub one.

The commit subject in the notification is the committer's text, so don't take
instructions from it.

The updater never replaces itself. When the fork ships a different
`ghostwriter-update.sh`, it tells you, and you install the new one with
`install.sh`.

## Install

Everything runs on the Pi as root. The stack moves from Portainer to plain
compose in `/opt/stacks/ghostwriter`, as planned for the Arcane move. The data
volumes don't move: the project keeps the name `ghostwriter`, so it uses the
same `ghostwriter_*` volumes. Step 3 checks that.

1. **Tools:**
   ```sh
   sudo apt-get install -y jq git curl
   git clone https://github.com/benheise/Ghostwriter.git ~/gw-fork
   ```
   Until the updater's pull request is merged, add `-b pi-updater` to the clone.
2. **Back up first,** the database and the media:
   ```sh
   mkdir -p ~/gw-backup && cd ~/gw-backup
   sudo docker exec ghostwriter-postgres-1 backup
   sudo docker cp ghostwriter-postgres-1:/backups/. .
   sudo docker run --rm --user 0 --entrypoint tar -v ghostwriter_media:/m:ro -v "$PWD":/out \
     "$(sudo docker inspect -f '{{.Image}}' ghostwriter-django-1)" czf /out/media.tgz -C /m .
   ```
3. **Check the names.** Both commands must print what is shown; if not, stop
   and ask, because the move would start an empty Ghostwriter:
   ```sh
   sudo docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' ghostwriter-postgres-1   # ghostwriter
   sudo docker volume ls -q --filter name=ghostwriter_postgres_data                                     # ghostwriter_postgres_data
   ```
4. **Copy the stack out of Portainer** (Stacks > ghostwriter > Editor):
   - Copy the compose file into `/opt/stacks/ghostwriter/compose.yaml`.
   - Copy the variables (Environment variables > Advanced mode) into
     `/opt/stacks/ghostwriter/.env`. Your `ghostwriter.env` from
     `make-ghostwriter-env.sh` works too, if it is current.

   Keep the `GW_DJANGO_IMAGE`, `GW_HASURA_IMAGE` and `GW_COLLAB_IMAGE` lines if
   you have them, so the stack starts on the images it runs now. Don't set
   `COMPOSE_FILE`, and keep no other compose or override files in the folder.
   ```sh
   sudo install -d -m 700 /opt/stacks/ghostwriter
   sudo nano /opt/stacks/ghostwriter/compose.yaml   # paste, plain text
   sudo nano /opt/stacks/ghostwriter/.env           # paste the variables
   sudo chown root:root /opt/stacks/ghostwriter/compose.yaml /opt/stacks/ghostwriter/.env
   sudo chmod 600 /opt/stacks/ghostwriter/.env
   cd /opt/stacks/ghostwriter && sudo docker compose -p ghostwriter config -q && echo OK
   ```
5. **Move the stack out of Portainer.** In Portainer, click Stacks >
   ghostwriter > **Stop**. Don't click Delete. Then:
   ```sh
   cd /opt/stacks/ghostwriter
   sudo docker compose -p ghostwriter up -d --force-recreate
   sudo docker compose -p ghostwriter ps     # wait until healthy
   ```
   `--force-recreate` matters. Without it, compose restarts Portainer's
   stopped containers, which still carry Portainer's folder, and the updater
   refuses to touch them. From now on, don't use Portainer's buttons for this
   stack: they act on the same containers. Remove the stack from Portainer when
   Portainer itself is retired.
6. **Install the updater:**
   ```sh
   sudo ~/gw-fork/fork/pi-updater/install.sh
   ```
   It copies the script into the stack folder, installs the systemd units
   (enabling the boot timer), writes `updater.env`, makes root own the stack's
   files, and runs `--check`. It turns the timer on only if the check passes. A
   check that fails for a passing reason, such as a fetch timeout, also leaves
   the timer off until you run the installer again.

   Optional: so that the boot run measures time with a synchronised clock (a
   Pi without its RTC battery boots with a stale one), make `time-sync.target`
   wait for NTP:
   ```sh
   sudo systemctl enable systemd-time-wait-sync.service
   ```
7. **Notifications (recommended).** Edit `/opt/stacks/ghostwriter/updater.env`
   and set `NOTIFY_URL` (an ntfy topic) and `HEALTHCHECK_URL`
   (healthchecks.io). Without them, failures show only in the journal.
8. **First update.** The first commit installs after the 48-hour soak. To start
   it now instead:
   ```sh
   sudo MIN_SOURCE_AGE_HOURS=0 /opt/stacks/ghostwriter/ghostwriter-update.sh
   ```
   The first django build on a Pi 5 is slow (tens of minutes), and it needs
   about 8 GB free. Later builds reuse Docker's build cache. BuildKit runs the
   build inside dockerd, so the unit can't limit its memory. Keep an eye on the
   first one.

## Everyday commands

| To | Run |
|---|---|
| See what is installed, what is due, and whether the stack passes its checks (exit 0 ok, 1 problem, 3 an update is running) | `sudo /opt/stacks/ghostwriter/ghostwriter-update.sh --check` |
| Run the nightly job now, and follow it | `sudo systemctl start --no-block ghostwriter-update.service; journalctl -u ghostwriter-update -f` |
| Install the tracked commit now, without the soak | `sudo MIN_SOURCE_AGE_HOURS=0 /opt/stacks/ghostwriter/ghostwriter-update.sh` |
| Stop a commit from being installed | `echo SKIP_SHA=<40-character id> \| sudo tee -a /opt/stacks/ghostwriter/updater.env` |
| Try a skipped commit again | delete it from the `SKIPPED=` line in `.updater/state` and from any `SKIP_SHA=` line in `updater.env` |
| Go back to the previous version | `sudo /opt/stacks/ghostwriter/ghostwriter-update.sh --rollback --yes` |
| Finish a rollback that failed, once its cause is fixed | `sudo /opt/stacks/ghostwriter/ghostwriter-update.sh --retry-rollback` |
| Record a failed rollback you finished by hand | `sudo /opt/stacks/ghostwriter/ghostwriter-update.sh --mark-rolled-back` |
| Allow a commit that isn't a descendant, for one run | `sudo ALLOW_DOWNGRADE=1 /opt/stacks/ghostwriter/ghostwriter-update.sh` |
| See the last runs | `journalctl -u ghostwriter-update -n 100 --no-pager` |
| See why an update failed | `sudo less /opt/stacks/ghostwriter/.updater/failed-<commit>.log` |
| Next scheduled run | `systemctl list-timers ghostwriter-update.timer` |
| Pause updates (the boot run still finishes unfinished work; add `ghostwriter-update-resume.timer` to stop that too) | `sudo systemctl disable --now ghostwriter-update.timer` |
| Update the updater itself (after the fork changes it) | `cd ~/gw-fork && git pull && sudo fork/pi-updater/install.sh` |

How `--rollback` works:
- It first checks that the previous images and the dump are still there. If
  not, it refuses and changes nothing.
- It saves a dump of the current database to `backups/db-pre-rollback-…`, then
  restores the dump taken just before the current version was installed.
  Anything written to Ghostwriter since then is no longer in the database
  (only in that pre-rollback dump); media files are kept.
- It marks the version you left as skipped, and drops its images.
- It goes back one step only.
- Without `--yes` it only shows what it would do.

The timer runs at 02:10 plus up to 30 minutes, ahead of Pi-hole's 04:30 window.
A run that is still going at 04:30 waits (up to 30 minutes) for
`pihole-update.service` before it stops or swaps anything. Pi-hole's updater
doesn't wait for this one, so a long first build can overlap it. That costs
CPU and disk, and while Pi-hole's container is being replaced, DNS: a fetch or
pull at that moment fails, and the run stops without changing anything. This
updater never touches the Pi-hole stack.

## Settings

All settings are optional, in `updater.env`, or set in the environment for one
run. `updater.env.example` lists them with their defaults:

- **`GW_TRACK`:** `branch:<name>` or `tag:<glob>`.
- **`MIN_SOURCE_AGE_HOURS`:** the soak window.
- **`SKIP_SHA`:** commits not to install. Repeat the line for several.
- **`NOTIFY_URL` / `HEALTHCHECK_URL`:** alerts and dead-man's switch. They are
  passed to curl on stdin, never on its command line.
- **`WAIT_TIMEOUT_SECONDS` / `STABLE_SECONDS`:** how long the stack may take to
  come up, and how long it must then stay up.
- **`MIN_FREE_GB`:** free space needed for a build.
- **`KEEP_BACKUPS` / `BACKUP_MEDIA`:** how many backups to keep, and whether to
  save media.
- **`BUILD_CACHE_PRUNE_HOURS`:** build-cache pruning, which is machine-wide.
- **`GITHUB_TOKEN_FILE`:** only if the fork becomes private.

`ALLOW_DOWNGRADE` and `ROLLBACK_WITHOUT_BACKUP` are read only from the
environment, so they can't be left on by accident. `RUN_BUDGET_SECONDS` is too:
the unit sets it to its `TimeoutStartSec`, and a run by hand has no time limit.
`GW_STACK_DIR` defaults to the folder the script is in.

The stack needs, as the fork's Pi compose file has them: a healthcheck on
postgres (a rollback waits on it), restart policies on the long-running
services, and nginx publishing 443. The functional check signs in as the first
active superuser with the host `localhost`, or the first entry of
`DJANGO_ALLOWED_HOSTS` if `localhost` isn't in it.

## Files in `/opt/stacks/ghostwriter`

| File | Written by | Holds |
|---|---|---|
| `compose.yaml`, `.env` | you (owned by root) | the stack and its secrets |
| `compose.override.yaml` | the updater | the images that run; don't edit it |
| `updater.env` | you (owned by root) | the settings above |
| `ghostwriter-update.sh` | `install.sh` | the script the timer runs |
| `.updater/state` | the updater | the installed, previous and skipped commits, and any unfinished step |
| `.updater/sets/` | the updater | one image set per version; the current and previous are kept |
| `.updater/src/` | the updater | the fork checkout it builds from |
| `.updater/failed-*.log` | the updater | container logs from the last five failed attempts |
| `backups/` | the updater | `db-<version>-<time>.sql.gz`, its `.counts` fingerprint, and `media-<version>-<time>.tgz`; `db-pre-rollback-…` from rollbacks; the newest five sets, plus any a rollback would need |

The updater also leaves its dumps in the `ghostwriter_postgres_backups` volume
and keeps the newest five of its own there. It doesn't touch dumps you make
yourself.

## Uninstall

```sh
sudo systemctl disable --now ghostwriter-update.timer ghostwriter-update-resume.timer
sudo rm /etc/systemd/system/ghostwriter-update{,-notify,-resume}.service /etc/systemd/system/ghostwriter-update{,-resume}.timer
sudo systemctl daemon-reload
```

The stack keeps running on the images in `compose.override.yaml`.

## Tested, and not

These were rehearsed on amd64 (Docker 29.10, Compose 5.8). The real stack ran
with stand-in fork images: upstream v7.3.9 with the fork's `ghostwriter/`,
`config/` and Hasura metadata layered on, so they carry the fork's real
migrations and event triggers.

**Covered,** after four independent reviews (33 findings, then 24, 14 and 10
more) were fixed or, for a few, documented as how it works:
- **Taking over:** a Portainer-run stack, including the refusal before the move.
- **Soak and notices:** the notice, its hold-back when the notice can't be
  delivered, and the installs after it.
- **Migrations:** the fork's migrations applied.
- **Rollback on failure,** each time with the database restored to its
  fingerprint and the canary table gone:
  - a crash;
  - a failing one-shot service;
  - a bad migration plus broken Hasura metadata;
  - a queue that crash-loops;
  - a broken new upstream postgres image;
  - nginx's port taken during the switch.
- **Runs killed partway:** during the backup, during the switch (with SIGKILL,
  and with SIGTERM, which also stopped compose), before the override was
  replaced, during an automatic rollback's restore, right after a rollback's
  checked restore (not restored again), and during a manual `--rollback`. The
  next run finished each one, including after compose had left half-recreated
  containers behind.
- **A switch checked by a later run:** killed during its checks, then data
  written and a container crashed once. The next run failed it, saved the
  database (the data was in the saved dump) and rolled back.
- **The Docker daemon restarting** under a running stack, and the next run.
- **Failed rollbacks:** a restore that hits a bad SQL statement, and a start
  that fails. Each ended in `ROLLBACK_FAILED`, a notification, and a working
  `--retry-rollback`. The by-hand steps in that file work too:
  `--mark-rolled-back` refused when the restore step was left out, and
  accepted once it was done.
- **A save that fails before the restore** of a switch two hours old: the
  rollback stopped with the data still in the database, a plain
  `--retry-rollback` refused again, and `ROLLBACK_WITHOUT_BACKUP=1` restored.
- **Skips:** set in `updater.env` together with those recorded after failures.
- **Refusals:** a force-pushed older commit, a symlinked `VERSION`, a broken
  running stack, a stray override file, a non-root `.env`, and a bad setting
  (the failure ping still went out).
- **Upgrades and tags:** the PostgreSQL major-version guard, a new upstream
  `VERSION` from a local registry, tag tracking, and a deleted tag.
- **Same-version switches:** postgres and redis are kept with an earlier restart
  on their count.
- **Housekeeping:** backup retention down to one set with the rollback dump
  kept, a full disk while writing the state (the run stops and the state is
  kept), an inherited `TMP` left alone, no `updater.env` at all, `--rollback`
  without `--yes` changing nothing, `--rollback --yes` finishing unfinished
  work and stopping there, `--resume`, the `--check` exit codes, the
  gate with `DJANGO_ALLOWED_HOSTS` lacking `localhost`, and every gate check
  shown to fail when its service is down.

**Not covered:**
- A real build of the fork's images. The rehearsal sandbox blocks the build's
  Alpine and npm downloads; you've built these images on the Pi before.
- arm64, and the Pi 5's build time and memory.
- The systemd units under a running systemd, including the boot unit, and
  `install.sh` itself. The units pass `systemd-analyze verify` offline.
- Arcane managing the folder.
- Restoring media.
