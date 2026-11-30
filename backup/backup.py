"""Full cold backup of the HugeGraph data volume.

    python3 backup/backup.py run [--reason manual|scheduled]
    python3 backup/backup.py recover-source     start a server left stopped by a failed job
    python3 backup/backup.py transfer           send local sets to secondary storage again

Exit codes: 0 success, 1 failed (server returned to its earlier state), 2 refused
before any change, 3 local backup ok but secondary storage failed, 4 CRITICAL:
the server could not be restarted.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone

import common
import secondary
from common import BackupError, Refused, log


class RestartFailed(BackupError):
    code = common.CRITICAL


class Interrupted(BaseException):
    """A stop signal. Not an Exception, so that no error handler swallows it."""


STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class Signals:
    """The first stop signal ends the job, but it waits while the server is being
    stopped or started again. Once the job is ending, further signals are only
    recorded and cannot interrupt the restart or the clean-up."""

    def __init__(self):
        self.deferred, self.received = False, None

    def install(self):
        for number in STOP_SIGNALS:
            signal.signal(number, self.handle)

    def ignore(self):
        """The job is over. Python restores the default actions while it exits, so a
        late signal would otherwise replace the exit status."""
        self.defer()
        for number in STOP_SIGNALS:
            signal.signal(number, signal.SIG_IGN)

    def handle(self, number, frame):
        self.received = self.received or number
        if not self.deferred:
            self.defer()
            self.interrupt()

    def defer(self):
        """From here on a signal is only recorded."""
        self.deferred = True

    def interrupt(self):
        raise Interrupted(f"interrupted by {signal.Signals(self.received).name}")

    def resume(self):
        """End a protected phase and act on a signal that arrived meanwhile."""
        if self.received is not None:
            self.interrupt()
        self.deferred = False

    @contextmanager
    def shield(self):
        self.defer()
        yield
        self.resume()


signals = Signals()


def gpg_operator(config, *arguments):
    return ["gpg", "--homedir", str(config.gnupg), "--batch", "--no-tty",
            *map(str, arguments)]


def encrypt_command(config, output):
    return gpg_operator(config, "--compress-algo", "none", "--recipient-file",
                        config.recipient_key, "--output", output, "--encrypt")


def sign(config, file, signature):
    common.run(gpg_operator(config, "--local-user", config.keys["signing"] + "!",
                            "--output", signature, "--detach-sign", file))
    common.verify_signature(config, file, signature)


# ---- checks before any outage ---------------------------------------------------
def find_source(config):
    """The one server container of the source project, after identity checks."""
    source = config.source
    found = common.project_containers(
        source["project"], "--filter", f"label=com.docker.compose.service={source['service']}")
    if len(found) != 1:
        raise Refused(f"expected one container for {source['project']}, found {len(found)}")
    info = common.inspect("container", found[0])
    mounted = [m.get("Name") for m in info["Mounts"] if m["Destination"] == source["data_path"]]
    if mounted != [source["volume"]]:
        raise Refused(f"the server does not use the configured volume {source['volume']}")
    running = common.docker("ps", "-q", "--no-trunc", "--filter",
                            f"volume={source['volume']}").split()
    if set(running) - {info["Id"]}:
        raise Refused("another running container uses the data volume")
    image = common.inspect("image", info["Image"])
    if config.images["server"] not in (image or {}).get("RepoDigests", []):
        raise Refused("the server image is not the pinned image of the configuration")
    return info


def check_keys(config):
    """Encrypt and sign a small test file, so that unusable keys cause no outage."""
    shown = common.run(gpg_operator(config, "--with-colons", "--show-keys",
                                    config.recipient_key)).stdout.decode().splitlines()
    primary = [line.split(":")[0] for line in shown].count("pub")
    fingerprints = [line.split(":")[9] for line in shown if line.startswith("fpr:")]
    if primary != 1 or fingerprints[0] != config.keys["recipient"]:
        raise Refused("the recovery public key does not have the pinned fingerprint")
    test = config.state / "keytest"
    outputs = [test.with_suffix(".gpg"), test.with_suffix(".sig")]
    try:
        common.write_private(test, "key test\n")
        for output in outputs:
            output.unlink(missing_ok=True)
        common.run([*encrypt_command(config, outputs[0]), test])
        sign(config, test, outputs[1])
    except BackupError as problem:
        raise Refused(f"the keys cannot be used: {problem}") from problem
    finally:
        for path in (test, *outputs):
            path.unlink(missing_ok=True)


def preflight(config):
    source = find_source(config)
    if common.inspect("image", config.images["helper"]) is None:
        raise Refused("the helper image is not present locally")
    check_keys(config)
    common.private_dir(config.store)
    if not os.access(config.store, os.W_OK):
        raise Refused(f"{config.store} is not writable")
    sizes = [(p / common.ARCHIVE).stat().st_size for p in common.complete_sets(config)
             if (p / common.ARCHIVE).is_file()]
    needed = max([config.backup["min_free_mb"] * 2**20, *(2 * size for size in sizes[-1:])])
    if shutil.disk_usage(config.store).free < needed:
        raise Refused(f"less than {needed // 2**20} MB free for the backup store")
    state = source["State"]
    if state["Status"] == "running":
        try:
            common.wait_healthy(source["Id"], config.backup["health_timeout_seconds"])
        except BackupError as problem:
            raise Refused(str(problem)) from problem
    elif not (state["Status"] == "exited" and state["ExitCode"] in (0, 143)):
        raise Refused(f"the server is {state['Status']} (exit code {state['ExitCode']}); "
                      "it must be healthy or cleanly stopped")
    return source


# ---- stop, copy, restart ----------------------------------------------------------
def marker(config):
    return config.state / "source-stopped.json"


def stop_server(config, container):
    limit = config.backup["stop_timeout_seconds"]
    common.run(["docker", "stop", "-t", limit, container], timeout=limit + 60)
    state = common.inspect("container", container)["State"]
    if state["Status"] != "exited" or state["ExitCode"] not in (0, 143) or state["OOMKilled"]:
        raise BackupError(f"the server did not stop cleanly (exit code {state['ExitCode']})")


def start_server(config, container):
    """Start the server again and remove the marker. Failure here is critical."""
    try:
        common.run(["docker", "start", container], timeout=120)
        common.wait_healthy(container, config.backup["health_timeout_seconds"])
    except BackupError as problem:
        raise RestartFailed(f"CRITICAL: the server could not be restarted: {problem}. "
                            "Check it now, then run 'backup.py recover-source'.") from problem
    marker(config).unlink(missing_ok=True)


def recover_source(config):
    """Repair after a killed process or power loss. Does nothing without a marker."""
    if not marker(config).exists():
        return
    container = json.loads(marker(config).read_text("utf-8"))["container"]
    if container != find_source(config)["Id"]:
        raise RestartFailed("CRITICAL: the stopped server of an earlier job no longer "
                            f"matches the configuration; see {marker(config)}")
    log.warning("an earlier job left the server stopped; starting it")
    with signals.shield():
        start_server(config, container)
        log.info("server healthy again")


def capture(config, archive):
    """Stream the stopped volume: tar -> inventory -> gzip -> encryption. No
    unencrypted copy is written to disk."""
    volume = config.source["volume"]
    processes = []

    def start(command, **options):
        process = subprocess.Popen(command, **options)
        processes.append(process)
        return process

    try:
        tar = start(common.helper_command(config, volume, ["tar", "-C", "/v", "-cf", "-", "."]),
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        compress = start(["gzip", "-c"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        start(encrypt_command(config, archive), stdin=compress.stdout)
        compress.stdout.close()
        entries = common.read_inventory(tar.stdout, copy_to=compress.stdin)
        compress.stdin.close()
        failed = [p.args[0] for p in processes if p.wait(timeout=3600) != 0]
        if failed:
            raise BackupError(f"the copy failed in: {', '.join(failed)}")
    except OSError as problem:      # for example a full disk or a broken pipe
        raise BackupError(f"the copy failed: {problem}") from problem
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait()
    common.require_stores(entries)
    return entries


# ---- publication and retention ---------------------------------------------------
def repository_commit():
    result = common.run(["git", "-C", common.REPOSITORY, "rev-parse", "HEAD"], check=False)
    return result.stdout.decode().strip() or "unknown"


def publish(config, partial, backup_id, details, entries):
    """Write and sign the manifest, verify the set, then rename it into place."""
    archive = partial / common.ARCHIVE
    archive.chmod(0o600)
    manifest = {
        "format": common.FORMAT_VERSION, "backup_id": backup_id, **details,
        "source_project": config.source["project"], "volume": config.source["volume"],
        "image": config.images["server"], "repository_commit": repository_commit(),
        "secrets_label": config.keys["secrets_label"],
        "recipient": config.keys["recipient"], "signer": config.keys["signing"],
        "archive_size": archive.stat().st_size,
        "archive_sha256": common.sha256_file(archive),
        "inventory": entries,
    }
    common.write_private(partial / common.MANIFEST,
                         json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    sign(config, partial / common.MANIFEST, partial / common.SIGNATURE)
    (partial / common.SIGNATURE).chmod(0o600)
    common.verify_set(config, partial, backup_id)
    final = config.store / backup_id
    if final.exists():
        raise BackupError(f"{final} already exists; existing backups are never overwritten")
    for path in (*(partial / name for name in common.SET_FILES), partial):
        common.sync(path)
    os.rename(partial, final)
    common.sync(config.store)
    return final


def transferred(config, backup_id):
    return config.state / "transferred" / backup_id


def send(config, folder):
    common.verify_set(config, folder, folder.name)
    secondary.put(config, folder)
    common.private_dir(transferred(config, folder.name).parent)
    transferred(config, folder.name).touch()
    log.info("%s stored on secondary storage and verified", folder.name)


def apply_retention(config):
    """Keep the newest scheduled sets that are complete, signed and undamaged.
    Only such sets are counted or removed. Damaged sets are reported and left for
    the operator; manual sets and unfinished folders are never touched."""
    scheduled = []
    for folder in common.complete_sets(config):
        if not folder.name.endswith("-scheduled"):
            continue
        try:
            manifest = common.verify_set(config, folder, folder.name)
        except (BackupError, OSError, ValueError, KeyError) as problem:
            log.warning("retention neither counts nor removes %s: %s", folder.name, problem)
            continue
        if manifest["reason"] == "scheduled":
            scheduled.append(folder)
    for folder in scheduled[:-config.backup["keep_scheduled"]]:   # oldest first
        if config.secondary["enabled"] and not transferred(config, folder.name).exists():
            log.warning("keeping %s: not yet on secondary storage", folder.name)
            continue
        shutil.rmtree(folder)
        transferred(config, folder.name).unlink(missing_ok=True)
        log.info("retention removed %s", folder.name)


# ---- jobs ---------------------------------------------------------------------------
def run_backup(config, reason):
    recover_source(config)
    source = preflight(config)
    created = datetime.now(timezone.utc)
    backup_id = f"dems-{created:%Y%m%dT%H%M%SZ}-{reason}"
    partial = config.store / f"{backup_id}.partial"
    partial.mkdir(mode=0o700)
    log.info("%s started", backup_id)

    started = time.monotonic()
    must_restart = source["State"]["Status"] == "running"
    # Two levels: even a signal that arrives while the inner clean-up begins
    # cannot skip the restart in the outer one.
    try:
        try:
            if must_restart:
                with signals.shield():
                    common.write_private(marker(config),
                                         json.dumps({"container": source["Id"]}))
                    stop_server(config, source["Id"])
                log.info("server stopped after %.1f s", time.monotonic() - started)
            else:
                log.info("server was already stopped; it will stay stopped")
            entries = capture(config, partial / common.ARCHIVE)
        finally:
            signals.defer()
    finally:
        if must_restart and marker(config).exists():
            start_server(config, source["Id"])
            log.info("server healthy again; outage %.1f s", time.monotonic() - started)
    signals.resume()   # a signal during the restart ends the job here

    folder = publish(config, partial, backup_id,
                     {"reason": reason, "created_utc": created.isoformat(timespec="seconds")},
                     entries)
    log.info("%s published: %d bytes, %d entries, %.1f s", backup_id,
             (folder / common.ARCHIVE).stat().st_size, len(entries), time.monotonic() - started)

    code = common.OK
    if config.secondary["enabled"]:
        try:
            send(config, folder)
        except (BackupError, OSError) as problem:
            log.error("secondary storage failed, the local backup is complete: %s", problem)
            code = common.SECONDARY_FAILED
    try:
        apply_retention(config)
    except OSError as problem:
        log.error("retention failed: %s", problem)
    return code


def transfer(config):
    if not config.secondary["enabled"]:
        raise Refused("secondary storage is not enabled in the configuration")
    code = common.OK
    for folder in common.complete_sets(config):
        if transferred(config, folder.name).exists():
            continue
        try:
            send(config, folder)
        except (BackupError, OSError) as problem:
            log.error("%s not transferred: %s", folder.name, problem)
            code = common.SECONDARY_FAILED
    return code


def main():
    parser = common.argument_parser(__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run").add_argument("--reason", choices=("manual", "scheduled"),
                                            default="manual")
    commands.add_parser("recover-source")
    commands.add_parser("transfer")
    arguments = parser.parse_args()
    os.umask(0o077)
    signals.install()
    try:
        config = common.load_config(arguments.config)
        common.setup_logging(config)
        with common.exclusive_lock(config):
            if arguments.command == "run":
                return run_backup(config, arguments.reason)
            if arguments.command == "transfer":
                return transfer(config)
            recover_source(config)
            return common.OK
    except BackupError as problem:
        (log.critical if problem.code == common.CRITICAL else log.error)("%s", problem)
        return problem.code
    except Interrupted as stop:
        log.error("%s", stop)
        return common.FAILED
    except Exception:
        log.exception("unexpected error")
        return common.FAILED
    finally:
        signals.ignore()


if __name__ == "__main__":
    sys.exit(main())
