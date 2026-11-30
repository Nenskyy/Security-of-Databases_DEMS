"""Recovery of a backup set into a new, isolated Docker project. Started by a person.

    python3 backup/restore.py verify  <set-folder>
    python3 backup/restore.py fetch   <backup-id>            from secondary storage
    .venv/bin/python backup/restore.py restore <set-folder> --name NAME
            [--secrets FILE] [--keys FOLDER] [--port N]

It never writes to an existing container, volume or network. GPG asks for the
passphrase of the recovery key. With --secrets (a file in the format of .env,
holding the values valid at backup time) the restored database is also checked.

Exit code of "restore": 0 recovered and all functional checks passed, 5 recovered
but not or not completely verified, 1 failed. An administrator review is always
required before the recovered database is used.
"""
import base64
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import common
import secondary
from common import BackupError, Refused, log

PREFIX = "dems_recovery_"
RESERVED_PORTS = {8080, 8088, 8182, 8443, 18088}   # ports of the project deployment
COMPOSE_FILE = common.REPOSITORY / "backup" / "compose.recovery.yml"
GRAPH = "/graphspaces/DEFAULT/graphs/hugegraph"


# ---- the backup set -------------------------------------------------------------
def staged_set(config, source, staging):
    """Copy the set into a private folder and verify the copy, so that the files
    cannot change between the checks and the extraction."""
    source = source.resolve()
    if not source.is_dir():
        raise Refused(f"no such backup set: {source}")
    for item in source.iterdir():
        if item.is_symlink() or not item.is_file():
            raise Refused(f"unexpected entry in the set: {item.name}")
        shutil.copyfile(item, staging / item.name)
    return common.verify_set(config, staging, source.name)


def decrypt(keys, archive, status, consumer):
    """gpg -> gzip -> consumer(plain tar stream). Raises if any step fails."""
    environment = dict(os.environ)
    if sys.stdin.isatty():
        environment["GPG_TTY"] = os.ttyname(sys.stdin.fileno())
    status.unlink(missing_ok=True)
    decryptor = subprocess.Popen(["gpg", "--homedir", str(keys), "--status-file", str(status),
                                  "--decrypt", str(archive)],
                                 stdout=subprocess.PIPE, env=environment)
    unpack = subprocess.Popen(["gzip", "-dc"], stdin=decryptor.stdout, stdout=subprocess.PIPE)
    decryptor.stdout.close()
    failure = "decryption failed: wrong key, wrong passphrase or damaged archive"
    try:
        result = consumer(unpack.stdout)
        while unpack.stdout.read(1 << 20):   # let gzip and gpg finish
            pass
        failed = [p.args[0] for p in (decryptor, unpack) if p.wait(timeout=3600) != 0]
    except (BackupError, OSError) as problem:
        try:   # a failed decryption also breaks the reader: report the real cause
            if decryptor.wait(timeout=10) != 0:
                raise BackupError(failure) from problem
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        for process in (decryptor, unpack):
            if process.poll() is None:
                process.kill()
                process.wait()
    if failed or "DECRYPTION_OKAY" not in status.read_text("utf-8"):
        raise BackupError(failure)
    return result


# ---- the target -----------------------------------------------------------------
def check_target(config, name, port):
    """The target must be new in every respect."""
    if not name or len(name) > 20 or not all(c.islower() or c.isdigit() or c == "-"
                                             for c in name):
        raise Refused("--name: 1 to 20 characters of a-z, 0-9 and '-'")
    project = PREFIX + name
    volume = f"{project}_server-data"
    if project == config.source["project"] or volume == config.source["volume"]:
        raise Refused("the source project is never a recovery target")
    if common.project_containers(project) or common.inspect("volume", volume) \
            or common.inspect("network", f"{project}_default"):
        raise Refused(f"{project} already has containers, a volume or a network; "
                      "choose a new name")
    if port in RESERVED_PORTS or not 1024 <= port <= 65535:
        raise Refused(f"port {port} is not allowed for a recovery")
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            raise Refused(f"port {port} is already in use") from None
    return project, volume


def fill_volume(config, manifest, staging, keys, volume):
    """Create the new volume, extract into it and compare every file."""
    project = volume.removesuffix("_server-data")
    common.docker("volume", "create", "--label", f"com.docker.compose.project={project}",
                  "--label", "com.docker.compose.volume=server-data", volume)
    listing = common.helper_command(config, volume, ["find", "/v", "-mindepth", "1"])
    if common.run(listing).stdout.strip():
        raise BackupError("the new volume is not empty")

    def extract(stream):
        result = subprocess.run(
            common.helper_command(config, volume, ["tar", "-C", "/v", "-xf", "-"], writable=True),
            stdin=stream, timeout=3600)
        if result.returncode:
            raise BackupError("extraction into the new volume failed")

    decrypt(keys, staging / common.ARCHIVE, staging / "gpg-status", extract)
    top = manifest["inventory"]["."]   # tar does not change the existing top folder
    common.run(common.helper_command(
        config, volume, ["sh", "-c", 'chown "$1" /v && chmod "$2" /v', "sh",
                         f"{top['uid']}:{top['gid']}", format(top["mode"], "o")], writable=True))
    reading = subprocess.Popen(
        common.helper_command(config, volume, ["tar", "-C", "/v", "-cf", "-", "."]),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    try:
        restored = common.read_inventory(reading.stdout)
    finally:
        reading.stdout.close()
        code = reading.wait(timeout=600)
    if code:
        raise BackupError("the restored volume could not be read")
    common.require_same(manifest["inventory"], restored, "the restored volume")


class Target:
    """The Compose project of one recovery."""

    def __init__(self, config, project, volume, port):
        self.config, self.project, self.volume, self.port = config, project, volume, port
        self.env_file = config.state / "recovery" / f"{project}.env"

    def compose(self, *arguments, **options):
        # Variables of the caller must not override the settings of the target.
        environment = {k: v for k, v in os.environ.items()
                       if not k.startswith(("RECOVERY_", "COMPOSE_"))}
        return common.run(["docker", "compose", "-p", self.project, "--env-file",
                           self.env_file, "-f", COMPOSE_FILE, *arguments],
                          env=environment, **options)

    def write_settings(self, image):
        """New administrator password and token secret for the configuration. The
        administrator password stored in the backup stays the valid one."""
        recovery = self.config.recovery
        values = {"RECOVERY_IMAGE": image, "RECOVERY_VOLUME": self.volume,
                  "RECOVERY_PORT": self.port,
                  "RECOVERY_ADMIN_PASSWORD": secrets.token_urlsafe(12),
                  "RECOVERY_TOKEN_SECRET": base64.b64encode(secrets.token_bytes(32)).decode(),
                  "RECOVERY_JAVA_OPTIONS": f"'{recovery['java_options']}'",
                  "RECOVERY_MEMORY_LIMIT": recovery["memory_limit"]}
        common.private_dir(self.env_file.parent)
        common.write_private(self.env_file,
                             "".join(f"{k}={v}\n" for k, v in values.items()))

    def container(self):
        found = common.project_containers(self.project)
        if len(found) != 1:
            raise BackupError(f"expected one container in {self.project}")
        return found[0]

    def check_isolation(self):
        info = common.inspect("container", self.container())
        wanted = [{"HostIp": "127.0.0.1", "HostPort": str(self.port)}]
        if info["HostConfig"]["PortBindings"] != {"8080/tcp": wanted}:
            raise BackupError("the target does not listen on localhost only")
        named = {m.get("Name") for m in info["Mounts"]
                 if m["Destination"] == self.config.source["data_path"]}
        if named != {self.volume}:
            raise BackupError("the target does not use the new volume")

    def check_authentication(self):
        url = f"http://127.0.0.1:{self.port}{GRAPH}/schema/vertexlabels"
        direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with direct.open(url, timeout=30) as response:
                status = response.status
        except urllib.error.HTTPError as answer:
            status = answer.code
        except OSError as problem:
            raise BackupError(f"the target does not answer: {problem}") from problem
        if status != 401:
            raise BackupError(f"a request without password returned {status}, expected 401")

    def start(self):
        timeout = self.config.backup["health_timeout_seconds"]
        self.compose("up", "-d", "--wait", "--wait-timeout", str(timeout), "--pull", "never",
                     timeout=timeout + 60)
        self.check_isolation()
        self.check_authentication()
        logs = common.run(["docker", "logs", self.container()])
        if b"Skip init-store" not in logs.stdout + logs.stderr:
            raise BackupError("the server did not recognise the restored database")
        threshold = int(self.config.recovery["slow_query_threshold_ms"])
        if threshold:
            container = self.container()
            common.docker("exec", container, "sed", "-i",
                          f"s/^log.slow_query_threshold=.*/log.slow_query_threshold={threshold}/",
                          "/hugegraph-server/conf/rest-server.properties")
            common.docker("restart", "-t", "60", container, timeout=180)
            common.wait_healthy(container, timeout)
            self.check_authentication()

    def stop(self):
        self.compose("stop", "-t", "60", check=False, timeout=180)


REVIEW = """
SECURITY REVIEW before any use of the recovered database:
  - Passwords of backup time are valid again, including the administrator password.
  - Accounts and permissions removed after the backup exist again.
  - Compare users, groups and permissions with what is intended today.
  - Remove revoked accounts and change passwords. Rotate secrets if they leaked.
  - Keep the server on localhost until the review is finished.
  - Using it in place of the project database is a separate, manual decision.
"""


def removal_commands(target):
    """Printed only; nothing is deleted automatically. The data volume is declared
    external in Compose, so 'down -v' keeps it and it needs its own command."""
    return ("\nTo remove this recovery later, by hand:\n"
            f"  docker compose -p {target.project} --env-file {target.env_file} "
            f"-f {COMPOSE_FILE} down -v\n"
            "      removes the container, its network and its unnamed application volume\n"
            f"  docker volume rm {target.volume}\n"
            "      DELETES the recovered database; run it only when it is no longer needed\n"
            f"  rm {target.env_file}")


def restore(config, arguments):
    started = time.monotonic()
    stamp = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    port = arguments.port or config.recovery["port"]
    keys = Path(arguments.keys).expanduser() if arguments.keys else config.admin_gnupg
    if not keys.is_dir():
        raise Refused(f"recovery key folder not found: {keys}")
    secrets_file = Path(arguments.secrets).expanduser() if arguments.secrets else None
    if secrets_file:
        import verify_restore   # needs the project's Python environment
        verify_restore.load_secrets(secrets_file)
    project, volume = check_target(config, arguments.name, port)
    durations = {}

    def lap(label, since):
        durations[label] = round(time.monotonic() - since, 1)

    target = Target(config, project, volume, port)
    started_target = False
    staging = Path(tempfile.mkdtemp(dir=common.private_dir(config.state / "staging")))
    try:
        manifest = staged_set(config, Path(arguments.set), staging)
        for image in (manifest["image"], config.images["helper"]):
            if common.inspect("image", image) is None:
                raise Refused(f"image not present locally: {image}")
        if manifest["image"] != config.images["server"]:
            raise Refused("the backup needs another server image than the configured one")
        log.info("%s: signature and checksum verified", manifest["backup_id"])

        # First pass: check the complete content before anything is created.
        step = time.monotonic()
        content = decrypt(keys, staging / common.ARCHIVE, staging / "gpg-status",
                          common.read_inventory)
        common.require_same(manifest["inventory"], content, "the archive content")
        common.require_stores(content)
        lap("content_check_seconds", step)
        log.info("archive content equals the signed inventory (%d entries)", len(content))

        step = time.monotonic()
        check_target(config, arguments.name, port)
        fill_volume(config, manifest, staging, keys, volume)
        lap("extract_and_compare_seconds", step)
        log.info("new volume %s filled and compared", volume)

        step = time.monotonic()
        target.write_settings(manifest["image"])
        started_target = True
        target.start()
        lap("start_seconds", step)
        lap("restore_to_running_seconds", started)
        log.info("%s runs on http://127.0.0.1:%d", project, port)

        results = None
        if secrets_file:
            step = time.monotonic()
            results = verify_restore.run_checks(f"http://127.0.0.1:{port}", secrets_file)
            lap("verification_seconds", step)
        lap("total_seconds", started)
    except BaseException:
        if started_target:
            log.error("stopping %s; its volume is kept for analysis", project)
            target.stop()
        raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)   # encrypted working copy
        subprocess.run(["gpgconf", "--homedir", str(keys), "--kill", "gpg-agent"], check=False)

    verification = "not run" if results is None else verify_restore.outcome(results)
    # Three separate statements: the tool never declares a database ready for use.
    status = {"physical_recovery": "completed", "functional_verification": verification,
              "administrator_review": "required",
              "ready_for_use": "no" if verification == "failed" else
                               "only after the administrator review"
                               if verification == "passed" else "not verified"}
    report = config.state / "reports" / f"{project}-{stamp}.json"
    common.private_dir(report.parent)
    common.write_private(report, json.dumps(
        {"backup_id": manifest["backup_id"], "project": project, "port": port,
         **status, "durations": durations, "checks": results}, indent=1) + "\n")
    print(REVIEW)
    print("\n".join(f"{key.replace('_', ' ')}: {value}" for key, value in status.items()))
    print(f"Report: {report}")
    if verification in ("not run", "incomplete"):
        print("To run all checks, use a secrets file with every password:\n"
              f"  .venv/bin/python backup/verify_restore.py --port {port} --secrets FILE")
    print(removal_commands(target))
    if verification == "failed":
        target.stop()
        raise BackupError("verification FAILED; the recovery server was stopped. "
                          "Do not use this database.")
    log.info("%s: physical recovery completed in %.1f s; functional verification %s; "
             "administrator review required", project, durations["total_seconds"], verification)
    return common.OK if verification == "passed" else common.NOT_VERIFIED


def main():
    parser = common.argument_parser(__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("verify").add_argument("set")
    commands.add_parser("fetch").add_argument("backup_id")
    one = commands.add_parser("restore")
    one.add_argument("set")
    one.add_argument("--name", required=True, help="suffix of the new project")
    one.add_argument("--secrets", help="values of .env valid at backup time")
    one.add_argument("--keys", help="GPG folder with the recovery key")
    one.add_argument("--port", type=int)
    arguments = parser.parse_args()
    os.umask(0o077)
    try:
        config = common.load_config(arguments.config)
        common.setup_logging(config)
        if arguments.command == "verify":
            folder = Path(arguments.set).resolve()
            manifest = common.verify_set(config, folder, folder.name)
            log.info("%s: complete, signed by a trusted key, checksum correct (%s, %s)",
                     manifest["backup_id"], manifest["reason"], manifest["created_utc"])
            return common.OK
        with common.exclusive_lock(config):
            if arguments.command == "fetch":
                folder = secondary.fetch(config, arguments.backup_id)
                common.verify_set(config, folder, folder.name)
                log.info("fetched and verified: %s", folder)
                return common.OK
            return restore(config, arguments)
    except BackupError as problem:
        log.error("%s", problem)
        return problem.code
    except KeyboardInterrupt:
        log.error("interrupted")
        return common.FAILED
    except Exception:
        log.exception("unexpected error")
        return common.FAILED


if __name__ == "__main__":
    sys.exit(main())
