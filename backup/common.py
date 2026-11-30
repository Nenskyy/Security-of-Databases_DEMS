"""Shared code of the backup and recovery tool.

Configuration, logging, processes, Docker, GPG signatures, the backup set and the
file inventory. Standard library only.
"""
import argparse
import fcntl
import hashlib
import http.client
import json
import logging
import os
import re
import subprocess
import tarfile
import time
import tomllib
from contextlib import contextmanager
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parent.parent
FORMAT_VERSION = 1
ARCHIVE, MANIFEST, SIGNATURE = "data.tar.gz.gpg", "manifest.json", "manifest.json.sig"
SET_FILES = (ARCHIVE, MANIFEST, SIGNATURE)
BACKUP_ID = re.compile(r"dems-\d{8}T\d{6}Z-(scheduled|manual)")
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
STORES = ("m", "g", "s")   # schema, graph and system store
API_PORT = "8080/tcp"      # REST port inside the server container

# Exit codes. NOT_VERIFIED: restored, but the functional checks are not complete.
OK, FAILED, REFUSED, SECONDARY_FAILED, CRITICAL, NOT_VERIFIED = 0, 1, 2, 3, 4, 5

log = logging.getLogger("dems-backup")


class BackupError(Exception):
    """An expected failure with a message for the operator."""

    code = FAILED


class Refused(BackupError):
    """Refused before anything was changed."""

    code = REFUSED


# ---- configuration ------------------------------------------------------------
class Config:
    """Settings from the TOML file. Key and backup paths all lie below `base`."""

    def __init__(self, path):
        try:
            data = tomllib.loads(Path(path).read_text("utf-8"))
            self.base = Path(data["paths"]["base"]).expanduser().resolve()
            self.source = data["source"]
            self.images = data["images"]
            self.keys = data["keys"]
            self.backup = data["backup"]
            self.secondary = data["secondary"]
            self.recovery = data["recovery"]
            self._validate()
        except (OSError, tomllib.TOMLDecodeError) as problem:
            raise Refused(f"cannot read the configuration {path}: {problem}") from problem
        except KeyError as missing:
            raise Refused(f"missing setting in {path}: {missing}") from missing

        self.gnupg = self.base / "operator" / "gnupg"          # signing key only
        self.recipient_key = self.base / "operator" / "recovery-public.asc"
        self.ssh = self.base / "operator" / "ssh"
        self.signers = self.base / "trust" / "signers.gpg"     # trusted public keys
        self.admin_gnupg = self.base / "admin" / "gnupg"       # decryption key
        self.store = self.base / "store"
        self.state = self.base / "state"

    def _validate(self):
        outside_repository(self.base)
        for name in ("server", "helper"):
            if "@sha256:" not in self.images[name]:
                raise Refused(f"image '{name}' must be pinned by digest")
        fingerprints = [self.keys["recipient"], self.keys["signing"],
                        *self.keys["trusted_signers"]]
        if not all(FINGERPRINT.fullmatch(f) for f in fingerprints):
            raise Refused("key fingerprints must be 40 hexadecimal characters")
        if self.keys["signing"] not in self.keys["trusted_signers"]:
            raise Refused("the signing key is not in trusted_signers")
        if self.backup["keep_scheduled"] < 1:
            raise Refused("keep_scheduled must be at least 1")


def outside_repository(path):
    """Keys, secrets and backups must never be inside the repository."""
    if path == REPOSITORY or REPOSITORY in path.parents or path in REPOSITORY.parents:
        raise Refused(f"{path} must be outside the repository")


def argument_parser(description):
    parser = argparse.ArgumentParser(description=description)
    default = os.environ.get("DEMS_BACKUP_CONFIG", "~/dems-backup/config.toml")
    parser.add_argument("--config", default=default, help=f"default: {default}")
    return parser


def load_config(path):
    return Config(Path(path).expanduser())


# ---- files, logging and locking -----------------------------------------------
def private_dir(path):
    """Create a folder for the current user only, and refuse a shared one."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Refused(f"{path} must belong to you with mode 700")
    return path


def write_private(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        file.write(text)
        file.flush()
        os.fsync(file.fileno())


def sync(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def sha256_file(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def setup_logging(config):
    """Log to the screen and to state/backup.log. Messages never contain secrets."""
    private_dir(config.state)
    formatter = logging.Formatter("%(asctime)sZ %(levelname)s %(message)s",
                                  "%Y-%m-%dT%H:%M:%S")
    formatter.converter = time.gmtime
    log.setLevel(logging.INFO)
    log.handlers.clear()
    for handler in (logging.StreamHandler(),
                    logging.FileHandler(config.state / "backup.log")):
        handler.setFormatter(formatter)
        log.addHandler(handler)


@contextmanager
def exclusive_lock(config):
    """Only one backup, transfer or recovery job at a time."""
    private_dir(config.state)
    with open(config.state / "lock", "a") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("another backup or recovery job is running") from None
        yield


# ---- processes and Docker -----------------------------------------------------
def run(command, check=True, timeout=300, **options):
    command = [str(part) for part in command]
    # An own session: Ctrl+C in the terminal reaches this program, which decides
    # what to stop, and never interrupts a Docker call during the restart.
    options.setdefault("start_new_session", True)
    try:
        result = subprocess.run(command, capture_output=True, timeout=timeout, **options)
    except subprocess.TimeoutExpired:
        raise BackupError(f"{command[0]} did not finish within {timeout} s") from None
    except FileNotFoundError:
        raise Refused(f"program not found: {command[0]}") from None
    if check and result.returncode:
        message = result.stderr.decode(errors="replace").strip()[-600:]
        raise BackupError(f"{' '.join(command[:3])} failed ({result.returncode}): {message}")
    return result


def docker(*arguments, **options):
    return run(["docker", *arguments], **options).stdout.decode().strip()


def inspect(kind, name):
    """`docker <kind> inspect` as a dictionary, or None if it does not exist."""
    result = run(["docker", kind, "inspect", name], check=False)
    return None if result.returncode else json.loads(result.stdout)[0]


def project_containers(project, *filters):
    found = docker("ps", "-a", "-q", "--no-trunc", "--filter",
                   f"label=com.docker.compose.project={project}", *filters)
    return found.split()


def helper_command(config, volume, arguments, writable=False):
    """A short-lived container on one volume: no network and no Docker log, which
    would otherwise store the unencrypted stream on disk."""
    mount = f"{volume}:/v" + ("" if writable else ":ro")
    return ["docker", "run", "--rm", "-i", "--pull", "never", "--network", "none",
            "--log-driver", "none", "-v", mount, config.images["helper"], *arguments]


def require_connected(info):
    """Docker can lose the network of a container after a failed start. The health
    check runs inside the container and does not notice, but no client can connect."""
    configured = info["HostConfig"].get("PortBindings") or {}
    network = info["NetworkSettings"]
    published = network.get("Ports") or {}
    if network.get("Networks") and all(published.get(port) for port in configured):
        return
    service = info["Config"]["Labels"].get("com.docker.compose.service", "server")
    raise BackupError(
        f"the container runs but has no network or published port. Reconnect it with: "
        f"docker network connect --alias {service} {info['HostConfig']['NetworkMode']} "
        f"{info['Id'][:12]}")


def api_failure(info):
    """Ask the REST API for its version through the published port, without
    credentials. Returns None if it answers as expected, otherwise the reason."""
    published = (info["NetworkSettings"].get("Ports") or {}).get(API_PORT)
    if not published:
        return f"container port {API_PORT} is not published"
    host = published[0].get("HostIp") or "127.0.0.1"
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    # A direct connection: no proxy settings and no redirects.
    connection = http.client.HTTPConnection(host, int(published[0]["HostPort"]), timeout=10)
    try:
        connection.request("GET", "/versions")
        response = connection.getresponse()
        body = response.read()
        if response.status != 200:
            return f"HTTP {response.status}"
        document = json.loads(body)
        if not isinstance(document, dict) or "versions" not in document:
            return "the answer is not a version document"
    except (OSError, http.client.HTTPException, ValueError) as problem:
        return f"{type(problem).__name__}: {problem}"
    finally:
        connection.close()
    return None


def wait_healthy(container, timeout):
    """Wait until the server is healthy and its REST API answers through the
    published port. The health check alone runs inside the container."""
    deadline = time.monotonic() + timeout
    reason = "it did not become healthy"
    while time.monotonic() < deadline:
        info = inspect("container", container) or {}
        state = info.get("State", {})
        if state.get("Health", {}).get("Status") == "healthy":
            require_connected(info)
            failure = api_failure(info)
            if failure is None:
                return
            reason = f"healthy, but the REST API does not answer: {failure}"
        elif state.get("Status") in ("exited", "dead"):
            break
        time.sleep(2)
    raise BackupError(f"container {container[:12]} is not available: {reason}")


# ---- file inventory -----------------------------------------------------------
class _Copy:
    """Pass a stream through to a second target while it is being read."""

    def __init__(self, source, target):
        self.source, self.target = source, target

    def read(self, size=-1):
        data = self.source.read(size)
        if self.target:
            self.target.write(data)
        return data


def safe_path(name):
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if name.startswith("/") or ".." in parts:
        raise BackupError(f"unsafe path in the archive: {name}")
    return "/".join(parts) or "."


def read_inventory(stream, copy_to=None):
    """Describe every entry of an uncompressed tar stream.

    Only folders and regular files are accepted. Links and device files are
    refused, so nothing can be written outside the target during extraction.
    """
    reader = _Copy(stream, copy_to)
    entries = {}
    try:
        with tarfile.open(fileobj=reader, mode="r|") as archive:
            for member in archive:
                path = safe_path(member.name)
                if path in entries or not (member.isdir() or member.isreg()):
                    raise BackupError(f"unsupported or duplicate entry: {path}")
                entry = {"type": "dir" if member.isdir() else "file",
                         "mode": member.mode & 0o7777, "uid": member.uid, "gid": member.gid}
                if member.isreg():
                    digest = hashlib.sha256()
                    content = archive.extractfile(member)
                    for block in iter(lambda: content.read(1 << 20), b""):
                        digest.update(block)
                    entry.update(size=member.size, sha256=digest.hexdigest())
                entries[path] = entry
        while reader.read(1 << 20):   # padding after the end of the archive
            pass
    except tarfile.TarError as problem:
        raise BackupError(f"damaged archive stream: {problem}") from problem
    return entries


def require_stores(entries):
    """A usable copy has data and write-ahead log files for all three stores."""
    files = [path for path, entry in entries.items() if entry["type"] == "file"]
    for store in STORES:
        for pattern in (rf"data/{store}/CURRENT", rf"data/{store}/MANIFEST-\d+",
                        rf"wal/{store}/\d+\.log"):
            if not any(re.fullmatch(pattern, path) for path in files):
                raise BackupError(f"required database file missing: {pattern}")


def require_same(expected, found, what):
    different = sorted(path for path in expected.keys() | found.keys()
                       if expected.get(path) != found.get(path))
    if different:
        raise BackupError(f"{what} differs from the backup record in "
                          f"{len(different)} entries, first: {different[0]}")


# ---- signatures and backup sets -------------------------------------------------
def verify_signature(config, file, signature):
    """Accept exactly one valid signature of a pinned, unexpired, unrevoked key."""
    result = run(["gpgv", "--status-fd", "1", "--keyring", config.signers,
                  signature, file], check=False)
    status = [line.split() for line in result.stdout.decode(errors="replace").splitlines()
              if line.startswith("[GNUPG:] ")]
    valid = [line for line in status if line[1] == "VALIDSIG"]
    refused = {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG"}
    if result.returncode or len(valid) != 1 or refused & {line[1] for line in status}:
        raise BackupError("the signature of the manifest is not valid")
    if valid[0][-1] not in config.keys["trusted_signers"]:   # primary key fingerprint
        raise BackupError("the manifest was signed by a key that is not trusted")


def read_manifest(config, folder, backup_id):
    """The manifest of a set, only after its signature was verified."""
    verify_signature(config, folder / MANIFEST, folder / SIGNATURE)
    manifest = json.loads((folder / MANIFEST).read_text("utf-8"))
    if manifest.get("format") != FORMAT_VERSION:
        raise BackupError("unknown backup format")
    if manifest.get("backup_id") != backup_id or not BACKUP_ID.fullmatch(backup_id):
        raise BackupError("the manifest belongs to another backup identifier")
    return manifest


def verify_set(config, folder, backup_id):
    """Completeness, authenticity and integrity of one backup set."""
    if sorted(p.name for p in folder.iterdir()) != sorted(SET_FILES) or \
            not all((folder / n).is_file() and not (folder / n).is_symlink() for n in SET_FILES):
        raise BackupError(f"a backup set contains exactly {', '.join(SET_FILES)}")
    manifest = read_manifest(config, folder, backup_id)
    archive = folder / ARCHIVE
    if archive.stat().st_size != manifest["archive_size"] or \
            sha256_file(archive) != manifest["archive_sha256"]:
        raise BackupError("the archive does not match the signed checksum")
    return manifest


def complete_sets(config):
    """Published set folders, oldest first. Unfinished folders end in .partial."""
    return sorted(p for p in config.store.glob("dems-*")
                  if p.is_dir() and BACKUP_ID.fullmatch(p.name))
