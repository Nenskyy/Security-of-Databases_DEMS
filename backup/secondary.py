"""Secondary storage over SFTP.

A set is uploaded to incoming/<id>.partial and renamed to incoming/<id>.ready.
The storage server verifies it and publishes it as store/<id>, which the upload
account can read but not change or delete. The upload counts only after the
published files were downloaded again and are identical. The server host key is
pinned, and only the SSH key of this tool is used.
"""
import shutil
import tempfile
import time
from pathlib import Path

import common
from common import BackupError, Refused


def sftp(config, commands, check=True):
    """Run SFTP commands in one session. A leading '-' ignores a failure."""
    settings = config.secondary
    options = ["BatchMode=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no",
               f"UserKnownHostsFile={config.ssh / 'known_hosts'}",
               "GlobalKnownHostsFile=/dev/null", "IdentitiesOnly=yes", "ConnectTimeout=10",
               "HostKeyAlgorithms=ssh-ed25519"]
    command = ["sftp", "-q", "-F", "/dev/null", "-b", "-", "-P", settings["port"],
               "-i", config.ssh / "id_ed25519"]
    for option in options:
        command += ["-o", option]
    command.append(f"{settings['user']}@{settings['host']}")
    return common.run(command, check=check, timeout=settings["timeout_seconds"],
                      input="".join(f"{line}\n" for line in commands).encode())


def published(config, backup_id):
    return sftp(config, [f"ls store/{backup_id}/{common.MANIFEST}"], check=False).returncode == 0


def download(config, backup_id, folder):
    sftp(config, [f'get store/{backup_id}/{name} "{folder / name}"'
                  for name in common.SET_FILES])


def upload(config, folder):
    incoming = f"incoming/{folder.name}"
    cleanup = [f"-rm {incoming}.partial/{name}" for name in common.SET_FILES]
    sftp(config, [*cleanup, f"-rmdir {incoming}.partial", f"-rmdir {incoming}.rejected",
                  f"mkdir {incoming}.partial",
                  *(f'put "{folder / name}" {incoming}.partial/{name}'
                    for name in common.SET_FILES),
                  f"rename {incoming}.partial {incoming}.ready"])
    deadline = time.monotonic() + config.secondary["timeout_seconds"]
    while time.monotonic() < deadline:
        if published(config, folder.name):
            return
        if sftp(config, [f"ls {incoming}.rejected"], check=False).returncode == 0:
            raise BackupError("the storage server rejected the set (see its log)")
        time.sleep(2)
    raise BackupError("the storage server did not publish the set in time")


def put(config, folder):
    """Store a published local set and prove that the remote copy is identical.
    An existing remote set is never replaced."""
    if not published(config, folder.name):
        upload(config, folder)
    with tempfile.TemporaryDirectory(dir=config.state) as temporary:
        download(config, folder.name, Path(temporary))
        for name in common.SET_FILES:
            if common.sha256_file(Path(temporary) / name) != common.sha256_file(folder / name):
                raise BackupError(f"the remote copy of {name} differs from the local file")


def fetch(config, backup_id):
    """Download a set into <base>/fetched. The caller verifies it: nothing from
    the storage server is trusted before the signature check."""
    if not common.BACKUP_ID.fullmatch(backup_id):
        raise Refused("not a backup identifier")
    folder = common.private_dir(config.base / "fetched") / backup_id
    if folder.exists():
        raise Refused(f"{folder} already exists")
    folder.mkdir(mode=0o700)
    try:
        download(config, backup_id, folder)
    except BackupError:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    return folder
