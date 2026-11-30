"""One-time creation of the keys of the backup tool.

    python3 backup/setup_keys.py [--base ~/dems-backup]

Run it in a terminal: GPG asks for the passphrase of the recovery key. Nothing is
overwritten. All keys are created outside the repository:

    <base>/admin/gnupg      recovery (decryption) key, protected by a passphrase
    <base>/operator/        signing key, recovery public key, SSH client key
    <base>/trust/           public key used to verify signatures
    <base>/sftp/            files for the secondary storage container
    <base>/config.toml      configuration with the key fingerprints
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

from common import (REPOSITORY, BackupError, Refused, outside_repository, private_dir,
                    run, write_private)

SFTP_ADDRESS = "[127.0.0.1]:2222"   # must match [secondary] in the configuration


def gpg(home, *arguments, **options):
    return run(["gpg", "--homedir", home, *arguments], **options)


def only_fingerprint(home):
    """Fingerprint of the single secret key in a GPG folder."""
    lines = gpg(home, "--batch", "--with-colons", "--list-secret-keys").stdout.decode()
    primary, take = [], False
    for fields in (line.split(":") for line in lines.splitlines()):
        if fields[0] == "sec":
            take = True
        elif fields[0] == "fpr" and take:
            primary.append(fields[9])
            take = False
    if len(primary) != 1:
        raise BackupError(f"expected exactly one key in {home}")
    return primary[0]


def create_recovery_key(home):
    environment = dict(os.environ)
    if sys.stdin.isatty():
        environment["GPG_TTY"] = os.ttyname(sys.stdin.fileno())
    print("Choose a strong passphrase for the RECOVERY key and store it safely.")
    # Interactive on purpose: GPG asks for the passphrase itself.
    if subprocess.run(["gpg", "--homedir", str(home), "--quick-generate-key",
                       "DEMS backup recovery", "future-default", "default", "never"],
                      env=environment).returncode:
        raise BackupError("the recovery key was not created")
    fingerprint = only_fingerprint(home)
    run(["gpgconf", "--homedir", home, "--kill", "gpg-agent"])   # forget the passphrase
    unprotected = gpg(home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                      "--export-secret-keys", fingerprint, check=False)
    run(["gpgconf", "--homedir", home, "--kill", "gpg-agent"])
    if unprotected.returncode == 0 and unprotected.stdout:
        raise BackupError(f"the recovery key has no passphrase; remove {home} and repeat")
    return fingerprint


def create_signing_key(home):
    # No passphrase, so that scheduled jobs can sign. The folder protects the key.
    gpg(home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
        "--quick-generate-key", "DEMS backup signing", "ed25519", "sign", "2y")
    return only_fingerprint(home)


def create_ssh_key(path, comment):
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", path])
    return path.with_suffix(".pub").read_text("utf-8").strip()


def write_config(path, base, recovery, signing):
    text = (REPOSITORY / "backup" / "config.example.toml").read_text("utf-8")
    for old, new in (('base = "~/dems-backup"', f'base = "{base}"'),
                     ('recipient = ""', f'recipient = "{recovery}"'),
                     ('signing = ""', f'signing = "{signing}"'),
                     ('trusted_signers = []', f'trusted_signers = ["{signing}"]')):
        if old not in text:
            raise BackupError(f"unexpected example configuration: {old}")
        text = text.replace(old, new)
    write_private(path, text)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="~/dems-backup")
    base = Path(parser.parse_args().base).expanduser().resolve()
    outside_repository(base)
    config = base / "config.toml"
    admin, operator = base / "admin", base / "operator"
    trust, sftp = base / "trust", base / "sftp"
    folders = [base, admin, admin / "gnupg", operator, operator / "gnupg",
               operator / "ssh", trust, sftp, base / "store", base / "state"]
    for folder in folders:
        private_dir(folder)
    existing = [p for p in (config, operator / "recovery-public.asc", trust / "signers.gpg",
                            operator / "ssh" / "id_ed25519", sftp / "ssh_host_ed25519_key")
                if p.exists()]
    for home in (admin / "gnupg", operator / "gnupg"):
        existing += (home / "private-keys-v1.d").glob("*.key")
    if existing:
        raise Refused(f"keys or configuration already exist in {base}; nothing was changed")

    recovery = create_recovery_key(admin / "gnupg")
    public = gpg(admin / "gnupg", "--batch", "--armor", "--export", recovery).stdout
    write_private(operator / "recovery-public.asc", public.decode())
    signing = create_signing_key(operator / "gnupg")
    gpg(operator / "gnupg", "--batch", "--output", trust / "signers.gpg", "--export", signing)

    client = create_ssh_key(operator / "ssh" / "id_ed25519", "dems-backup-client")
    host = create_ssh_key(sftp / "ssh_host_ed25519_key", "dems-backup-storage")
    write_private(operator / "ssh" / "known_hosts",
                  f"{SFTP_ADDRESS} {' '.join(host.split()[:2])}\n")   # pinned host key
    write_private(sftp / "authorized_keys", client + "\n")
    shutil.copyfile(trust / "signers.gpg", sftp / "signers.gpg")
    write_config(config, base, recovery, signing)

    print(f"\nCreated in {base}\n  recovery key  {recovery}\n  signing key   {signing}\n"
          f"  configuration {config}\n\n"
          f"Now export a copy of the recovery key to offline storage (see backup/README.md).\n"
          f"Without {admin} and its passphrase no backup can be recovered.")


if __name__ == "__main__":
    try:
        main()
    except BackupError as problem:
        print(f"ERROR: {problem}", file=sys.stderr)
        sys.exit(problem.code)
