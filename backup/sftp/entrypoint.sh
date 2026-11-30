#!/bin/sh
set -eu

# Keys come read-only from the host; sshd needs its own copies owned by root.
mkdir -p /etc/ssh/keys
install -m 600 /run/backup/ssh_host_ed25519_key /etc/ssh/keys/ssh_host_ed25519_key
install -m 644 /run/backup/authorized_keys /etc/ssh/keys/authorized_keys
install -m 644 /run/backup/signers.gpg /etc/ssh/keys/signers.gpg

# The upload account may write to incoming/ only. store/ and staging/ belong to root.
mkdir -p /data/incoming /data/store /data/staging
chown root:root /data /data/store /data/staging
chmod 755 /data /data/store
chmod 700 /data/staging
chown backup:backup /data/incoming
chmod 700 /data/incoming

/usr/local/bin/publish.sh &
exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
