#!/bin/sh
# Server side of the secondary storage. Moves complete, correctly signed uploads
# into the read-only store and applies the retention of this storage.
DATA="${DATA_DIR:-/data}"
SIGNERS="${SIGNERS:-/etc/ssh/keys/signers.gpg}"
KEEP="${KEEP_SCHEDULED:-30}"
NAME='^dems-[0-9]{8}T[0-9]{6}Z-(scheduled|manual)$'
FILES="data.tar.gz.gpg manifest.json manifest.json.sig"

log() { echo "publish: $*" >&2; }

# check_copy <folder> <identifier>: print the reason if the copy must be refused.
check_copy() {
    [ "$(ls -A "$1" | sort | tr '\n' ' ')" = "$(echo "$FILES" | tr ' ' '\n' | sort | tr '\n' ' ')" ] \
        || { echo "wrong set of files"; return; }
    gpgv --keyring "$SIGNERS" "$1/manifest.json.sig" "$1/manifest.json" >/dev/null 2>&1 \
        || { echo "signature not valid"; return; }
    grep -q "\"backup_id\": \"$2\"" "$1/manifest.json" || { echo "identifier differs"; return; }
    signed="$(sed -n 's/.*"archive_sha256": "\([0-9a-f]\{64\}\)".*/\1/p' "$1/manifest.json")"
    [ -n "$signed" ] && [ "$(sha256sum "$1/data.tar.gz.gpg" | cut -d' ' -f1)" = "$signed" ] \
        || echo "archive checksum differs"
}

# Identifiers are checked before any file or folder is created, moved or removed.
valid_name() {
    case $1 in *[!A-Za-z0-9-]*) return 1 ;; esac
    echo "$1" | grep -Eq "$NAME"
}

publish() {   # publish <incoming/ID.ready>; returns 0 only if the set was stored
    id="$(basename "$1" .ready)"
    taken="$DATA/staging/$id.upload"
    work="$DATA/staging/$id"
    rm -rf "$taken" "$work"
    # First take the upload out of the folder the client can write to. staging/
    # belongs to root, so nothing can be exchanged between a check and a copy.
    mv "$1" "$taken" || return 1
    mkdir -m 700 "$work"
    reason=""
    if [ -L "$taken" ] || [ ! -d "$taken" ]; then
        reason="not a folder"
    elif [ -e "$DATA/store/$id" ]; then
        reason="identifier already stored"
    else
        for file in "$taken"/* "$taken"/.[!.]*; do
            [ -e "$file" ] || [ -L "$file" ] || continue
            # Copy into new files of root: an open client handle cannot change them.
            if [ -f "$file" ] && [ ! -L "$file" ]; then cp "$file" "$work/"
            else reason="not a regular file"; fi
        done
        [ -n "$reason" ] || reason="$(check_copy "$work" "$id")"
    fi
    if [ -z "$reason" ]; then
        # One rename publishes the complete set; then the folder is made read-only.
        if chmod 444 "$work"/* && mv "$work" "$DATA/store/$id" \
                && chmod 555 "$DATA/store/$id"; then
            log "stored $id"
        else
            reason="could not be published"
        fi
    fi
    rm -rf "$taken"
    [ -n "$reason" ] || return 0
    log "rejected $id: $reason"
    # A folder as marker: mkdir never writes through a link made by the client.
    rm -rf "$DATA/incoming/$id.rejected"
    mkdir -m 755 "$DATA/incoming/$id.rejected"
    rm -rf "$work"
    return 1
}

# Own retention, independent of the backup computer. Only sets that still pass
# every check are counted and removed; manual and damaged sets are never removed.
retention() {
    kept=0
    ls "$DATA/store" | grep -E '^dems-[0-9]{8}T[0-9]{6}Z-scheduled$' | sort -r \
        | while read -r old; do
            problem="$(check_copy "$DATA/store/$old" "$old")"
            if [ -n "$problem" ]; then
                log "retention neither counts nor removes $old: $problem"
            elif [ "$kept" -lt "$KEEP" ]; then
                kept=$((kept + 1))
            else
                chmod 755 "$DATA/store/$old" && rm -rf "$DATA/store/$old" \
                    && log "retention removed $old"
            fi
        done
}

while true; do
    for folder in "$DATA"/incoming/*.ready; do
        [ -d "$folder" ] && [ ! -L "$folder" ] || continue
        # An upload with an invalid name is left exactly as it is.
        valid_name "$(basename "$folder" .ready)" || continue
        if publish "$folder"; then retention; fi
    done
    sleep 2
done
