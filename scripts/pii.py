"""
Encrypt, decrypt and hash personally identifiable information (PII).

Usage:
    python scripts/pii.py init-key              # add an encryption key to .env if it has none
    python scripts/pii.py show                  # list people with their decrypted PII
    python scripts/pii.py verify <name> [word]  # check a word against the person's stored
                                                # safe word (prompts for it if omitted)
"""
import os
import sys
import base64
import getpass
import hashlib
import hmac
import secrets

from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

# Encryption properties
ROOT_ENV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
KEY_NAME = "PII_ENCRYPTION_KEY"

# Salt and hash properties
# How difficult the hash should be, the larger the number, the longer brute
# forcing takes
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1
# How big our salt value is
SALT_BYTES = 16

# Hash functions
def hash_secret(value: str) -> str:
    """
    Hash a value with scrypt and a random salt.

    The hash cannot be 'decrypted', but a candidate value can be checked
    against it with _verify_secret. Because the salt is random, hashing the
    same value twice gives different results.

    Args:
        value (str): the value to hash
    Returns:
        str: the hash in the self-describing format
        "scrypt$<N>$<r>$<p>$<salt_b64>$<digest_b64>"
    """
    # Generate the salt
    salt = secrets.token_bytes(SALT_BYTES)

    # Hash our value using scrypt which is deliberately slow and uses a lot
    # of memory, which makes brute-forcing expensive
    digest = hashlib.scrypt(value.encode("utf-8"), salt=salt,
                            n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return "$".join(["scrypt", str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P),
                     base64.b64encode(salt).decode("ascii"),
                     base64.b64encode(digest).decode("ascii")])

def _verify_secret(value: str, stored: str) -> bool:
    """
    Check a value against a hash produced by hash_secret.

    The value is re-hashed with the salt and parameters from the stored
    hash, and the digests are compared in constant time so the comparison
    does not leak how many bytes matched.

    Args:
        value (str): the value to check
        stored (str): the stored hash, as returned by hash_secret
    Returns:
        bool: True if value matches the stored hash, False otherwise
        (including when stored cannot be split/decoded or is not scrypt)
    """
    try:
        algorithm, n, r, p, salt_b64, digest_b64 = stored.split("$")
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(digest_b64)
    except ValueError:
        return False
    if algorithm != "scrypt":
        return False
    digest = hashlib.scrypt(value.encode("utf-8"), salt=salt,
                            n=int(n), r=int(r), p=int(p), dklen=len(expected))
    # If we compare with ==, the hash check will stop at the first wrong
    # byte, which leaks the info to the attackers
    return hmac.compare_digest(digest, expected)

def verify(name: str, word: str | None = None) -> bool:
    """
    Check whether a word matches the safe word stored for a person.

    Looks the person up by name in the graph database and prints "MATCH" or
    "NO MATCH".

    Args:
        name (str): the name of the person to verify, must be found in the
            graph database
        word (str | None): the word to check against the stored safe word
            hash; if None, the user is prompted for it with getpass
    Returns:
        bool: True if the word matches the person's stored safe word
    Raises:
        RuntimeError: If the person is not found or has no safe word stored
    """
    import common

    people = common.request(common.GRAPH_URL, "GET",
                            "/graph/vertices?label=person&limit=100000")["vertices"]
    person = next((p for p in people if p["properties"].get("name") == name), None)
    if person is None:
        raise RuntimeError(f"No person named {name!r}")
    stored = person["properties"].get("safe_word")
    if not stored:
        raise RuntimeError(f"{name!r} has no safe word")
    if word is None:
        word = getpass.getpass("Safe word: ")
    ok = _verify_secret(word, stored)
    print("MATCH" if ok else "NO MATCH")
    return ok

# Encryption functions
def _fernet() -> Fernet:
    """
    Build a Fernet instance from the PII encryption key.

    The key is read from the environment after loading .env; a variable
    already set in the environment takes precedence over .env.

    Returns:
        Fernet: a Fernet instance using the configured key
    Raises:
        RuntimeError: If the key is missing from both the environment and .env
    """
    load_dotenv(ROOT_ENV)
    key = os.getenv(KEY_NAME)
    if not key:
        raise RuntimeError(f"{KEY_NAME} is missing from .env; "
                           "run: .venv/bin/python scripts/pii.py init-key")
    return Fernet(key.encode())


def encrypt(value: str) -> str:
    """
    Encrypt a value with Fernet.

    Args:
        value (str): the value to encrypt
    Returns:
        str: the encrypted Fernet token
    Raises:
        RuntimeError: If the encryption key is missing
    """
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str:
    """
    Decrypt a Fernet token produced by encrypt.

    Args:
        token (str): the encrypted token to decrypt
    Returns:
        str: the decrypted value
    Raises:
        RuntimeError: If the encryption key is missing, or the token could
            not be decrypted (wrong key or tampered data)
    """
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken:
        raise RuntimeError("PII value could not be decrypted (wrong key or tampered data)")


def init_key():
    """
    Append a new encryption key to .env unless one is already present.

    After writing the key, the permissions of .env are set to 0o600 (read
    and write for the owner only).

    Raises:
        RuntimeError: If the .env file does not exist
    """
    if not os.path.exists(ROOT_ENV):
        raise RuntimeError(".env does not exist yet; create it first")
    with open(ROOT_ENV, encoding="utf-8") as file:
        content = file.read()
    if any(line.startswith(f"{KEY_NAME}=") for line in content.splitlines()):
        print(f"{KEY_NAME} already present in .env; keeping it")
        return
    if content and not content.endswith("\n"):
        content += "\n"
    with open(ROOT_ENV, "w", encoding="utf-8") as file:
        file.write(content + f"{KEY_NAME}='{Fernet.generate_key().decode()}'\n")
    os.chmod(ROOT_ENV, 0o600)
    print(f"Added {KEY_NAME} to .env")


def show():
    """
    Print every person vertex in the graph with its decrypted PII.

    People are sorted by name; those without a "pii" property are shown
    with "-".

    Raises:
        RuntimeError: If the encryption key is missing or a value could not
            be decrypted
    """
    import common

    people = common.request(common.GRAPH_URL, "GET",
                            "/graph/vertices?label=person&limit=100000")["vertices"]
    for person in sorted(people, key=lambda p: p["properties"].get("name", "")):
        token = person["properties"].get("pii")
        print(f"{person['properties'].get('name', '?'):<35} "
              f"{decrypt(token) if token else '-'}")


def main(args: list[str] | None = None) -> int:
    """
    Run the command given on the command line.

    Args:
        args (list[str] | None): the command-line arguments, without the
            program name (i.e. sys.argv[1:])
    Returns:
        int: exit code: 0 on success, 1 on an error or a failed verify,
        2 on invalid usage (the usage text is printed)
    """
    try:
        if args == ["init-key"]:
            # Create our encryption key in .env
            init_key()
            return 0
        elif args == ["show"]:
            # Decrypt the value PII in the person vertices
            show()
            return 0
        elif args and args[0] == "verify" and len(args) in (2, 3):
            # Check the hash values match, otherwise pass a 1 for incorrect
            # value
            return 0 if verify(*args[1:]) else 1
        else:
            print(__doc__)
            return 2
    except Exception as error:
        print(str(error), file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
