# -*- coding: utf-8 -*-
"""Operator CLI for the RMD panel (stdlib only).

Usage:
    python3 keygen.py genkey [--out /path/outside/public_html/rmd-panel.key]
        Create a new Ed25519 keypair. With --out, the private seed is
        written to that file (mode 0600) and only the public key is
        printed. Without --out, both are printed once so you can paste the
        private seed into RMD_PRIVATE_KEY_B64 on the host.
    python3 keygen.py pubkey
        Print the public key for the configured private key
        (RMD_PRIVATE_KEY_B64 / RMD_PRIVATE_KEY_FILE env vars).
    python3 keygen.py hash-password
        Prompt for the admin password and print a pbkdf2 hash for
        RMD_ADMIN_PASSWORD_HASH.
"""

import argparse
import base64
import getpass
import hashlib
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ed25519  # noqa: E402
from app import hash_password, load_config, load_private_seed  # noqa: E402


def show_public(seed):
    pub = ed25519.public_key_from_seed(seed)
    print("RMD_PUBLIC_KEY_B64=" + base64.b64encode(pub).decode())
    print("RMD_PUBLIC_KEY_HEX=" + pub.hex())
    print("fingerprint_sha256_16=" + hashlib.sha256(pub).hexdigest()[:16])


def cmd_genkey(args):
    seed = secrets.token_bytes(32)
    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        os.makedirs(parent, exist_ok=True)
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(base64.b64encode(seed).decode() + "\n")
        print("Private key written to %s (mode 0600)." % args.out)
        print("Set RMD_PRIVATE_KEY_FILE=%s on the host." % args.out)
    else:
        print("RMD_PRIVATE_KEY_B64=" + base64.b64encode(seed).decode())
        print("WARNING: the line above is the private key. Store it only "
              "in the host env vars / a file outside public_html, never "
              "in git, the DB, or chat logs.")
    show_public(seed)
    return 0


def cmd_pubkey(args):
    seed, source = load_private_seed(load_config())
    if seed is None:
        print("No valid private key configured (source: %s). Set "
              "RMD_PRIVATE_KEY_B64 or RMD_PRIVATE_KEY_FILE."
              % source, file=sys.stderr)
        return 1
    show_public(seed)
    return 0


def cmd_hash_password(args):
    if sys.stdin.isatty():
        password = getpass.getpass("Admin password: ")
        again = getpass.getpass("Repeat: ")
        if password != again:
            print("Passwords do not match.", file=sys.stderr)
            return 1
    else:
        password = sys.stdin.readline().rstrip("\n")
    if len(password) < 10:
        print("Password must be at least 10 characters.", file=sys.stderr)
        return 1
    print("RMD_ADMIN_PASSWORD_HASH=" + hash_password(password))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p_gen = sub.add_parser("genkey", help="create a new Ed25519 keypair")
    p_gen.add_argument("--out", help="write private seed to this file "
                                     "(outside public_html)")
    p_gen.set_defaults(func=cmd_genkey)
    p_pub = sub.add_parser("pubkey", help="show configured public key")
    p_pub.set_defaults(func=cmd_pubkey)
    p_hash = sub.add_parser("hash-password",
                            help="hash an admin password (pbkdf2)")
    p_hash.set_defaults(func=cmd_hash_password)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
