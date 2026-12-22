# -*- coding: utf-8 -*-
"""Operator CLI for the RMD panel host package (stdlib only).

Usage:
    python3 admin_cli.py hash-password
        Prompt for the admin password and print a pbkdf2 hash for
        RMD_ADMIN_PASSWORD_HASH.
"""

import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import hash_password  # noqa: E402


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
    print(hash_password(password))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="admin_cli.py")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("hash-password").set_defaults(func=cmd_hash_password)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
