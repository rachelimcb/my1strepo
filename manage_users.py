#!/usr/bin/env python3
"""
Manage login accounts for app2.py (NTFGH Hybrid Planning Assistant).

Passwords are never stored: each account keeps a random salt and a PBKDF2-SHA256 hash.
The user file is written with permissions 600 so only the service account can read it.

Examples:
  python manage_users.py add rachel  --name "Rachel"  --role admin
  python manage_users.py add elaine  --name "Elaine"  --role viewer
  python manage_users.py add berfie  --name "Berfie"  --role viewer
  python manage_users.py passwd elaine        # reset a password
  python manage_users.py disable berfie       # block access without deleting
  python manage_users.py enable berfie
  python manage_users.py remove berfie
  python manage_users.py list
  python manage_users.py secrets       # TOML for Streamlit Cloud secrets
"""
import argparse
import getpass
import hashlib
import json
import os
import secrets
import sys
import tempfile

AUTH_FILE = os.environ.get("NTFGH_AUTH_FILE", "./auth/users.json")
ITERATIONS = 600_000
MIN_LENGTH = 12


def load():
    try:
        with open(AUTH_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {"users": {}}


def save(data):
    folder = os.path.dirname(os.path.abspath(AUTH_FILE))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".users-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, AUTH_FILE)


def ask_password():
    while True:
        pw = getpass.getpass("New password: ")
        if len(pw) < MIN_LENGTH:
            print(f"Use at least {MIN_LENGTH} characters.")
            continue
        if pw != getpass.getpass("Repeat password: "):
            print("Passwords do not match.")
            continue
        return pw


def hash_password(pw):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, ITERATIONS)
    return {"salt": salt.hex(), "hash": digest.hex(), "iterations": ITERATIONS}


def main():
    ap = argparse.ArgumentParser(description="Manage app2.py login accounts")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add")
    a.add_argument("username")
    a.add_argument("--name", default=None)
    a.add_argument("--role", choices=["admin", "viewer"], default="viewer")
    for c in ("passwd", "remove", "disable", "enable"):
        sub.add_parser(c).add_argument("username")
    r = sub.add_parser("role")
    r.add_argument("username")
    r.add_argument("role", choices=["admin", "viewer"])
    sub.add_parser("list")
    sub.add_parser("secrets", help="print accounts as TOML for Streamlit Cloud secrets")
    args = ap.parse_args()

    data = load()
    users = data.setdefault("users", {})
    name = getattr(args, "username", "").strip().lower()

    if args.cmd == "list":
        for u, rec in sorted(users.items()):
            state = "active" if rec.get("active", True) else "DISABLED"
            print(f"{u:<16} {rec.get('role', 'viewer'):<7} {state:<9} {rec.get('name', '')}")
        return
    if args.cmd == "secrets":
        print("# Paste into Streamlit Community Cloud > App settings > Secrets (never commit this)")
        for u, rec in sorted(users.items()):
            print(f"\n[auth_users.{u}]")
            for k in ("name", "role", "active", "salt", "hash", "iterations"):
                v = rec.get(k, True if k == "active" else "")
                print(f"{k} = {json.dumps(v)}")
        return
    if args.cmd != "add" and name not in users:
        sys.exit(f"No such user: {name}")

    if args.cmd == "add":
        if name in users:
            sys.exit(f"{name} already exists. Use 'passwd' or 'role' instead.")
        users[name] = {"name": args.name or name.title(), "role": args.role, "active": True, **hash_password(ask_password())}
    elif args.cmd == "passwd":
        users[name].update(hash_password(ask_password()))
    elif args.cmd == "remove":
        del users[name]
    elif args.cmd in ("disable", "enable"):
        users[name]["active"] = args.cmd == "enable"
    elif args.cmd == "role":
        users[name]["role"] = args.role
    save(data)
    print(f"Done: {args.cmd} {name}  ({AUTH_FILE})")


if __name__ == "__main__":
    main()
