#!/usr/bin/env python3
"""CLI tool to add a user to the IdP user store.

Usage:
    python add_user.py <email> <password> "<Display Name>" "role1,role2"
"""

import sys

from user_store import UserStore


def main():
    if len(sys.argv) < 4:
        print(f"Usage: {sys.argv[0]} <email> <password> <display_name> [roles]")
        print('  roles: comma-separated, e.g. "admin,user"')
        sys.exit(1)

    email = sys.argv[1]
    password = sys.argv[2]
    display_name = sys.argv[3]
    roles = [r.strip() for r in sys.argv[4].split(",")] if len(sys.argv) > 4 else ["user"]

    store = UserStore()
    try:
        user = store.add_user(email, password, display_name, roles)
        print(f"Added user: {user.email} ({user.display_name}) roles={user.roles}")
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
