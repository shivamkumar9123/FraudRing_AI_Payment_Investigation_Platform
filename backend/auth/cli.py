"""
Operator CLI for provisioning or promoting FraudRing AI user roles safely without hardcoded passwords.
Usage:
  python -m backend.auth.cli create-admin --email admin@example.com --name "Lead Admin"
  python -m backend.auth.cli set-role --email user@example.com --role INVESTIGATOR
"""
import argparse
import getpass
from datetime import datetime, timezone
import uuid

from backend.auth.security import hash_password
from backend.database.db import get_connection, init_db


def main() -> None:
    parser = argparse.ArgumentParser(description="FraudRing AI Auth CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    c_admin = sub.add_parser("create-admin", help="Create a new ADMIN user interactively")
    c_admin.add_argument("--email", required=True)
    c_admin.add_argument("--name", required=True)

    s_role = sub.add_parser("set-role", help="Update an existing user's RBAC role")
    s_role.add_argument("--email", required=True)
    s_role.add_argument("--role", required=True, choices=["ADMIN", "INVESTIGATOR", "USER"])

    args = parser.parse_args()
    init_db()
    now = datetime.now(timezone.utc).isoformat()

    if args.command == "create-admin":
        pw = getpass.getpass("Enter strong ADMIN password: ")
        pw2 = getpass.getpass("Confirm ADMIN password: ")
        if pw != pw2 or len(pw) < 8:
            raise SystemExit("Error: passwords must match and be at least 8 characters.")
        clean_email = args.email.strip().lower()
        with get_connection() as conn:
            existing = conn.execute("SELECT id FROM users WHERE lower(email) = ?", (clean_email,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE users SET role = 'ADMIN', password_hash = ?, updated_at = ? WHERE id = ?",
                    (hash_password(pw), now, existing["id"]),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO users (id, full_name, email, password_hash, role, is_verified, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'ADMIN', 1, 1, ?, ?)
                    """,
                    (f"usr_{uuid.uuid4().hex[:12]}", args.name.strip(), clean_email, hash_password(pw), now, now),
                )
            conn.commit()
        print(f"ADMIN account provisioned for {clean_email}.")

    elif args.command == "set-role":
        clean_email = args.email.strip().lower()
        with get_connection() as conn:
            cur = conn.execute(
                "UPDATE users SET role = ?, updated_at = ? WHERE lower(email) = ?",
                (args.role, now, clean_email),
            )
            conn.commit()
            if cur.rowcount == 0:
                raise SystemExit(f"No user found with email {clean_email}.")
        print(f"Updated {clean_email} role to {args.role}.")


if __name__ == "__main__":
    main()
