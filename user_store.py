import csv
from dataclasses import dataclass, field
from pathlib import Path

import bcrypt

from config import Config


@dataclass
class User:
    email: str
    password_hash: str
    display_name: str
    roles: list[str] = field(default_factory=list)
    active: bool = True

    def to_dict(self) -> dict:
        return {
            "email": self.email,
            "display_name": self.display_name,
            "roles": self.roles,
            "active": self.active,
        }


CSV_FIELDS = ["email", "password_hash", "display_name", "roles", "active"]


class UserStore:
    def __init__(self, csv_path: Path | None = None):
        self.csv_path = csv_path or Config.USERS_CSV

    def _read_users(self) -> list[User]:
        if not self.csv_path.exists():
            return []
        with open(self.csv_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            users = []
            for row in reader:
                users.append(
                    User(
                        email=row["email"],
                        password_hash=row["password_hash"],
                        display_name=row["display_name"],
                        roles=[r.strip() for r in row["roles"].split(",") if r.strip()],
                        active=row["active"].lower() == "true",
                    )
                )
            return users

    def _write_users(self, users: list[User]) -> None:
        with open(self.csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
            writer.writeheader()
            for u in users:
                writer.writerow(
                    {
                        "email": u.email,
                        "password_hash": u.password_hash,
                        "display_name": u.display_name,
                        "roles": ",".join(u.roles),
                        "active": str(u.active),
                    }
                )

    def find_user(self, email: str) -> User | None:
        for u in self._read_users():
            if u.email.lower() == email.lower():
                return u
        return None

    def validate_credentials(self, email: str, password: str) -> User | None:
        user = self.find_user(email)
        if user is None:
            return None
        if not user.active:
            return None
        if bcrypt.checkpw(
            password.encode("utf-8"), user.password_hash.encode("utf-8")
        ):
            return user
        return None

    def add_user(
        self, email: str, password: str, display_name: str, roles: list[str]
    ) -> User:
        if self.find_user(email) is not None:
            raise ValueError(f"User already exists: {email}")
        password_hash = bcrypt.hashpw(
            password.encode("utf-8"), bcrypt.gensalt()
        ).decode("utf-8")
        user = User(
            email=email,
            password_hash=password_hash,
            display_name=display_name,
            roles=roles,
            active=True,
        )
        users = self._read_users()
        users.append(user)
        self._write_users(users)
        return user

    def delete_user(self, email: str) -> bool:
        users = self._read_users()
        filtered = [u for u in users if u.email.lower() != email.lower()]
        if len(filtered) == len(users):
            return False
        self._write_users(filtered)
        return True

    def deactivate_user(self, email: str) -> User | None:
        users = self._read_users()
        target = None
        for u in users:
            if u.email.lower() == email.lower():
                u.active = False
                target = u
                break
        if target is None:
            return None
        self._write_users(users)
        return target
