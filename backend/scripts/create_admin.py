import argparse
import getpass

from sqlalchemy import select

from app.core.security import hash_password
from app.db.models import User, UserRole
from app.db.session import SessionLocal


def main() -> None:
    parser = argparse.ArgumentParser(description="Create or promote an administrator account")
    parser.add_argument("email")
    args = parser.parse_args()
    email = args.email.strip().lower()
    with SessionLocal() as db:
        existing = db.scalar(select(User).where(User.email == email))
        if existing:
            existing.role = UserRole.admin
            db.commit()
            print(f"Promoted {email} to admin")
            return
        password = getpass.getpass("Password (minimum 12 characters): ")
        if len(password) < 12:
            raise SystemExit("Password must contain at least 12 characters")
        db.add(User(email=email, password_hash=hash_password(password), role=UserRole.admin))
        db.commit()
        print(f"Created admin account for {email}")


if __name__ == "__main__":
    main()

