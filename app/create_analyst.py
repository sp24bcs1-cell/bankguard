"""Creates an analyst login: python -m app.create_analyst

There is no web page for this on purpose. If the API could create analysts, attackers would try to.
"""
from getpass import getpass

from sqlalchemy import select

from . import models, schemas, security
from .database import Base, SessionLocal, engine


def main():
    Base.metadata.create_all(bind=engine)
    data = schemas.RegisterIn(username=input("Analyst username: "),
                              password=getpass("Password, at least 12 characters (hidden while you type): "))
    with SessionLocal() as db:
        if db.scalar(select(models.User).where(models.User.username == data.username)):
            raise SystemExit("That username is already taken.")
        db.add(models.User(username=data.username, role="analyst", balance_paisa=0,
                           password_hash=security.hash_password(data.password)))
        db.commit()
    print("Analyst created.")


if __name__ == "__main__":
    main()
