from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import DATABASE_URL

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False)


class Base(DeclarativeBase):
    pass


def prepare_tables():
    """Create missing tables, and add columns that a newer version of the project needs."""
    Base.metadata.create_all(bind=engine)
    with engine.begin() as connection:
        for table in Base.metadata.sorted_tables:
            there = {c["name"] for c in inspect(connection).get_columns(table.name)}
            for column in table.columns:
                if column.name not in there:  # the names come from app/models.py, never from outside
                    kind = column.type.compile(engine.dialect)
                    start = {"VARCHAR": " DEFAULT ''", "JSON": " DEFAULT '{}'"}.get(kind.split("(")[0], "")
                    connection.execute(text(f"ALTER TABLE {table.name} ADD COLUMN {column.name} {kind}{start}"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
