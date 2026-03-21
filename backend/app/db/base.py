"""
SQLAlchemy declarative base for all models.
Includes a portable GUID type that works with both PostgreSQL and SQLite.
"""

import uuid
from sqlalchemy import String, TypeDecorator
from sqlalchemy.orm import DeclarativeBase


class GUID(TypeDecorator):
    """Platform-independent UUID type. Stores as String(36) for SQLite compatibility."""
    impl = String(36)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None:
            return str(value)
        return value

    def process_result_value(self, value, dialect):
        if value is not None:
            if not isinstance(value, uuid.UUID):
                return uuid.UUID(str(value))
            return value
        return value


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""
    pass
