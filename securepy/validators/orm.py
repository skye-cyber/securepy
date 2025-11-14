from typing import Any, Dict, Final, Set

# import inspect
from enum import Enum


class OrmOperation(Enum):
    QUERY = "query"
    INSERT = "insert"
    UPDATE = "update"
    DELETE = "delete"
    RAW = "raw"


# Common ORM method patterns
ORM_METHOD_PATTERNS: Final[Set[str]] = {
    "filter*",
    "exclude*",
    "get*",
    "all",
    "first",
    "last",
    "create",
    "update",
    "delete",
    "save",
    "refresh",
    "select_related",
    "prefetch_related",
    "order_by",
    "values",
    "values_list",
    "count",
    "exists",
    "raw",
    "execute",
    "bulk_create",
}

# Dangerous ORM methods
DANGEROUS_ORM_METHODS: Final[Set[str]] = {
    "raw",
    "execute",
    "execute_sql",
    "connection",
    "cursor",
    "compile",
    "as_sql",
}


def is_orm_model(obj: Any) -> bool:
    """Check if object is an ORM model"""
    # Check for common ORM base classes
    orm_bases = (
        "django.db.models.base.Model",
        "sqlalchemy.ext.declarative.api.DeclarativeMeta",
        "peewee.Model",
        "pony.orm.core.EntityMeta",
        "tortoise.models.Model",
    )

    for base in orm_bases:
        if base in str(type(obj).__mro__):
            return True

    # Check for ORM-specific attributes
    orm_attrs = ("_meta", "_sa_class_manager", "__table__", "_select")
    return any(hasattr(obj, attr) for attr in orm_attrs)


def get_orm_methods(obj: Any) -> Dict[str, Any]:
    """Get all ORM-related methods of an object"""
    if not is_orm_model(obj):
        return {}

    methods = {}
    for name in dir(obj):
        if name.startswith("_"):
            continue

        attr = getattr(obj, name)
        if callable(attr) and any(
            pattern.replace("*", "") in name for pattern in ORM_METHOD_PATTERNS
        ):
            methods[name] = attr

    return methods


def is_dangerous_orm_method(name: str) -> bool:
    """Check if ORM method is considered dangerous"""
    return name in DANGEROUS_ORM_METHODS or any(
        name.lower().startswith(dangerous.lower())
        for dangerous in DANGEROUS_ORM_METHODS
    )
