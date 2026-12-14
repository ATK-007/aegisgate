"""Role-based access control (RBAC) definitions and permission checkers.

Canonical roles: ``admin``, ``analyst``, ``readonly``.

Role hierarchy (higher roles inherit permissions of lower roles):
    readonly -> analyst -> admin
"""

from __future__ import annotations

from typing import Optional

from backend.database.models import Role, User

# Canonical role names.
ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_READONLY = "readonly"

# Role hierarchy: each role inherits permissions of the roles listed.
ROLE_HIERARCHY: dict[str, list[str]] = {
    ROLE_READONLY: [],
    ROLE_ANALYST: [ROLE_READONLY],
    ROLE_ADMIN: [ROLE_READONLY, ROLE_ANALYST],
}

# Permissions granted directly to each role (beyond inherited ones).
ROLE_PERMISSIONS: dict[str, list[str]] = {
    ROLE_READONLY: ["read:*"],
    ROLE_ANALYST: ["read:*", "clients:block", "alerts:ack", "policies:simulate"],
    ROLE_ADMIN: ["*"],
}


def get_user_permissions(user: User, role: Optional[Role] = None) -> list[str]:
    """Return the full permission list for a user, including inherited permissions.

    Inherited permissions come from roles lower in the hierarchy.
    """
    role = role or user.role
    if not role:
        return []
    direct: set[str] = set(role.permissions or [])
    for inherited_role_name in ROLE_HIERARCHY.get(role.name, []):
        direct.update(ROLE_PERMISSIONS.get(inherited_role_name, []))
    return sorted(direct)


def has_permission(user: User, permission: str, role: Optional[Role] = None) -> bool:
    """Return True if the user has the given permission (or wildcard '*').

    Supports wildcard suffix matching: ``read:*`` matches ``read:events``,
    ``read:policies``, etc.
    """
    permissions = get_user_permissions(user, role)
    if "*" in permissions:
        return True
    if permission in permissions:
        return True
    # Wildcard suffix match: e.g. "read:*" matches "read:events".
    for perm in permissions:
        if perm.endswith(":*"):
            prefix = perm[:-2]
            if permission.startswith(prefix + ":"):
                return True
    return False


def user_has_role(user: User, role_name: str, role: Optional[Role] = None) -> bool:
    """Return True if the user has exactly the given role (exact match)."""
    role = role or user.role
    if not role:
        return False
    return role.name == role_name


def user_has_role_or_higher(user: User, role_name: str, role: Optional[Role] = None) -> bool:
    """Return True if the user has the given role or a higher role in the hierarchy."""
    role = role or user.role
    if not role:
        return False
    if role.name == role_name:
        return True
    hierarchy_order = [ROLE_READONLY, ROLE_ANALYST, ROLE_ADMIN]
    try:
        user_idx = hierarchy_order.index(role.name)
        required_idx = hierarchy_order.index(role_name)
    except ValueError:
        return False
    return user_idx >= required_idx
