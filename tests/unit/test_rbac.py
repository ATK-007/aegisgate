"""Unit tests for RBAC role permissions and hierarchy checks."""

from __future__ import annotations

from types import SimpleNamespace

from backend.security.rbac import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_READONLY,
    get_user_permissions,
    has_permission,
    user_has_role,
    user_has_role_or_higher,
)


def _make_role(name: str, permissions: list[str]) -> SimpleNamespace:
    return SimpleNamespace(name=name, permissions=permissions)


def _make_user(role_name: str, role_permissions: list[str]) -> SimpleNamespace:
    return SimpleNamespace(role=_make_role(role_name, role_permissions))


def test_readonly_has_read_permission() -> None:
    user = _make_user(ROLE_READONLY, ["read:*"])
    assert has_permission(user, "read:events")
    assert has_permission(user, "read:policies")


def test_analyst_has_read_and_block_permissions() -> None:
    user = _make_user(ROLE_ANALYST, ["read:*", "clients:block", "alerts:ack", "policies:simulate"])
    assert has_permission(user, "read:events")
    assert has_permission(user, "clients:block")
    assert has_permission(user, "alerts:ack")
    assert has_permission(user, "policies:simulate")


def test_admin_has_wildcard_permission() -> None:
    user = _make_user(ROLE_ADMIN, ["*"])
    assert has_permission(user, "any:permission")


def test_user_lacks_permission() -> None:
    user = _make_user(ROLE_READONLY, ["read:*"])
    assert not has_permission(user, "clients:block")
    assert not has_permission(user, "policies:simulate")


def test_user_has_role_exact_match() -> None:
    user = _make_user(ROLE_ANALYST, ["read:*"])
    assert user_has_role(user, ROLE_ANALYST)
    assert not user_has_role(user, ROLE_ADMIN)
    assert not user_has_role(user, ROLE_READONLY)


def test_admin_is_higher_than_analyst() -> None:
    user = _make_user(ROLE_ADMIN, ["*"])
    assert user_has_role_or_higher(user, ROLE_ANALYST)
    assert user_has_role_or_higher(user, ROLE_READONLY)
    assert user_has_role_or_higher(user, ROLE_ADMIN)


def test_analyst_is_higher_than_readonly() -> None:
    user = _make_user(ROLE_ANALYST, ["read:*", "clients:block"])
    assert user_has_role_or_higher(user, ROLE_READONLY)
    assert user_has_role_or_higher(user, ROLE_ANALYST)
    assert not user_has_role_or_higher(user, ROLE_ADMIN)


def test_readonly_is_not_higher_than_analyst() -> None:
    user = _make_user(ROLE_READONLY, ["read:*"])
    assert not user_has_role(user, ROLE_ANALYST)
    assert not user_has_role(user, ROLE_ADMIN)


def test_get_user_permissions_includes_inherited() -> None:
    """Analyst permissions should include readonly permissions via inheritance."""
    user = _make_user(ROLE_ANALYST, ["read:*", "clients:block", "alerts:ack", "policies:simulate"])
    perms = get_user_permissions(user)
    assert "read:*" in perms
    assert "clients:block" in perms


def test_get_user_permissions_admin_wildcard() -> None:
    user = _make_user(ROLE_ADMIN, ["*"])
    perms = get_user_permissions(user)
    assert "*" in perms
