"""Playwright fixtures for AegisGate E2E tests.

Provides authenticated page fixtures for different user roles.
"""

from playwright.sync_api import Page

BASE_URL = "http://localhost:5173"
API_BASE_URL = "http://localhost:8000"


def login_as_admin(page: Page) -> None:
    """Log in as admin user via API and set auth cookies."""
    import httpx

    # Try to register (may already exist)
    httpx.post(
        f"{API_BASE_URL}/auth/register",
        json={
            "email": "soc-admin@aegisgate.local",
            "full_name": "SOC Admin",
            "password": "StrongPassword!123",
            "organization_slug": "default-org",
        },
    )

    # Login
    login_resp = httpx.post(
        f"{API_BASE_URL}/auth/login",
        json={
            "email": "soc-admin@aegisgate.local",
            "password": "StrongPassword!123",
        },
    )
    assert login_resp.status_code == 200, f"Login failed: {login_resp.text}"

    data = login_resp.json()["data"]
    access_token = data["access_token"]
    refresh_token = data["refresh_token"]

    # Set cookies in the browser context
    page.context.add_cookies(
        [
            {
                "name": "access_token",
                "value": access_token,
                "domain": "localhost",
                "path": "/",
            },
            {
                "name": "refresh_token",
                "value": refresh_token,
                "domain": "localhost",
                "path": "/api/v1/auth/refresh",
            },
        ]
    )


def login_as_readonly(page: Page) -> None:
    """Log in as readonly user via API and set auth cookies."""
    import httpx

    httpx.post(
        f"{API_BASE_URL}/auth/register",
        json={
            "email": "readonly-user@aegisgate.local",
            "full_name": "Readonly User",
            "password": "StrongPassword!123",
            "organization_slug": "default-org",
        },
    )

    login_resp = httpx.post(
        f"{API_BASE_URL}/auth/login",
        json={
            "email": "readonly-user@aegisgate.local",
            "password": "StrongPassword!123",
        },
    )
    assert login_resp.status_code == 200, f"Login failed: {login_resp.text}"

    data = login_resp.json()["data"]
    access_token = data["access_token"]
    refresh_token = data["refresh_token"]

    page.context.add_cookies(
        [
            {
                "name": "access_token",
                "value": access_token,
                "domain": "localhost",
                "path": "/",
            },
            {
                "name": "refresh_token",
                "value": refresh_token,
                "domain": "localhost",
                "path": "/api/v1/auth/refresh",
            },
        ]
    )
