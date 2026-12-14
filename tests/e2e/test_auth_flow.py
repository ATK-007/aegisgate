"""Playwright E2E tests for AegisGate authentication flow.

Requires a running backend server (port 8000) and frontend dev server (port 5173).

Run with: playwright test tests/e2e/test_auth_flow.py
"""

from playwright.sync_api import Page, expect

BASE_URL = "http://localhost:5173"


class TestAuthenticationFlow:
    """E2E tests for authentication flow."""

    def test_login_page_loads(self, page: Page) -> None:
        """Login page should load with form fields."""
        page.goto(f"{BASE_URL}/auth")
        expect(page.locator("h2")).to_contain_text("Sign In")
        expect(page.locator('input[type="email"]')).to_be_visible()
        expect(page.locator('input[type="password"]')).to_be_visible()
        expect(page.locator("button[type=submit]")).to_be_visible()

    def test_login_with_valid_credentials(self, page: Page) -> None:
        """Valid credentials should log in and redirect to dashboard."""
        page.goto(f"{BASE_URL}/auth")
        page.fill('input[type="email"]', "soc-admin@aegisgate.local")
        page.fill('input[type="password"]', "StrongPassword!123")
        page.click("button[type=submit]")
        expect(page).to_have_url(f"{BASE_URL}/")
        expect(page.locator("h1")).to_contain_text("SOC Overview")

    def test_login_with_invalid_credentials(self, page: Page) -> None:
        """Invalid credentials should show error message."""
        page.goto(f"{BASE_URL}/auth")
        page.fill('input[type="email"]', "wrong@example.com")
        page.fill('input[type="password"]', "wrong-password")
        page.click("button[type=submit]")
        expect(page.locator(".text-red-400")).to_be_visible()

    def test_register_page_loads(self, page: Page) -> None:
        """Registration page should load with all fields."""
        page.goto(f"{BASE_URL}/auth")
        page.click("text=Don't have an account? Sign up")
        expect(page.locator("h2")).to_contain_text("Create Account")
        expect(page.locator('input[type="email"]')).to_be_visible()
        expect(page.locator('input[type="password"]')).to_be_visible()
        expect(page.locator('input[type="text"]')).to_be_visible()
