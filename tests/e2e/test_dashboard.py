"""Playwright E2E tests for AegisGate SOC Dashboard navigation.

Requires a running backend server (port 8000) and frontend dev server (port 5173).

Run with: playwright test tests/e2e/test_dashboard.py
"""

from playwright.sync_api import Page, expect

BASE_URL = "http://localhost:5173"


class TestDashboardNavigation:
    """E2E tests for dashboard navigation and page access."""

    def test_dashboard_overview_loads(self, page: Page) -> None:
        """Dashboard overview should load for authenticated users."""
        from tests.e2e.conftest import login_as_admin

        login_as_admin(page)
        page.goto(f"{BASE_URL}/")
        expect(page.locator("h1")).to_contain_text("SOC Overview")
        expect(page.locator('[data-testid="metric-card"]')).to_have_count(
            5,  # total_clients, blocked_clients, high_risk_clients, events_24h, critical_24h
        )

    def test_threats_page_loads(self, page: Page) -> None:
        """Threats page should load with events table."""
        from tests.e2e.conftest import login_as_admin

        login_as_admin(page)
        page.goto(f"{BASE_URL}/threats")
        expect(page.locator("h1")).to_contain_text("Threat Detection")

    def test_clients_page_loads(self, page: Page) -> None:
        """Clients page should load with client list."""
        from tests.e2e.conftest import login_as_admin

        login_as_admin(page)
        page.goto(f"{BASE_URL}/clients")
        expect(page.locator("h1")).to_contain_text("Client Management")

    def test_api_keys_page_loads(self, page: Page) -> None:
        """API keys page should load for admin users."""
        from tests.e2e.conftest import login_as_admin

        login_as_admin(page)
        page.goto(f"{BASE_URL}/api-keys")
        expect(page.locator("h1")).to_contain_text("API Keys")

    def test_health_page_loads(self, page: Page) -> None:
        """Health page should load showing system status."""
        from tests.e2e.conftest import login_as_admin

        login_as_admin(page)
        page.goto(f"{BASE_URL}/health")
        expect(page.locator("h1")).to_contain_text("System Health")


class TestRoleBasedAccess:
    """E2E tests for role-based access control."""

    def test_readonly_cannot_access_admin_pages(self, page: Page) -> None:
        """Readonly users should be redirected from admin-only pages."""
        from tests.e2e.conftest import login_as_readonly

        login_as_readonly(page)
        page.goto(f"{BASE_URL}/policies")
        # Should be redirected to dashboard or show access denied
        expect(page.locator("h1")).not_to_contain_text("Rate-Limit Policies")

    def test_unauthenticated_redirected_to_login(self, page: Page) -> None:
        """Unauthenticated users should be redirected to login."""
        page.goto(f"{BASE_URL}/")
        expect(page).to_have_url(f"{BASE_URL}/auth")
        expect(page.locator("h2")).to_contain_text("Sign In")
