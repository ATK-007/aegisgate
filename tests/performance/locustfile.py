"""Locust load testing script for AegisGate.

Simulates concurrent API traffic against the backend to measure
rate limiting effectiveness and performance under load.

Run with:
    locust -f tests/performance/locustfile.py --host=http://localhost:8000
"""

import random

from locust import HttpUser, between, task


class AegisGateUser(HttpUser):
    """Simulated API user making requests to AegisGate endpoints."""

    wait_time = between(0.5, 3.0)
    host = "http://localhost:8000"

    def on_start(self) -> None:
        """Register and authenticate a test user."""
        # Register a unique user
        email = f"loadtest{random.randint(100000, 999999)}@example.com"  # noqa: S311
        self.client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "full_name": "Load Test User",
                "password": "StrongPassword!123",
                "organization_slug": "loadtest-org",
            },
        )
        # Login
        resp = self.client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "StrongPassword!123"},
        )
        if resp.status_code == 200:
            self.access_token = resp.json()["data"]["access_token"]
            self.headers = {"Authorization": f"Bearer {self.access_token}"}
        else:
            self.access_token = None
            self.headers = {}

    @task(5)
    def get_demo_data(self) -> None:
        """Fetch paginated demo data."""
        self.client.get(
            "/api/v1/demo/data",
            headers=self.headers,
            name="GET /api/v1/demo/data",
        )

    @task(3)
    def search_demo_data(self) -> None:
        """Search demo data."""
        self.client.get(
            "/api/v1/demo/search?q=test",
            headers=self.headers,
            name="GET /api/v1/demo/search",
        )

    @task(2)
    def get_health(self) -> None:
        """Check health endpoint."""
        self.client.get("/health/ready", name="GET /health/ready")

    @task(1)
    def heavy_compute(self) -> None:
        """Execute heavy compute endpoint."""
        self.client.post(
            "/api/v1/demo/heavy-compute",
            json={"iterations": 1000},
            headers=self.headers,
            name="POST /api/v1/demo/heavy-compute",
        )

    @task(1)
    def get_threats(self) -> None:
        """Fetch threat events."""
        self.client.get(
            "/api/v1/threats/events",
            headers=self.headers,
            name="GET /api/v1/threats/events",
        )


class AnonymousUser(HttpUser):
    """Simulated unauthenticated API user."""

    wait_time = between(1.0, 5.0)
    host = "http://localhost:8000"

    @task(3)
    def get_health(self) -> None:
        """Check health endpoint without auth."""
        self.client.get("/health/ready", name="GET /health/ready (anonymous)")

    @task(2)
    def get_demo_data(self) -> None:
        """Fetch demo data without auth."""
        self.client.get(
            "/api/v1/demo/data",
            name="GET /api/v1/demo/data (anonymous)",
        )

    @task(1)
    def register(self) -> None:
        """Register a new user."""
        self.client.post(
            "/api/v1/auth/register",
            json={
                "email": f"anon{random.randint(100000, 999999)}@example.com",  # noqa: S311
                "full_name": "Anonymous User",
                "password": "StrongPassword!123",
                "organization_slug": "anon-org",
            },
            name="POST /api/v1/auth/register",
        )
