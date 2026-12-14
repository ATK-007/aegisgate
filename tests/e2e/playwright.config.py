"""Playwright configuration for AegisGate E2E tests."""

import os

base_url = os.getenv("PLAYWRIGHT_BASE_URL", "http://localhost:5173")

use = {
    "headless": os.getenv("PLAYWRIGHT_HEADLESS", "true") == "true",
    "viewport": {"width": 1280, "height": 720},
    "ignoreHTTPSErrors": True,
    "video": "retain-on-failure",
    "screenshot": "only-on-failure",
    "trace": "retain-on-failure",
}

projects = [
    {
        "name": "chromium",
        "use": {"browserName": "chromium"},
    },
    {
        "name": "firefox",
        "use": {"browserName": "firefox"},
    },
    {
        "name": "webkit",
        "use": {"browserName": "webkit"},
    },
]

timeout = 30000
expect_timeout = 5000
