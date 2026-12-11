"""Exercise browser UI over a real server. Opt in with LOGGUARD_BROWSER=1."""

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from playwright.sync_api import expect, sync_playwright

pytestmark = pytest.mark.skipif(os.getenv("LOGGUARD_BROWSER") != "1", reason="browser test is opt-in")


def test_browser_review_export_and_rollback(checkout, tmp_path, monkeypatch):
    monkeypatch.setenv("LOGGUARD_DEMO", checkout.name)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = str(listener.getsockname()[1])
    base = f"http://127.0.0.1:{port}"
    command = [
        sys.executable,
        "-m",
        "logguard.cli",
        "serve",
        "--port",
        port,
        "--root",
        str(tmp_path),
        "--allow-fixes",
    ]
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
        try:
            for _ in range(100):
                try:
                    if httpx.get(base, timeout=0.2).is_success:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.05)
            else:
                pytest.fail("Dashboard did not start.")
            with sync_playwright() as playwright:
                browser_path = os.getenv("LOGGUARD_BROWSER_PATH")
                browser = playwright.chromium.launch(executable_path=browser_path or None)
                page = browser.new_page(viewport={"width": 1440, "height": 1000})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(base)
                expect(page.get_by_text("Analysis complete", exact=True)).to_be_visible()
                expect(page.locator("#coverage-value")).to_have_text("30.8%")
                expect(page.locator("#issues-value")).to_have_text("12")
                shot = os.getenv("LOGGUARD_BROWSER_SCREENSHOT")
                if shot:
                    page.screenshot(path=shot, full_page=True)
                page.get_by_role("button", name="Call graph").click()
                expect(page.get_by_text("Resolved calls", exact=True)).to_be_visible()
                expect(page.locator("#flow-list")).to_contain_text("requestInventory")
                page.get_by_role("button", name="Findings").first.click()
                page.get_by_label("Language", exact=True).select_option("TypeScript")
                page.get_by_role("button", name="Silent exception", exact=True).click()
                expect(page.locator("#detail-original")).to_contain_text("catch")
                page.get_by_role("button", name="Reject", exact=True).click()
                expect(page.get_by_text("External API · Rejected")).to_be_visible()
                page.get_by_role("button", name="Silent exception", exact=True).click()
                page.get_by_role("button", name="Approve patch").click()
                target = checkout / "web/checkout.ts"
                original = target.read_bytes()
                page.get_by_role("button", name="Apply 1 approved").click()
                expect(page.get_by_text("Applied 1 approved patch", exact=False)).to_be_visible()
                assert target.read_bytes() != original
                page.get_by_role("button", name="Roll back").click()
                expect(page.get_by_text("Original files restored.")).to_be_visible()
                assert target.read_bytes() == original
                page.get_by_role("button", name="Export report").click()
                with page.expect_download() as downloaded:
                    page.get_by_role("link", name="JSON", exact=True).click()
                assert downloaded.value.suggested_filename == "logguard-report.json"
                page.get_by_role("button", name="Close", exact=True).click()
                page.set_viewport_size({"width": 390, "height": 844})
                page.get_by_role("button", name="Overview").click()
                expect(
                    page.get_by_role("heading", name="Logging coverage", exact=True, level=1)
                ).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
                if shot:
                    mobile = Path(shot).with_name("logguard-mobile.png")
                    page.screenshot(path=mobile, full_page=True)
                assert errors == []
                browser.close()
        finally:
            server.terminate()
            server.wait(timeout=10)
