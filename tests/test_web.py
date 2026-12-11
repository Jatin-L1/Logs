import time

from fastapi.testclient import TestClient

from logguard.web import create_app


def wait(client, job):
    for _ in range(120):
        response = client.get(f"/api/jobs/{job}")
        assert response.status_code == 200
        state = response.json()
        if state["state"] in {"complete", "failed"}:
            return state
        time.sleep(0.025)
    raise AssertionError("dashboard job did not finish")


def test_api_session_security_queue_and_patch_workflow(checkout, tmp_path):
    with TestClient(create_app(tmp_path, allow_fixes=True)) as client:
        assert client.get("/").status_code == 200
        session = client.get("/api/session").json()
        auth = {"X-LogGuard-CSRF": session["csrf"]}
        assert client.post("/api/jobs", json={"repository": "checkout"}).status_code == 403
        answer = client.post("/api/jobs", json={"repository": "/"}, headers=auth)
        assert answer.status_code == 400
        invalid = client.post(
            "/api/jobs", json={"repository": "https://github.com.evil.test/a/b"}, headers=auth
        )
        assert invalid.status_code == 400
        started = client.post("/api/jobs", json={"repository": checkout.name}, headers=auth)
        assert started.status_code == 202
        job = started.json()["id"]
        state = wait(client, job)
        assert state["state"] == "complete"
        assert state["progress"] == 100
        assert state["fixes_enabled"]
        downloaded = client.get(f"/api/jobs/{job}/export/markdown")
        assert downloaded.status_code == 200
        assert "attachment" in downloaded.headers["content-disposition"]
        assert "LogGuard report" in downloaded.text
        issue = next(x for x in state["report"]["issues"] if x["patch"])
        source = checkout / issue["path"]
        original = source.read_bytes()
        fixed = client.post(f"/api/jobs/{job}/apply", json={"approved": [issue["id"]]}, headers=auth)
        assert fixed.status_code == 200, fixed.text
        assert source.read_bytes() != original
        restored = client.post(
            f"/api/jobs/{job}/rollback", json={"transaction": fixed.json()["transaction"]}, headers=auth
        )
        assert restored.status_code == 200
        assert source.read_bytes() == original
        client.cookies.clear()
        client.get("/api/session")
        assert client.get(f"/api/jobs/{job}").status_code == 404


def test_default_dashboard_disables_edits(checkout, tmp_path):
    with TestClient(create_app(tmp_path)) as client:
        session = client.get("/api/session").json()
        auth = {"X-LogGuard-CSRF": session["csrf"]}
        job = client.post("/api/jobs", json={"repository": checkout.name}, headers=auth).json()["id"]
        result = wait(client, job)
        issue = next(x for x in result["report"]["issues"] if x["patch"])
        assert (
            client.post(
                f"/api/jobs/{job}/apply", json={"approved": [issue["id"]]}, headers=auth
            ).status_code
            == 403
        )
