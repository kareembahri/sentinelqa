"""Errors are handled without leaking internals, and security headers are always present."""

from fastapi.testclient import TestClient

from app.main import create_app


def test_unknown_api_address_returns_json_404(client: TestClient) -> None:
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.json() == {"detail": "Not Found"}


def test_wrong_method_returns_405(client: TestClient) -> None:
    assert client.put("/api/health").status_code in (403, 405)  # CSRF check or method check, never a crash
    assert client.delete("/api/auth/csrf").status_code in (403, 405)


def test_crash_returns_a_generic_message_with_a_request_id() -> None:
    crashing = create_app()

    @crashing.get("/api/boom")
    def boom() -> None:
        raise RuntimeError("database password is hunter2 at /app/secret.py line 7")

    with TestClient(crashing, raise_server_exceptions=False) as client:
        response = client.get("/api/boom")
    assert response.status_code == 500
    body = response.json()
    assert body["detail"] == "Internal server error"
    assert body["request_id"]
    assert "hunter2" not in response.text and "secret.py" not in response.text and "Traceback" not in response.text


def test_security_headers_are_on_every_kind_of_response(client: TestClient) -> None:
    for path in ("/api/health", "/api/does-not-exist", "/api/auth/me"):
        response = client.get(path)
        assert response.headers["X-Content-Type-Options"] == "nosniff", path
        assert response.headers["X-Frame-Options"] == "DENY", path
        assert "default-src 'none'" in response.headers["Content-Security-Policy"], path
        assert response.headers["Cache-Control"] == "no-store", path


def test_oversized_or_malformed_json_is_rejected_cleanly(client: TestClient) -> None:
    headers = {"X-CSRF-Token": client.get("/api/auth/csrf").json()["csrf_token"], "Content-Type": "application/json"}
    response = client.post("/api/auth/login", content=b"{not json", headers=headers)
    assert response.status_code == 422
    assert "Traceback" not in response.text
