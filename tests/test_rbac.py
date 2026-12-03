import os
import sys

import jwt
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import app
from seed import init_db


@pytest.fixture(scope="session", autouse=True)
def seed_db():
    init_db()
    yield


client = TestClient(app)


def get_token(username: str, password: str) -> str:
    resp = client.post("/token", data={"username": username, "password": password})
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_login_admin_token():
    token = get_token("admin", "adminpass")
    assert isinstance(token, str) and len(token) > 20


def test_admin_access_reports_isolated_by_tenant():
    token = get_token("admin", "adminpass")
    resp = client.get("/reports", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["tenant_id"] == 1
    assert len(body["reports"]) == 1
    assert body["reports"][0]["id"] == 1


def test_user_forbidden_on_admin_manager_route():
    token = get_token("user", "userpass")
    resp = client.get("/reports", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 403


def test_idor_bola_cross_tenant_blocked():
    # User/manager from tenant 2 tries to access report id=1 belonging to tenant 1
    tenant2_token = get_token("manager_t2", "managerpass")
    resp = client.get("/reports/1", headers={"Authorization": f"Bearer {tenant2_token}"})
    assert resp.status_code == 404

    # Accessing own tenant report (id=2) succeeds
    own_resp = client.get("/reports/2", headers={"Authorization": f"Bearer {tenant2_token}"})
    assert own_resp.status_code == 200
    assert own_resp.json()["tenant_id"] == 2


def test_tampered_jwt_rejected():
    admin_token = get_token("admin", "adminpass")
    payload = jwt.decode(admin_token, options={"verify_signature": False})
    payload["tenant_id"] = 2
    forged_token = jwt.encode(payload, "wrong-signing-secret-key-for-test-only", algorithm="HS256")
    resp = client.get("/reports", headers={"Authorization": f"Bearer {forged_token}"})
    assert resp.status_code == 401
