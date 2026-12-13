from __future__ import annotations
import csv
import hashlib
import hmac
import io
import json
import time
import uuid
import httpx
import pytest

BASE_URL = "http://localhost:8000"
HMAC_SYNC_SECRET = "3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d"


def sign_payload(user_id: int, ts: int, nonce: str, attempts: list[dict]) -> str:
    canonical = json.dumps(attempts, separators=(",", ":"), sort_keys=True)
    msg = f"{user_id}:{ts}:{nonce}:{canonical}".encode("utf-8")
    return hmac.new(HMAC_SYNC_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def register_and_login(client: httpx.Client, role: str, full_name: str = "Test User", join_code: str | None = None) -> tuple[str, int]:
    uname = f"user_{uuid.uuid4().hex[:8]}"
    pwd = "StrongPassword123!"
    reg = client.post("/api/v1/auth/register", json={
        "username": uname,
        "full_name": full_name,
        "password": pwd,
        "role": role,
        "join_code": join_code,
    })
    assert reg.status_code == 201, reg.text
    user_id = reg.json()["id"]
    login = client.post("/api/v1/auth/login", data={"username": uname, "password": pwd})
    assert login.status_code == 200
    return login.json()["access_token"], user_id


def test_idor_protection_between_teachers():
    with httpx.Client(base_url=BASE_URL) as client:
        token_a, _ = register_and_login(client, "TEACHER", "Викладач А")
        token_b, _ = register_and_login(client, "TEACHER", "Викладач Б")

        g_resp = client.post(
            "/api/v1/teacher/groups",
            json={"name": "Група Викладача А"},
            headers={"Authorization": f"Bearer {token_a}"},
        )
        group_id = g_resp.json()["id"]

        # Викладач Б намагається переглянути чужу групу
        attack = client.get(
            f"/api/v1/teacher/groups/{group_id}/grades",
            headers={"Authorization": f"Bearer {token_b}"},
        )
        assert attack.status_code == 403


def test_csv_injection_sanitization():
    with httpx.Client(base_url=BASE_URL) as client:
        t_token, _ = register_and_login(client, "TEACHER", "Викладач Експорту")
        t_headers = {"Authorization": f"Bearer {t_token}"}
        g_resp = client.post("/api/v1/teacher/groups", json={"name": "CSV Test"}, headers=t_headers).json()

        # Студент реєструється зі шкідливою формулою у ПІБ
        malicious_name = "=SUM(1+1)*cmd|' /C calc'!A0"
        register_and_login(client, "STUDENT", malicious_name, join_code=g_resp["join_code"])

        csv_resp = client.get(f"/api/v1/teacher/groups/{g_resp['id']}/export?format=csv", headers=t_headers)
        assert csv_resp.status_code == 200

        decoded = csv_resp.content.decode("utf-8-sig")
        reader = list(csv.reader(io.StringIO(decoded)))
        exported_name = reader[1][1]
        assert exported_name.startswith("'="), f"Формулу не екрановано: {exported_name}"


def test_level_skip_prevention():
    with httpx.Client(base_url=BASE_URL) as client:
        s_token, user_id = register_and_login(client, "STUDENT", "Хакер Рівнів")
        attempts = [{
            "event_uuid": str(uuid.uuid4()),
            "topic": "Graphs",
            "level_id": 5,  # Користувач ще на 1-му рівні
            "seed": None,
            "score": 100.0,
            "time_spent_sec": 25,
            "mistakes_details": None,
        }]
        ts = int(time.time())
        nonce = uuid.uuid4().hex
        sig = sign_payload(user_id, ts, nonce, attempts)

        resp = client.post(
            "/api/v1/sync/batch",
            json={"timestamp": ts, "nonce": nonce, "signature": sig, "attempts": attempts},
            headers={"Authorization": f"Bearer {s_token}"},
        )
        assert resp.status_code == 400


def test_jwt_blacklist_on_logout():
    with httpx.Client(base_url=BASE_URL) as client:
        token, _ = register_and_login(client, "STUDENT", "Тест Виходу")
        headers = {"Authorization": f"Bearer {token}"}

        assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
        assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
        # Повторний запит із відкликаним токеном має бути заблокований
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
