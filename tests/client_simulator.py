import hashlib
import hmac
import json
import time
import uuid
import httpx

BASE_URL = "http://localhost:8000"
HMAC_SYNC_SECRET = "3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d"


def generate_hmac_signature(user_id: int, timestamp: int, nonce: str, attempts: list[dict]) -> str:
    canonical_data = json.dumps(attempts, separators=(",", ":"), sort_keys=True)
    message = f"{user_id}:{timestamp}:{nonce}:{canonical_data}".encode("utf-8")
    return hmac.new(HMAC_SYNC_SECRET.encode("utf-8"), message, hashlib.sha256).hexdigest()


def run_simulation():
    with httpx.Client(base_url=BASE_URL) as client:
        print("=== 1. еєстрація викладача та створення групи ===")
        client.post("/api/v1/auth/register", json={
            "username": "prof_kovalenko",
            "full_name": "оваленко лександр ванович",
            "password": "TeacherStrongPassword123!",
            "role": "TEACHER"
        })
        t_login = client.post("/api/v1/auth/login", data={
            "username": "prof_kovalenko",
            "password": "TeacherStrongPassword123!"
        })
        teacher_token = t_login.json()["access_token"]
        t_headers = {"Authorization": f"Bearer {teacher_token}"}

        group_resp = client.post("/api/v1/teacher/groups", json={"name": "-31 (искретна математика)"}, headers=t_headers)
        if group_resp.status_code == 201:
            group_data = group_resp.json()
            join_code = group_data["join_code"]
            group_id = group_data["id"]
            print(f"рупу створено! ID: {group_id}, од приєднання: {join_code}")
        else:
            print("омилка створення групи:", group_resp.text)
            return

        print("\n=== 2. еєстрація студента за кодом групи ===")
        client.post("/api/v1/auth/register", json={
            "username": "stud_petrenko",
            "full_name": "етренко аксим Сергійович",
            "password": "StudentPassword123!",
            "role": "STUDENT",
            "join_code": join_code
        })
        s_login = client.post("/api/v1/auth/login", data={
            "username": "stud_petrenko",
            "password": "StudentPassword123!"
        })
        student_token = s_login.json()["access_token"]
        s_headers = {"Authorization": f"Bearer {student_token}"}

        me_resp = client.get("/api/v1/auth/me", headers=s_headers).json()
        user_id = me_resp["id"]
        print(f"Студент авторизований (ID={user_id}), поточний рівень: {me_resp['unlocked_level']}, XP: {me_resp['xp']}")

        print("\n=== 3. спішна офлайн-синхронізація з Godot (HMAC-SHA256) ===")
        attempts = [{
            "event_uuid": str(uuid.uuid4()),
            "topic": "Combinatorics",
            "level_id": 1,
            "seed": "SEED_9482",
            "score": 95.0,
            "time_spent_sec": 42,
            "mistakes_details": {"combinations_without_repetition": 1}
        }]
        ts = int(time.time())
        nonce = uuid.uuid4().hex
        sig = generate_hmac_signature(user_id, ts, nonce, attempts)

        sync_payload = {
            "timestamp": ts,
            "nonce": nonce,
            "signature": sig,
            "attempts": attempts
        }
        sync_resp = client.post("/api/v1/sync/batch", json=sync_payload, headers=s_headers)
        print(f"Статус синхронізації: {sync_resp.status_code} -> {sync_resp.json()}")

        print("\n=== 4. Тест безпеки: Спроба Replay-атаки (повторна відправка пакета) ===")
        replay_resp = client.post("/api/v1/sync/batch", json=sync_payload, headers=s_headers)
        print(f"локування Replay-атаки: {replay_resp.status_code} -> {replay_resp.json()['detail']}")

        print("\n=== 5. Тест безпеки: Спроба підміни оцінки (Tampering / евірний HMAC) ===")
        tampered_payload = dict(sync_payload)
        tampered_payload["nonce"] = uuid.uuid4().hex
        tampered_payload["attempts"] = [dict(attempts[0], score=100.0, event_uuid=str(uuid.uuid4()))]
        tamper_resp = client.post("/api/v1/sync/batch", json=tampered_payload, headers=s_headers)
        print(f"локування підміни даних: {tamper_resp.status_code} -> {tamper_resp.json()['detail']}")

        print("\n=== 6. Тест безпеки (RBAC): Спроба студента зайти в панель викладача ===")
        idor_resp = client.get(f"/api/v1/teacher/groups/{group_id}/grades", headers=s_headers)
        print(f"локування несанкціонованого доступу: {idor_resp.status_code} -> {idor_resp.json()['detail']}")

        print("\n=== 7. ерегляд відомості викладачем ===")
        grades_resp = client.get(f"/api/v1/teacher/groups/{group_id}/grades", headers=t_headers)
        print(f"урнал групи: {json.dumps(grades_resp.json(), ensure_ascii=False, indent=2)}")


if __name__ == "__main__":
    run_simulation()
