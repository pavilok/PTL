import csv
from contextlib import closing
import io
from pathlib import Path
import sqlite3
import tempfile
import unittest

from fastapi.testclient import TestClient

from lab.app import create_app


class TeachingWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "test.sqlite3"
        self.app = create_app(self.path)
        self.teacher = self.client()
        self.student = self.client()
        self.other = self.client()
        self.assertTrue(self.teacher.get("/api/me").json()["setup"])
        self.register(self.teacher, "Учитель", "teacher")
        self.uid = self.register(self.student, "Первый", "student")
        self.other_id = self.register(self.other, "Второй", "student")

    def client(self):
        client = TestClient(self.app)
        self.addCleanup(client.close)
        return client

    def register(self, client, name, role):
        reply = client.post("/api/register", json={"name": name, "password": "test-password-only"})
        self.assertEqual(reply.status_code, 200, reply.text)
        user = client.get("/api/me").json()["user"]
        self.assertEqual(user["role"], role)
        return user["id"]

    def assign(self, case="payment", mode="training", student=None):
        reply = self.teacher.post("/api/assign", json={"case": case, "mode": mode,
                                  "minutes": 60, "student": student or self.uid})
        self.assertEqual(reply.status_code, 200, reply.text)
        return "/api/runs/" + str(reply.json()["id"])

    def submit(self, url):
        events = self.teacher.get(url).json()["events"]
        grouped = {e["source"]: e["id"] for e in events if "trace=bg-" not in e["message"]}
        reply = self.student.post(url+"/report", json={"text": "Сопоставлены события двух журналов и предложены меры восстановления.",
                                                      "evidence": list(grouped.values())[:2]})
        self.assertEqual(reply.status_code, 200, reply.text)

    def review(self, url, accept):
        reply = self.teacher.post(url+"/review", json={"accept": accept, "score": 90 if accept else 45,
                                  "comment": "Обоснование принято" if accept else "Уточните причину повторения"})
        self.assertEqual(reply.status_code, 200, reply.text)

    def command(self, url, text):
        reply = self.student.post(url+"/terminal", json={"command": text})
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()["output"]

    def test_six_cases_and_both_modes(self):
        catalog = self.teacher.get("/api/dashboard").json()["cases"]
        self.assertEqual(len(catalog), 6)
        for item in catalog:
            for mode in ("training", "exam"):
                with self.subTest(case=item["id"], mode=mode):
                    url = self.assign(item["id"], mode)
                    self.assertEqual(self.student.post(url+"/start", json={}).status_code, 200)
                    data = self.student.get(url).json()
                    self.assertEqual(data["mode"], mode)
                    self.assertEqual(bool(data["guide"]), mode == "training")
                    self.assertEqual(bool(data["deadline"]), mode == "exam")
                    self.assertEqual(data["events"], [])
                    if mode == "exam":
                        self.assertEqual(self.command(url, "cat brief.txt").strip(), data["brief"])
        self.assertEqual(self.other.get("/api/dashboard").json()["runs"], [])

    def test_exam_three_returns_and_deadline(self):
        url = self.assign(mode="exam")
        self.student.post(url+"/start", json={})
        for rejected in range(1,4):
            self.submit(url)
            self.review(url, False)
            detail = self.student.get(url).json()
            self.assertEqual(len(detail["reports"]), rejected)
            self.assertEqual(detail["state"], "returned" if rejected < 3 else "failed")
        self.assertEqual(self.student.post(url+"/check", json={}).status_code, 409)
        another = self.assign(mode="exam")
        self.student.post(another+"/start", json={})
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("UPDATE runs SET deadline='2000-01-01T00:00:00+00:00' WHERE id=?",
                         (int(another.split("/")[-1]),))
        self.assertEqual(self.student.post(another+"/report", json={"text":"Описание наблюдений после дедлайна",
                         "evidence":["E001","E002"]}).status_code,409)

    def test_revision_before_manual_defense_and_ledger(self):
        url = self.assign()
        self.assertEqual(self.other.get(url).status_code, 404)
        self.assertEqual(self.student.post(url+"/check", json={}).status_code, 409)
        self.assertEqual(self.student.post(url+"/start", json={}).status_code, 200)
        original_payees = self.command(url, "cat payees.csv")
        self.command(url, "save payees.csv\nother")
        self.assertEqual(self.command(url, "cat payees.csv"), original_payees)
        self.submit(url)
        self.assertEqual(self.student.post(url+"/review", json={"accept":True,"score":100,"comment":""}).status_code, 403)
        self.review(url, False)
        self.assertEqual(self.student.get(url).json()["state"], "returned")
        self.submit(url)
        self.review(url, True)
        self.assertEqual(self.student.get(url).json()["state"], "approved")
        first = self.student.post(url+"/check", json={})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertFalse(first.json()["success"])
        self.assertEqual(len(first.json()["rounds"]), 3)
        self.assertEqual(self.student.post(url+"/check", json={}).status_code,409)
        registry = csv.DictReader(io.StringIO(self.command(url, "cat registry.csv")))
        active = [r for r in registry if r["state"] == "active"]
        fixed = "vendor,account\n" + "".join(f"{r['vendor']},{r['account']}\n" for r in active)
        self.command(url, "save payees.csv\n" + fixed)
        schedule = self.command(url, "cat schedule.csv").splitlines()
        feeds = [line.split(",")[1] for line in schedule[1:]]
        suspect = next(src for src in feeds if "DEMO-X-" in self.command(url, "cat " + src))
        self.command(url, "mv " + suspect + " quarantine.txt")
        self.command(url, "save schedule.csv\n" + "\n".join(line for line in schedule if suspect not in line))
        self.assertIn("payees.csv", self.command(url, "ptl diff"))
        passed = self.student.post(url+"/check", json={})
        self.assertEqual(passed.status_code, 200, passed.text)
        self.assertTrue(passed.json()["success"], passed.text)
        self.assertEqual(self.student.get(url).json()["state"], "completed")
        self.assertEqual(self.student.get("/api/gradebook.csv").status_code, 403)
        gradebook = self.teacher.get("/api/gradebook.csv")
        rows = list(csv.reader(io.StringIO(gradebook.content.decode("utf-8-sig"))))
        self.assertEqual(rows[1][1], "Первый")
        self.assertEqual(rows[1][-2:], ["90","2"])
        restarted = TestClient(create_app(self.path))
        self.addCleanup(restarted.close)
        self.assertEqual(restarted.post("/api/login", json={"name":"Первый","password":"test-password-only"}).status_code,200)
        fresh = restarted.get(url).json()
        self.assertEqual(len(fresh["reports"]), 2)
        self.assertEqual(len(fresh["checks"]), 2)

    def test_variants_and_origin(self):
        one = self.assign()
        two = self.assign(student=self.other_id)
        self.assertNotEqual(self.teacher.get(one).json()["events"], self.teacher.get(two).json()["events"])
        self.assertEqual(self.student.post(one+"/start", json={}, headers={"Origin":"http://elsewhere.invalid"}).status_code,403)
        self.assertEqual(self.student.post("/api/logout", json={}).status_code, 200)
        self.assertIsNone(self.student.get("/api/me").json()["user"])
        self.assertEqual(self.student.get(one).status_code, 401)


if __name__ == "__main__":
    unittest.main()
