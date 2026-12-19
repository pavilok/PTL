"""Учётные записи, отчёты и ведомость автономного практикума."""
import csv
import hashlib
import io
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import incidents
from .storage import Store, audit, dump, now, password_hash, password_ok, token_hash

COOKIE = "ptl_session"
SESSION_HOURS = 12
EXAM_BRIEFS = {
    "identity": "Сотрудник сообщил об отказах входа. За ту же смену выросло число обращений к клиентской базе.",
    "session": "Покупатель оспорил заявку, которая была оформлена из его личного кабинета.",
    "archive": "При сверке резервных копий обнаружен дополнительный архив. Дежурная смена просит указать его происхождение.",
    "ddos": "Операторы сообщают о задержках при получении отчётов. Часть запросов за смену завершилась ошибкой.",
    "payment": "Оператор исправил данные получателя. При следующей сверке в платёжном реестре вновь обнаружилось расхождение.",
    "recovery": "Дежурная смена обнаружила ошибки при чтении таблиц. Требуется вернуть данные к моменту последней штатной операции.",
}


class Form(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Credentials(Form):
    name: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=8, max_length=256)


class Assignment(Form):
    case: str
    student: int
    mode: Literal["training", "exam"]
    minutes: int = Field(default=60, ge=5, le=240)


class Report(Form):
    text: str = Field(min_length=20, max_length=24000)
    evidence: list[Annotated[str, Field(min_length=1, max_length=32)]] = Field(min_length=2, max_length=100)


class Review(Form):
    accept: bool
    score: int = Field(ge=0, le=100)
    comment: str = Field(default="", max_length=4000)


class Command(Form):
    command: str = Field(min_length=1, max_length=8500)


def current(conn, request, role=None, optional=False):
    token = request.cookies.get(COOKIE, "")
    row = None
    if token and len(token) <= 128:
        row = conn.execute("""SELECT u.id,u.name,u.role FROM users u JOIN sessions s ON s.user_id=u.id
                              WHERE s.token=? AND s.expires>?""", (token_hash(token), now())).fetchone()
    if row is None:
        if optional:
            return None
        raise HTTPException(401, "Войдите в систему.")
    if role and row["role"] != role:
        raise HTTPException(403, "Недостаточно прав.")
    return dict(row)


def session(conn, request, response, uid):
    old = request.cookies.get(COOKIE, "")
    if old and len(old) <= 128:
        conn.execute("DELETE FROM sessions WHERE token=?", (token_hash(old),))
    conn.execute("DELETE FROM sessions WHERE expires<=?", (now(),))
    token = secrets.token_urlsafe(32)
    end = datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)
    conn.execute("INSERT INTO sessions VALUES(?,?,?)", (token_hash(token), uid, end.isoformat()))
    response.set_cookie(COOKIE, token, max_age=SESSION_HOURS * 3600, httponly=True,
                        samesite="strict", secure=request.url.scheme == "https")


def find_run(conn, rid, user):
    row = conn.execute("SELECT r.*,u.name AS student_name FROM runs r JOIN users u ON u.id=r.student WHERE r.id=?", (rid,)).fetchone()
    if not row or (user["role"] == "student" and row["student"] != user["id"]):
        raise HTTPException(404, "Занятие не найдено.")
    return row


def require_state(row, *allowed):
    if row["state"] not in allowed:
        raise HTTPException(409, "Действие недоступно на этом этапе занятия.")


def ensure_on_time(row):
    if row["deadline"] and row["deadline"] <= now():
        raise HTTPException(409, "Время расследования истекло.")


def summarise(conn, uid=None):
    query = """SELECT r.id,r.title,u.name AS student,r.state,r.mode,
               (SELECT score FROM reports p WHERE p.run_id=r.id ORDER BY p.id DESC LIMIT 1) AS score,
               (SELECT COUNT(*) FROM trials t WHERE t.run_id=r.id) AS attempts
               FROM runs r JOIN users u ON r.student=u.id"""
    params = ()
    if uid is not None:
        query += " WHERE r.student=?"
        params = (uid,)
    return [dict(row) for row in conn.execute(query + " ORDER BY r.id DESC", params)]


def csv_cell(value):
    if value is None:
        return ""
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def create_app(db_path):
    store = Store(db_path)
    app = FastAPI(title="PTL", docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"])

    @app.middleware("http")
    async def same_origin(request, call_next):
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            origin = request.headers.get("origin")
            if origin:
                try:
                    same = (urlsplit(origin).scheme, urlsplit(origin).netloc) == (request.url.scheme, request.url.netloc)
                except ValueError:
                    same = False
                if not same:
                    return JSONResponse({"detail": "Недопустимый источник запроса."}, status_code=403)
            if request.headers.get("sec-fetch-site") == "cross-site":
                return JSONResponse({"detail": "Недопустимый источник запроса."}, status_code=403)
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def validation(request, exc):
        return JSONResponse({"detail": "Проверьте значения полей."}, status_code=422)

    @app.get("/api/me")
    def me(request: Request):
        with store.tx() as c:
            return {"user": current(c, request, optional=True), "setup": c.execute("SELECT 1 FROM users LIMIT 1").fetchone() is None}

    @app.post("/api/register")
    def register(body: Credentials, request: Request, response: Response):
        name = body.name.strip()
        if not name or any(ord(char) < 32 for char in name):
            raise HTTPException(422, "Проверьте имя пользователя.")
        if not body.password.strip():
            raise HTTPException(422, "Введите пароль.")
        digest = password_hash(body.password)
        with store.tx(True) as c:
            if c.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
                raise HTTPException(409, "Это имя уже занято.")
            role = "student" if c.execute("SELECT 1 FROM users LIMIT 1").fetchone() else "teacher"
            uid = c.execute("INSERT INTO users(name,password,role) VALUES(?,?,?)", (name,digest,role)).lastrowid
            session(c, request, response, uid)
            audit(c, uid, None, "registered")
            return {"user": {"id": uid, "name": name, "role": role}}

    @app.post("/api/login")
    def login(body: Credentials, request: Request, response: Response):
        with store.tx(True) as c:
            row = c.execute("SELECT * FROM users WHERE name=?", (body.name.strip(),)).fetchone()
            if not row or not password_ok(body.password, row["password"]):
                raise HTTPException(401, "Неверное имя или пароль.")
            session(c, request, response, row["id"])
            return {"user": {key: row[key] for key in ("id","name","role")}}

    @app.post("/api/logout")
    def logout(request: Request, response: Response):
        with store.tx(True) as c:
            c.execute("DELETE FROM sessions WHERE token=?", (token_hash(request.cookies.get(COOKIE,"")),))
        response.delete_cookie(COOKIE)
        return {"ok": True}

    @app.get("/api/dashboard")
    def dashboard(request: Request):
        with store.tx() as c:
            user = current(c, request)
            teacher = user["role"] == "teacher"
            return {"cases": list(incidents.inventory()) if teacher else [],
                    "students": [dict(s) for s in c.execute("SELECT id,name FROM users WHERE role='student' ORDER BY name")] if teacher else [],
                    "runs": summarise(c, None if teacher else user["id"])}

    @app.post("/api/assign")
    def assign(body: Assignment, request: Request):
        with store.tx(True) as c:
            teacher = current(c, request, "teacher")
            item = next((i for i in incidents.inventory() if i["id"] == body.case), None)
            if item is None or not c.execute("SELECT 1 FROM users WHERE id=? AND role='student'", (body.student,)).fetchone():
                raise HTTPException(422, "Проверьте сценарий и получателя задания.")
            tag = secrets.token_hex(4)
            facts = {"workshop": {"case": body.case, "tag": tag, "source": item["source"]},
                     "learning": {"mode": body.mode}, "template": {"brief": item["brief"]}}
            ip = f"10.77.{int(tag[:2],16)}.{int(tag[2:4],16)%250+2}"
            incidents.populate(facts, ip, "lab-"+tag[:5])
            title = facts["workshop"].get("neutral_title", item["title"])
            if body.mode == "exam":
                brief = EXAM_BRIEFS[body.case] + " Изучите материалы смены и приложите наблюдения к отчёту."
                facts["template"]["brief"] = brief
                facts["workshop"]["initial_files"]["brief.txt"] = brief + "\n"
                facts["workshop"]["instructions"] = ""
            rid = c.execute("""INSERT INTO runs(student,title,mode,minutes,facts,files,created)
                               VALUES(?,?,?,?,?,?,?)""", (body.student,title,body.mode,body.minutes,dump(facts),
                                                         dump(facts["workshop"]["initial_files"]),now())).lastrowid
            audit(c, teacher["id"], rid, "assigned")
            return {"id": rid}

    @app.get("/api/runs/{rid}")
    def details(rid: int, request: Request):
        with store.tx() as c:
            user = current(c, request)
            row = find_run(c, rid, user)
            facts = json.loads(row["facts"])
            teacher = user["role"] == "teacher"
            reports = [dict(p) | {"evidence": json.loads(p["evidence"])} for p in c.execute(
                "SELECT text,evidence,decision,comment,score FROM reports WHERE run_id=? ORDER BY id", (rid,))]
            checks = [json.loads(p["result"]) for p in c.execute("SELECT result FROM trials WHERE run_id=? ORDER BY id", (rid,))]
            return {k: row[k] for k in ("id","title","state","mode","minutes","deadline")} | {
                "student": row["student_name"], "brief": facts["template"]["brief"],
                "guide": incidents.guide(facts, row["state"]=="approved") if row["mode"]=="training" else "",
                "events": facts["events"] if teacher else [], "reports": reports, "checks": checks}

    @app.post("/api/runs/{rid}/start")
    def start(rid: int, request: Request):
        with store.tx(True) as c:
            user = current(c, request, "student")
            row = find_run(c, rid, user)
            require_state(row, "assigned")
            clock = datetime.now(timezone.utc)
            deadline = (clock+timedelta(minutes=row["minutes"])).isoformat() if row["mode"]=="exam" else None
            c.execute("UPDATE runs SET state='investigating',started=?,deadline=? WHERE id=?", (clock.isoformat(),deadline,rid))
            audit(c, user["id"], rid, "started")
            return {"ok": True}

    @app.post("/api/runs/{rid}/report")
    def report(rid: int, body: Report, request: Request):
        with store.tx(True) as c:
            user = current(c, request, "student")
            row = find_run(c, rid, user)
            require_state(row, "investigating", "returned")
            ensure_on_time(row)
            events = {e["id"]: e for e in json.loads(row["facts"])["events"]}
            evidence = list(dict.fromkeys(body.evidence))
            if len(body.text.strip()) < 20 or any(k not in events for k in evidence):
                raise HTTPException(422, "Проверьте текст отчёта и номера событий.")
            sources = {events[k]["source"] for k in evidence if "trace=bg-" not in events[k]["message"]}
            if len(sources) < 2:
                raise HTTPException(422, "Приложите подтверждения инцидента из двух журналов.")
            c.execute("INSERT INTO reports(run_id,text,evidence,submitted) VALUES(?,?,?,?)", (rid,body.text.strip(),dump(evidence),now()))
            c.execute("UPDATE runs SET state='submitted' WHERE id=?", (rid,))
            audit(c, user["id"], rid, "report_submitted")
            return {"ok": True}

    @app.post("/api/runs/{rid}/review")
    def review(rid: int, body: Review, request: Request):
        with store.tx(True) as c:
            user = current(c, request, "teacher")
            row = find_run(c, rid, user)
            require_state(row, "submitted")
            if not body.accept and not body.comment.strip():
                raise HTTPException(422, "Укажите, что требуется исправить.")
            decision = "approved" if body.accept else "returned"
            c.execute("""UPDATE reports SET decision=?,comment=?,score=? WHERE id=(
                         SELECT MAX(id) FROM reports WHERE run_id=?)""",(decision,body.comment.strip(),body.score,rid))
            state = decision
            if not body.accept and row["mode"]=="exam":
                rejected = c.execute("SELECT COUNT(*) FROM reports WHERE run_id=? AND decision='returned'", (rid,)).fetchone()[0]
                if rejected >= 3:
                    state = "failed"
            c.execute("UPDATE runs SET state=? WHERE id=?", (state,rid))
            audit(c, user["id"], rid, "review_"+state)
            return {"ok": True}

    @app.post("/api/runs/{rid}/terminal")
    def terminal(rid: int, body: Command, request: Request):
        from .terminal import execute
        with store.tx(True) as c:
            user = current(c, request, "student")
            row = find_run(c, rid, user)
            require_state(row, "investigating", "returned", "submitted", "approved")
            writable = row["state"]=="approved"
            if not writable and row["state"] != "submitted":
                ensure_on_time(row)
            files = json.loads(row["files"])
            facts = json.loads(row["facts"])
            result = execute(body.command, files, facts, writable)
            if writable:
                data = dump(files)
                if len(data.encode()) > 1024*1024:
                    raise HTTPException(422, "Превышен размер учебных данных.")
                c.execute("UPDATE runs SET files=? WHERE id=?", (data,rid))
            return {"output": result}

    @app.post("/api/runs/{rid}/check")
    def check(rid: int, request: Request):
        with store.tx() as c:
            user = current(c, request, "student")
            row = find_run(c, rid, user)
            require_state(row, "approved")
            facts, files = json.loads(row["facts"]), json.loads(row["files"])
            digest = hashlib.sha256(json.dumps(files, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
            last = c.execute("SELECT snapshot FROM trials WHERE run_id=? ORDER BY id DESC LIMIT 1", (rid,)).fetchone()
            if last and last["snapshot"] == digest:
                raise HTTPException(409, "Этот вариант уже проверен. Внесите изменения в терминале.")
        # Пока проверяются три раунда, другие обучающиеся продолжают работу с базой.
        _, result, _ = incidents.checks(facts, files, {}, lambda: None)
        with store.tx(True) as c:
            user = current(c, request, "student")
            latest = find_run(c, rid, user)
            require_state(latest, "approved")
            if latest["files"] != row["files"]:
                raise HTTPException(409, "Файлы изменились во время проверки. Запустите её ещё раз.")
            last = c.execute("SELECT snapshot FROM trials WHERE run_id=? ORDER BY id DESC LIMIT 1", (rid,)).fetchone()
            if last and last["snapshot"] == digest:
                raise HTTPException(409, "Этот вариант уже проверен.")
            c.execute("INSERT INTO trials(run_id,checked,snapshot,result) VALUES(?,?,?,?)", (rid,now(),digest,dump(result)))
            if result["success"]:
                c.execute("UPDATE runs SET state='completed' WHERE id=?", (rid,))
            audit(c, user["id"], rid, "check_passed" if result["success"] else "check_failed")
            return result

    @app.get("/api/gradebook.csv")
    def gradebook(request: Request):
        with store.tx() as c:
            current(c, request, "teacher")
            result = io.StringIO(newline="")
            writer = csv.writer(result)
            columns = ("id","student","title","mode","state","score","attempts")
            writer.writerow(("Задание","Обучающийся","Сценарий","Режим","Этап","Оценка","Проверки защиты"))
            for record in summarise(c):
                writer.writerow([csv_cell(record[name]) for name in columns])
            return Response(result.getvalue().encode("utf-8-sig"), media_type="text/csv",
                            headers={"Content-Disposition": 'attachment; filename="gradebook.csv"'})

    web = Path(__file__).resolve().parent.parent / "web"
    app.mount("/", StaticFiles(directory=web, html=True), name="web")
    return app
