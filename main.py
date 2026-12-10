"""السيرفر (Backend) بتاع واصل. كل البيانات وهمية للعرض فقط.

التدفق:
1. العميل يسجل حساب ويكتب الشكوى، والمساعد يصنفها (شديدة / متوسطة / ضعيفة).
2. كل مستوى له فريقه وطابوره ومدته المستهدفة (SLA).
3. الفريق يصدر الرقم المرجعي، والعميل يشوفه في تطبيق البنك بعد البصمة.
4. لو تكررت أعطال على نفس الماكينة يظهر إنذار، وخدمة العملاء تحوله للصيانة.
"""
import hashlib
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from agent import LEVELS, department_for, mask, suggest, summarize_alert

BASE = Path(__file__).parent
DB = os.getenv("WASEL_DB", str(BASE / "wasel_v3.db"))

# المدة المستهدفة لحل كل مستوى (بالساعات). غيّر الأرقام هنا بس.
SLA_HOURS = {"شديدة": 24, "متوسطة": 24, "ضعيفة": 24}

# كود دخول لكل فريق (تجريبي). على أي نشر حقيقي غيّرهم من متغيرات البيئة.
CODES = {
    "شديدة": os.getenv("CODE_HIGH", "high-demo"),
    "متوسطة": os.getenv("CODE_MID", "mid-demo"),
    "ضعيفة": os.getenv("CODE_LOW", "low-demo"),
    "مدير": os.getenv("CODE_MANAGER", "manager-demo"),
    "صيانة": os.getenv("CODE_MAINT", "maint-demo"),
}

SESSION_SECONDS = 15 * 60
VERIFY_SECONDS = 5 * 60
APPROVAL_SECONDS = 2 * 60
ATM_ALERT_LIMIT = 3
ALERT_WINDOW = 2 * 3600

sessions: dict[str, dict] = {}   # token -> {user, expires, verified_until}
approvals: dict[str, dict] = {}  # user -> طلب تحقق من الويب ينتظر موافقة تطبيق البنك
failures: dict[str, tuple] = {}  # user -> (عدد المحاولات الفاشلة, وقت انتهاء القفل)
app = FastAPI(title="Wasel Demo")


@contextmanager
def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    try:
        with con:
            yield con
    finally:
        con.close()


with db() as con:
    con.execute("""CREATE TABLE IF NOT EXISTS users(
        name TEXT PRIMARY KEY, salt TEXT, hash TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS complaints(
        id INTEGER PRIMARY KEY, user TEXT, tx TEXT, kind TEXT, details TEXT,
        level TEXT, department TEXT, reason TEXT, due REAL, atm TEXT,
        status TEXT, ref TEXT, reply TEXT, created REAL)""")
    con.execute("CREATE UNIQUE INDEX IF NOT EXISTS complaints_ref ON complaints(ref)")
    con.execute("""CREATE TABLE IF NOT EXISTS audit(
        id INTEGER PRIMARY KEY, complaint INTEGER, actor TEXT, action TEXT, at REAL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS maintenance(
        id INTEGER PRIMARY KEY, atm TEXT, status TEXT, note TEXT,
        linked INTEGER, created REAL, updated REAL)""")


def hash_pw(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()


def txs_for(user: str):
    """معاملات وهمية لكل عميل."""
    return [
        {"id": f"{user}-1", "title": "سحب من ماكينة 105", "amount": 2000, "atm": "ATM-105"},
        {"id": f"{user}-2", "title": "تحويل إنستاباي", "amount": 750, "atm": None},
    ]


def log(con, complaint, actor, action):
    con.execute("INSERT INTO audit(complaint,actor,action,at) VALUES(?,?,?,?)",
                (complaint, actor, action, time.time()))


def present(con, row):
    item = dict(row)
    item["timeline"] = [dict(r) for r in con.execute(
        "SELECT actor, action, at FROM audit WHERE complaint=? ORDER BY id", (row["id"],))]
    return item


def session(authorization: str = Header("")) -> dict:
    sess = sessions.get(authorization)
    if not sess or time.time() > sess["expires"]:
        raise HTTPException(401, "سجل الدخول من جديد")
    return sess


def verified(sess: dict = Depends(session)) -> dict:
    if time.time() > sess["verified_until"]:
        raise HTTPException(403, "لازم تعمل تحقق أمان الأول")
    return sess


def who(x_staff_code: str = Header("")) -> str:
    """بيرجّع دور صاحب الكود: شديدة / متوسطة / ضعيفة / مدير / صيانة."""
    for role, code in CODES.items():
        if secrets.compare_digest(x_staff_code.encode(), code.encode()):
            return role
    raise HTTPException(401, "الكود غلط")


def complaint_for(con, cid: int, role: str):
    """يجيب الشكوى لو الدور ده مسموح له يشوفها."""
    if role == "صيانة":
        raise HTTPException(403, "الصفحة دي لخدمة العملاء")
    row = con.execute("SELECT * FROM complaints WHERE id=?", (cid,)).fetchone()
    if not row:
        raise HTTPException(404, "الشكوى غير موجودة")
    if role != "مدير" and row["level"] != role:
        raise HTTPException(403, "الشكوى دي في طابور فريق تاني")
    return row


def alerts_for(con):
    """إنذارات الأعطال المتكررة: 3 شكاوى «لم أستلم النقدية» أو أكتر على نفس الماكينة."""
    now = time.time()
    out = []
    atms = con.execute("SELECT DISTINCT atm FROM complaints"
                       " WHERE atm IS NOT NULL AND kind='cash_not_received'").fetchall()
    for a in atms:
        atm = a["atm"]
        closed = con.execute("SELECT MAX(updated) AS m FROM maintenance"
                             " WHERE atm=? AND status='تم الإصلاح'", (atm,)).fetchone()["m"] or 0
        rows = con.execute("SELECT created FROM complaints WHERE atm=? AND kind='cash_not_received'"
                           " AND created>? ORDER BY created",
                           (atm, max(now - ALERT_WINDOW, closed))).fetchall()
        if len(rows) < ATM_ALERT_LIMIT:
            continue
        ticket = con.execute("SELECT id, status FROM maintenance WHERE atm=?"
                             " AND status!='تم الإصلاح' ORDER BY id DESC", (atm,)).fetchone()
        out.append({"atm": atm, "count": len(rows),
                    "summary": summarize_alert(atm, [r["created"] for r in rows], now),
                    "ticket": dict(ticket) if ticket else None})
    return out


class Credentials(BaseModel):
    user: str
    password: str


class NewComplaint(BaseModel):
    tx: str
    kind: str
    details: str = Field("", max_length=500)


class Track(BaseModel):
    ref: str


class Decision(BaseModel):
    approve: bool


class Reply(BaseModel):
    reply: str = Field(min_length=3, max_length=500)


class Move(BaseModel):
    level: str
    reason: str = Field(min_length=3, max_length=200)


class TicketIn(BaseModel):
    atm: str = Field(min_length=3, max_length=20)
    note: str = Field("", max_length=300)


class TicketStatus(BaseModel):
    status: str


# ---------- الصفحات ----------
@app.get("/")
def home():
    return FileResponse(BASE / "index.html")


@app.get("/bank")
def bank_page():
    return FileResponse(BASE / "bank.html")


@app.get("/staff")
def staff_page():
    return FileResponse(BASE / "staff.html")


@app.get("/maintenance")
def maintenance_page():
    return FileResponse(BASE / "maintenance.html")


# ---------- الحساب ----------
@app.post("/api/register")
def register(body: Credentials):
    if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", body.user):
        raise HTTPException(400, "الاسم من 3 إلى 20 حرف إنجليزي أو رقم أو _")
    if len(body.password) < 6:
        raise HTTPException(400, "كلمة المرور لازم تكون 6 أحرف على الأقل")
    salt = secrets.token_bytes(16)
    try:
        with db() as con:
            con.execute("INSERT INTO users VALUES(?,?,?)",
                        (body.user, salt.hex(), hash_pw(body.password, salt)))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "الاسم ده مستخدم، اختار اسم تاني")
    return {"ok": True}


@app.post("/api/login")
def login(body: Credentials):
    now = time.time()
    count, locked_until = failures.get(body.user, (0, 0))
    if now < locked_until:
        raise HTTPException(429, "محاولات كتير غلط، استنى دقيقة")
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE name=?", (body.user,)).fetchone()
    ok = bool(row) and secrets.compare_digest(
        hash_pw(body.password, bytes.fromhex(row["salt"])), row["hash"])
    if not ok:
        count += 1
        failures[body.user] = (0, now + 60) if count >= 5 else (count, 0)
        raise HTTPException(401, "الاسم أو كلمة المرور غلط")
    failures.pop(body.user, None)
    token = secrets.token_urlsafe(24)
    sessions[token] = {"user": body.user, "token": token,
                       "expires": now + SESSION_SECONDS, "verified_until": 0}
    return {"token": token}


# ---------- العميل ----------
@app.get("/api/transactions")
def transactions(sess: dict = Depends(session)):
    return txs_for(sess["user"])


@app.post("/api/complaints")
def create(body: NewComplaint, sess: dict = Depends(session)):
    user = sess["user"]
    tx = next((t for t in txs_for(user) if t["id"] == body.tx), None)
    if not tx:
        raise HTTPException(404, "المعاملة غير موجودة")
    details = mask(body.details)
    s = suggest(body.kind, details)
    now = time.time()
    due = now + SLA_HOURS[s["level"]] * 3600
    with db() as con:
        if con.execute("SELECT 1 FROM complaints WHERE tx=?", (tx["id"],)).fetchone():
            raise HTTPException(409, "فيه شكوى مسجلة بالفعل على المعاملة دي")
        cid = con.execute(
            "INSERT INTO complaints(user,tx,kind,details,level,department,reason,due,atm,"
            "status,ref,reply,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (user, tx["id"], body.kind, details, s["level"], s["department"], s["reason"],
             due, tx["atm"], "تم الاستلام", None, "", now)).lastrowid
        log(con, cid, "العميل", "سجل الشكوى")
        log(con, cid, "المساعد",
            f"صنّف الشكوى «{s['level']}» ووجّهها إلى {s['department']} ({s['reason']})")
    return {"ok": True}


@app.get("/api/complaints")
def mine(sess: dict = Depends(session)):
    """ملخص بدون الرقم المرجعي: الرقم بيوصل فقط عبر تطبيق البنك بعد تحقق."""
    with db() as con:
        rows = con.execute("SELECT * FROM complaints WHERE user=? ORDER BY id DESC",
                           (sess["user"],)).fetchall()
    return [{"status": r["status"], "department": r["department"], "created": r["created"],
             "due": r["due"], "ref_issued": r["ref"] is not None} for r in rows]


@app.post("/api/verify/request")
def verify_request(sess: dict = Depends(session)):
    approvals[sess["user"]] = {"status": "pending", "token": sess["token"], "created": time.time()}
    return {"ok": True}


@app.get("/api/verify/status")
def verify_status(sess: dict = Depends(session)):
    now = time.time()
    if now < sess["verified_until"]:
        return {"status": "verified"}
    a = approvals.get(sess["user"])
    if not a or a["token"] != sess["token"] or now - a["created"] > APPROVAL_SECONDS:
        return {"status": "none"}
    if a["status"] == "approved":
        sess["verified_until"] = now + VERIFY_SECONDS
        approvals.pop(sess["user"], None)
        return {"status": "verified"}
    if a["status"] == "denied":
        approvals.pop(sess["user"], None)
        return {"status": "denied"}
    return {"status": "pending"}


@app.post("/api/track")
def track(body: Track, sess: dict = Depends(verified)):
    with db() as con:
        row = con.execute("SELECT * FROM complaints WHERE ref=? AND user=?",
                          (body.ref.strip().upper(), sess["user"])).fetchone()
        if not row:
            raise HTTPException(404, "الرقم المرجعي غير صحيح")
        log(con, row["id"], "العميل", "فتح الشكوى بعد تحقق أمان")
        return present(con, row)


@app.post("/api/complaints/{cid}/object")
def object_reply(cid: int, sess: dict = Depends(verified)):
    with db() as con:
        changed = con.execute(
            "UPDATE complaints SET status='معترض عليها' WHERE id=? AND user=? AND status='تم الرد'",
            (cid, sess["user"])).rowcount
        if not changed:
            raise HTTPException(409, "لا يمكن الاعتراض على هذه الشكوى")
        log(con, cid, "العميل", "اعترض على الرد بعد تحقق أمان")
    return {"ok": True}


# ---------- تطبيق البنك (محاكاة) ----------
@app.post("/api/bank/fingerprint")
def fingerprint(sess: dict = Depends(session)):
    """محاكاة للبصمة. في تطبيق حقيقي بتتم على الجهاز نفسه ولا تصل للسيرفر."""
    sess["verified_until"] = time.time() + VERIFY_SECONDS
    return {"ok": True}


@app.get("/api/bank/inbox")
def inbox(sess: dict = Depends(verified)):
    user = sess["user"]
    with db() as con:
        rows = con.execute("SELECT ref, status, department FROM complaints"
                           " WHERE user=? AND ref IS NOT NULL ORDER BY id DESC", (user,)).fetchall()
    a = approvals.get(user)
    pending = bool(a and a["status"] == "pending" and time.time() - a["created"] <= APPROVAL_SECONDS)
    return {"refs": [dict(r) for r in rows], "pending": pending}


@app.post("/api/bank/approve")
def approve(body: Decision, sess: dict = Depends(verified)):
    a = approvals.get(sess["user"])
    if not a or a["status"] != "pending" or time.time() - a["created"] > APPROVAL_SECONDS:
        raise HTTPException(409, "مفيش طلب تحقق جاري")
    a["status"] = "approved" if body.approve else "denied"
    return {"ok": True}


# ---------- خدمة العملاء (طابور لكل مستوى) ----------
@app.get("/api/staff/complaints")
def queue(role: str = Depends(who)):
    if role == "صيانة":
        raise HTTPException(403, "الصفحة دي لخدمة العملاء")
    order = "ORDER BY (status='تم الرد'), due"
    with db() as con:
        if role == "مدير":
            rows = con.execute(f"SELECT * FROM complaints {order}").fetchall()
        else:
            rows = con.execute(f"SELECT * FROM complaints WHERE level=? {order}", (role,)).fetchall()
        alerts = alerts_for(con) if role in ("متوسطة", "مدير") else []
        return {"role": role, "complaints": [present(con, r) for r in rows], "alerts": alerts}


@app.post("/api/staff/complaints/{cid}/ref")
def issue_ref(cid: int, role: str = Depends(who)):
    with db() as con:
        row = complaint_for(con, cid, role)
        if row["ref"]:
            raise HTTPException(409, "الرقم المرجعي صدر بالفعل")
        for _ in range(10):
            ref = f"WSL-{secrets.randbelow(10**6):06d}"
            try:
                con.execute("UPDATE complaints SET ref=?, status='قيد المراجعة' WHERE id=?", (ref, cid))
                break
            except sqlite3.IntegrityError:
                continue
        log(con, cid, "الموظف", "أصدر الرقم المرجعي وأرسله لتطبيق البنك")
    return {"ok": True}


@app.post("/api/staff/complaints/{cid}/reply")
def answer(cid: int, body: Reply, role: str = Depends(who)):
    with db() as con:
        complaint_for(con, cid, role)
        con.execute("UPDATE complaints SET reply=?, status='تم الرد' WHERE id=?",
                    (mask(body.reply), cid))
        log(con, cid, "الموظف", "أرسل ردا للعميل")
    return {"ok": True}


@app.post("/api/staff/complaints/{cid}/move")
def move(cid: int, body: Move, role: str = Depends(who)):
    """لو المساعد غلط في التصنيف، الموظف ينقل الشكوى لطابور تاني مع سبب."""
    if body.level not in LEVELS:
        raise HTTPException(400, "مستوى غير معروف")
    with db() as con:
        row = complaint_for(con, cid, role)
        if row["level"] == body.level:
            raise HTTPException(409, "الشكوى في نفس الطابور بالفعل")
        con.execute("UPDATE complaints SET level=?, department=?, due=? WHERE id=?",
                    (body.level, department_for(row["kind"], body.level),
                     row["created"] + SLA_HOURS[body.level] * 3600, cid))
        log(con, cid, "الموظف",
            f"نقل الشكوى من «{row['level']}» إلى «{body.level}»: {mask(body.reason)}")
    return {"ok": True}


# ---------- الصيانة ----------
@app.post("/api/staff/maintenance")
def open_ticket(body: TicketIn, role: str = Depends(who)):
    """تحويل إنذار ماكينة لتذكرة صيانة."""
    if role not in ("متوسطة", "مدير"):
        raise HTTPException(403, "التحويل للصيانة من فريق المتوسطة أو المدير")
    now = time.time()
    with db() as con:
        alert = next((a for a in alerts_for(con) if a["atm"] == body.atm), None)
        if not alert:
            raise HTTPException(409, "مفيش إنذار نشط على الماكينة دي")
        if alert["ticket"]:
            raise HTTPException(409, "فيه تذكرة صيانة مفتوحة على الماكينة دي")
        note = mask(body.note) or alert["summary"]
        con.execute("INSERT INTO maintenance(atm,status,note,linked,created,updated)"
                    " VALUES(?,?,?,?,?,?)", (body.atm, "مفتوحة", note, alert["count"], now, now))
        for r in con.execute("SELECT id FROM complaints WHERE atm=? AND kind='cash_not_received'"
                             " AND created>? AND status!='تم الرد'", (body.atm, now - ALERT_WINDOW)):
            log(con, r["id"], "الموظف", f"حوّل عطل الماكينة {body.atm} للصيانة")
    return {"ok": True}


@app.get("/api/maint/tickets")
def tickets(role: str = Depends(who)):
    if role not in ("صيانة", "مدير"):
        raise HTTPException(403, "الصفحة دي للصيانة")
    with db() as con:
        rows = con.execute("SELECT * FROM maintenance ORDER BY (status='تم الإصلاح'), id DESC").fetchall()
    return {"role": role, "tickets": [dict(r) for r in rows]}


@app.post("/api/maint/tickets/{tid}/status")
def ticket_status(tid: int, body: TicketStatus, role: str = Depends(who)):
    if role not in ("صيانة", "مدير"):
        raise HTTPException(403, "الصفحة دي للصيانة")
    if body.status not in ("في الطريق", "تم الإصلاح"):
        raise HTTPException(400, "حالة غير معروفة")
    now = time.time()
    with db() as con:
        t = con.execute("SELECT * FROM maintenance WHERE id=?", (tid,)).fetchone()
        if not t:
            raise HTTPException(404, "التذكرة غير موجودة")
        if t["status"] == "تم الإصلاح":
            raise HTTPException(409, "التذكرة مقفولة بالفعل")
        con.execute("UPDATE maintenance SET status=?, updated=? WHERE id=?", (body.status, now, tid))
        if body.status == "تم الإصلاح":
            for r in con.execute("SELECT id FROM complaints WHERE atm=? AND kind='cash_not_received'"
                                 " AND created>=? AND status!='تم الرد'",
                                 (t["atm"], t["created"] - ALERT_WINDOW)):
                log(con, r["id"], "الصيانة", f"تم إصلاح الماكينة {t['atm']}")
    return {"ok": True}
