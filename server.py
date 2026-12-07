import os
import secrets
import base64
import psycopg
from psycopg.rows import dict_row
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, request, jsonify, send_from_directory, g
from flask_cors import CORS
from werkzeug.security import check_password_hash, generate_password_hash

# --- Для проверки Google reCAPTCHA ---
import json
import urllib.request
import urllib.parse

# --- Настройки ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.environ.get("DATABASE_URL")

# Секретный ключ Google reCAPTCHA (v2)
RECAPTCHA_SECRET_KEY = os.environ.get(
    "RECAPTCHA_SECRET_KEY",
    "6LdrF_8tAAAAABmVfFkDvzTCopJMjf9NJeAPHGOn"
)

app = Flask(__name__, static_folder=None)
CORS(app, supports_credentials=True)

app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50 MB

SESSION_TTL_HOURS = 24 * 7

# ---------- БД ----------
def get_db():
    conn = psycopg.connect(DATABASE_URL, autocommit=True)
    return conn

def now_iso():
    kyiv_tz = timezone(timedelta(hours=3))
    return datetime.now(kyiv_tz).isoformat()

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY, username VARCHAR(255) UNIQUE NOT NULL,
        email VARCHAR(255), password_hash VARCHAR(255) NOT NULL, role VARCHAR(50) NOT NULL DEFAULT 'admin',
        lang VARCHAR(10) NOT NULL DEFAULT 'uk', active INTEGER NOT NULL DEFAULT 1,
        locked INTEGER NOT NULL DEFAULT 0, created_at VARCHAR(255) NOT NULL,
        last_seen VARCHAR(255)
    )""")
    c.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS last_seen VARCHAR(255)")

    c.execute("""CREATE TABLE IF NOT EXISTS clients (
        id SERIAL PRIMARY KEY, order_number VARCHAR(255) UNIQUE NOT NULL,
        full_name VARCHAR(255) NOT NULL, phone VARCHAR(50) NOT NULL, telegram VARCHAR(255), viber VARCHAR(50),
        preferred_messenger VARCHAR(50) DEFAULT 'phone', city VARCHAR(100), district VARCHAR(100), address TEXT,
        tech_type VARCHAR(100), tech_model VARCHAR(255), problem TEXT, company VARCHAR(255), edrpou VARCHAR(50), notes TEXT,
        source VARCHAR(50) NOT NULL, status VARCHAR(50) DEFAULT 'active', created_by VARCHAR(100),
        created_at VARCHAR(255) NOT NULL, updated_at VARCHAR(255) NOT NULL
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS photos (
        id SERIAL PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        data TEXT NOT NULL, created_at VARCHAR(255) NOT NULL
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS interactions (
        id SERIAL PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        channel VARCHAR(50), subject VARCHAR(255), body TEXT, user_name VARCHAR(100), created_at VARCHAR(255) NOT NULL
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS audit (
        id SERIAL PRIMARY KEY, action VARCHAR(50) NOT NULL, entity VARCHAR(255),
        details TEXT, user_name VARCHAR(100), ip VARCHAR(50), created_at VARCHAR(255) NOT NULL
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS order_counters (
        prefix VARCHAR(10) PRIMARY KEY, counter INTEGER NOT NULL DEFAULT 0
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS finance (
        id INTEGER PRIMARY KEY DEFAULT 1,
        investment REAL DEFAULT 0,
        current_amount REAL DEFAULT 0,
        updated_at VARCHAR(255)
    )""")
    c.execute("SELECT id FROM finance WHERE id=1")
    if not c.fetchone():
        c.execute("INSERT INTO finance (id, investment, current_amount, updated_at) VALUES (1, 0, 0, %s)", (now_iso(),))

    # --- ТАБЛИЦА СЕССИЙ (persistent) ---
    c.execute("""CREATE TABLE IF NOT EXISTS sessions (
        token VARCHAR(128) PRIMARY KEY,
        user_id INTEGER NOT NULL,
        username VARCHAR(255) NOT NULL,
        role VARCHAR(50) NOT NULL,
        lang VARCHAR(10) NOT NULL DEFAULT 'uk',
        login_at VARCHAR(255) NOT NULL,
        last_ping VARCHAR(255) NOT NULL,
        expires VARCHAR(255) NOT NULL
    )""")

    c.execute("SELECT id FROM users WHERE role='root'")
    if not c.fetchone():
        c.execute("""INSERT INTO users (username,email,password_hash,role,lang,active,locked,created_at)
                     VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                  ('root', 'root@qerner.local', generate_password_hash('qerner123'),
                   'root', 'uk', 1, 1, now_iso()))
    conn.close()

init_db()

# ---------- Утилиты ----------
def json_error(msg, code=400):
    return jsonify({"ok": False, "error": msg}), code

def parse_iso(s):
    try:
        return datetime.fromisoformat(s)
    except Exception:
        return datetime.min

def cleanup_expired_sessions():
    try:
        conn = get_db()
        c = conn.cursor()
        c.execute("DELETE FROM sessions WHERE expires < %s", (now_iso(),))
        conn.close()
    except Exception as e:
        print("cleanup_expired_sessions error:", e)

def current_session():
    tok = request.headers.get("X-Session-Token")
    if not tok:
        return None
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM sessions WHERE token=%s", (tok,))
    s = c.fetchone()
    if not s:
        conn.close()
        return None
    if parse_iso(s["expires"]) < datetime.now(timezone.utc):
        c.execute("DELETE FROM sessions WHERE token=%s", (tok,))
        conn.close()
        return None
    conn.close()
    return s

def require_auth(f):
    @wraps(f)
    def wrapper(*a, **kw):
        sess = current_session()
        if not sess:
            return json_error("Unauthorized", 401)
        g.user = sess
        return f(*a, **kw)
    return wrapper

def update_last_seen(username):
    try:
        conn = get_db()
        c = conn.cursor()
        c.execute("UPDATE users SET last_seen=%s WHERE username=%s", (now_iso(), username))
        conn.close()
    except Exception as e:
        print("update_last_seen error:", e)

def get_real_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr or "unknown"

def log_action(action, entity="", details="", user="system"):
    try:
        conn = get_db()
        c = conn.cursor()
        c.execute("INSERT INTO audit (action,entity,details,user_name,ip,created_at) VALUES (%s,%s,%s,%s,%s,%s)",
                  (action, entity, details, user, get_real_ip(), now_iso()))
        conn.close()
    except Exception as e:
        print("log_action error:", e)

def next_order_number(prefix):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT counter FROM order_counters WHERE prefix=%s", (prefix,))
    row = c.fetchone()
    if row:
        v = row[0] + 1
        c.execute("UPDATE order_counters SET counter=%s WHERE prefix=%s", (v, prefix))
    else:
        v = 1
        c.execute("INSERT INTO order_counters (prefix, counter) VALUES (%s,%s)", (prefix, v))
    conn.close()
    return f"{prefix}-{v:06d}"

def prefix_for_source(s):
    return {"walkin": "X", "site": "D", "ad": "S", "repeat": "X1"}.get(s, "X")

def save_photo_binary(c, client_id, base64_str):
    try:
        if ',' in base64_str:
            base64_str = base64_str.split(',')[1]
        c.execute("INSERT INTO photos (client_id, data, created_at) VALUES (%s,%s,%s)",
                  (client_id, base64_str, now_iso()))
        return True
    except Exception as e:
        print(f"ОШИБКА СОХРАНЕНИЯ ФОТО: {e}")
        return False

def get_photo_base64(photo_data):
    try:
        if photo_data is None:
            return ""
        if isinstance(photo_data, memoryview):
            return base64.b64encode(photo_data.tobytes()).decode('utf-8')
        if isinstance(photo_data, bytes):
            return base64.b64encode(photo_data).decode('utf-8')
        return str(photo_data)
    except Exception as e:
        print(f"ОШИБКА ЧТЕНИЯ ФОТО: {e}")
        return ""

# ---------- Статика ----------
@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "admin.html")

# ---------- AUTH ----------
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    u = (data.get("username") or "").strip()
    p = data.get("password") or ""
    if not u or not p:
        return json_error("Заповніть поля")
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM users WHERE username=%s", (u,))
    user = c.fetchone()

    if not user or not user["active"] or not check_password_hash(user["password_hash"], p):
        log_action("login_fail", "user", u, u)
        conn.close()
        return json_error("Невірний логін або пароль", 401)

    tok = secrets.token_hex(32)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=SESSION_TTL_HOURS)
    c.execute("""INSERT INTO sessions (token,user_id,username,role,lang,login_at,last_ping,expires)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
              (tok, user["id"], user["username"], user["role"], user["lang"],
               now.isoformat(), now.isoformat(), expires.isoformat()))
    c.execute("UPDATE users SET last_seen=%s WHERE id=%s", (now_iso(), user["id"]))
    log_action("login", "user", u, u)
    conn.close()
    return jsonify({"ok": True, "token": tok, "user": {
        "username": user["username"], "email": user["email"],
        "role": user["role"], "lang": user["lang"]
    }})

@app.route("/api/logout", methods=["POST"])
@require_auth
def logout():
    tok = request.headers.get("X-Session-Token")
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM sessions WHERE token=%s", (tok,))
    conn.close()
    log_action("logout", "user", g.user["username"], g.user["username"])
    update_last_seen(g.user["username"])
    return jsonify({"ok": True})

@app.route("/api/ping", methods=["POST"])
@require_auth
def ping():
    tok = request.headers.get("X-Session-Token")
    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE sessions SET last_ping=%s WHERE token=%s",
              (datetime.now(timezone.utc).isoformat(), tok))
    conn.close()
    update_last_seen(g.user["username"])
    return jsonify({"ok": True})

@app.route("/api/me", methods=["GET"])
@require_auth
def me():
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM users WHERE id=%s", (g.user["user_id"],))
    u = c.fetchone()
    conn.close()
    if not u:
        return json_error("Не знайдено", 404)
    return jsonify({"username": u["username"], "email": u["email"],
                    "role": u["role"], "lang": u["lang"]})

@app.route("/api/me/password", methods=["POST"])
@require_auth
def change_password():
    d = request.get_json() or {}
    if len(d.get("new", "")) < 8:
        return json_error("Мін. 8 символів")
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM users WHERE id=%s", (g.user["user_id"],))
    u = c.fetchone()
    if not check_password_hash(u["password_hash"], d.get("current", "")):
        conn.close()
        return json_error("Поточний пароль невірний")
    c.execute("UPDATE users SET password_hash=%s WHERE id=%s",
              (generate_password_hash(d["new"]), u["id"]))
    conn.close()
    log_action("password_change", "user", u["username"], g.user["username"])
    return jsonify({"ok": True})

@app.route("/api/me/username", methods=["POST"])
@require_auth
def change_username():
    d = request.get_json() or {}
    old_u = (d.get("old_username") or "").strip()
    new_u = (d.get("new_username") or "").strip()
    new_u_confirm = (d.get("new_username_confirm") or "").strip()
    password = d.get("password") or ""
    recaptcha_token = d.get("recaptcha_token") or ""

    # ReCAPTCHA опциональна: проверяем только если токен реально передан и не 'bypass'
    if recaptcha_token and recaptcha_token != "bypass":
        req_data = urllib.parse.urlencode({
            'secret': RECAPTCHA_SECRET_KEY,
            'response': recaptcha_token
        }).encode('utf-8')
        req = urllib.request.Request("https://www.google.com/recaptcha/api/siteverify", data=req_data)
        try:
            with urllib.request.urlopen(req) as response:
                result = json.loads(response.read().decode('utf-8'))
                if not result.get("success"):
                    return json_error("Помилка капчі Google. Оновіть сторінку і спробуйте ще раз.")
        except Exception as e:
            print(f"Помилка перевірки капчі: {e}")
            return json_error("Помилка з'єднання з сервером капчі")

    if not new_u:
        return json_error("Введіть новий логін")
    if new_u != new_u_confirm:
        return json_error("Нові логіни не співпадають")
    if old_u != g.user["username"]:
        return json_error("Невірний поточний логін")
    if old_u == new_u:
        return json_error("Новий логін співпадає зі старим")

    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT password_hash FROM users WHERE id=%s", (g.user["user_id"],))
    user = c.fetchone()
    if not check_password_hash(user["password_hash"], password):
        conn.close()
        return json_error("Невірний пароль")

    c.execute("SELECT id FROM users WHERE username=%s", (new_u,))
    if c.fetchone():
        conn.close()
        return json_error("Цей логін вже зайнятий")

    c.execute("UPDATE users SET username=%s WHERE id=%s", (new_u, g.user["user_id"]))
    c.execute("UPDATE sessions SET username=%s WHERE user_id=%s", (new_u, g.user["user_id"]))
    conn.close()
    log_action("username_change", "user", f"{old_u} -> {new_u}", g.user["username"])
    return jsonify({"ok": True, "new_username": new_u})

@app.route("/api/me/lang", methods=["POST"])
@require_auth
def set_lang():
    d = request.get_json() or {}
    lang = d.get("lang", "uk")
    if lang not in ("uk", "ru", "en"):
        return json_error("Невірна мова")
    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE users SET lang=%s WHERE id=%s", (lang, g.user["user_id"]))
    c.execute("UPDATE sessions SET lang=%s WHERE user_id=%s", (lang, g.user["user_id"]))
    conn.close()
    g.user["lang"] = lang
    log_action("lang_change", "user", lang, g.user["username"])
    return jsonify({"ok": True, "lang": lang})

# ---------- CLIENTS ----------
CLIENT_FIELDS = ["full_name", "phone", "telegram", "viber", "preferred_messenger",
                 "city", "district", "address", "tech_type", "tech_model", "problem",
                 "company", "edrpou", "notes", "source", "status"]

@app.route("/api/clients", methods=["GET"])
@require_auth
def list_clients():
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM clients ORDER BY updated_at DESC")
    rows = c.fetchall()
    out = []
    for r in rows:
        c.execute("SELECT data FROM photos WHERE client_id=%s ORDER BY id", (r["id"],))
        photos = []
        for p in c.fetchall():
            b64 = get_photo_base64(p["data"])
            if b64:
                if not b64.startswith("data:image"):
                    photos.append("data:image/jpeg;base64," + b64)
                else:
                    photos.append(b64)
        d = dict(r)
        d["photos"] = photos
        out.append(d)
    conn.close()
    return jsonify(out)

@app.route("/api/clients", methods=["POST"])
@require_auth
def create_client():
    d = request.get_json() or {}
    if not d.get("full_name") or not d.get("phone"):
        return json_error("ПІБ та телефон обов'язкові")
    if not d.get("source"):
        return json_error("Оберіть джерело")
    if not d.get("tech_type"):
        return json_error("Оберіть техніку")

    conn = get_db()
    c = conn.cursor(row_factory=dict_row)

    c.execute("SELECT id, order_number FROM clients WHERE full_name=%s AND phone=%s",
              (d["full_name"], d["phone"]))
    existing = c.fetchone()

    if existing:
        cid = existing["id"]
        order = existing["order_number"]
        updates, values = [], []
        for f in CLIENT_FIELDS:
            if f in d:
                updates.append(f"{f}=%s")
                values.append(d[f])
        if updates:
            updates.append("updated_at=%s")
            values.append(now_iso())
            values.append(cid)
            c.execute(f"UPDATE clients SET {', '.join(updates)} WHERE id=%s", values)
    else:
        order = next_order_number(prefix_for_source(d["source"]))
        now = now_iso()
        c.execute("""INSERT INTO clients
            (order_number, full_name, phone, telegram, viber, preferred_messenger, city, district, address,
             tech_type, tech_model, problem, company, edrpou, notes, source, status, created_by, created_at, updated_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
            (order, d.get("full_name", ""), d.get("phone", ""), d.get("telegram", ""), d.get("viber", ""),
             d.get("preferred_messenger", "phone"), d.get("city", ""), d.get("district", ""), d.get("address", ""),
             d.get("tech_type", ""), d.get("tech_model", ""), d.get("problem", ""), d.get("company", ""),
             d.get("edrpou", ""), d.get("notes", ""), d.get("source", ""), d.get("status", "active"),
             g.user["username"], now, now))
        cid = c.fetchone()["id"]

    if "photos" in d:
        c.execute("DELETE FROM photos WHERE client_id=%s", (cid,))
        for photo in d["photos"]:
            if not save_photo_binary(c, cid, photo):
                conn.close()
                return json_error("Не вдалося зберегти фото. Спробуйте менше зображення.")

    conn.close()
    log_action("client_create", order, f"{d.get('full_name')}", g.user["username"])
    return jsonify({"ok": True, "id": cid, "order_number": order})

@app.route("/api/clients/<int:cid>", methods=["PUT"])
@require_auth
def update_client(cid):
    d = request.get_json() or {}
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM clients WHERE id=%s", (cid,))
    row = c.fetchone()
    if not row:
        conn.close()
        return json_error("Не знайдено", 404)

    updates, values = [], []
    for f in CLIENT_FIELDS:
        if f in d:
            updates.append(f"{f}=%s")
            values.append(d[f])
    if updates:
        updates.append("updated_at=%s")
        values.append(now_iso())
        values.append(cid)
        c.execute(f"UPDATE clients SET {', '.join(updates)} WHERE id=%s", values)

    if "photos" in d:
        c.execute("DELETE FROM photos WHERE client_id=%s", (cid,))
        for photo in d["photos"]:
            if not save_photo_binary(c, cid, photo):
                conn.close()
                return json_error("Не вдалося зберегти фото. Спробуйте менше зображення.")

    conn.close()
    log_action("client_update", row["order_number"], f"{d.get('full_name')}", g.user["username"])
    return jsonify({"ok": True})

@app.route("/api/clients/<int:cid>", methods=["DELETE"])
@require_auth
def delete_client(cid):
    if g.user["role"] != "root":
        return json_error("Тільки root", 403)
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT order_number, full_name FROM clients WHERE id=%s", (cid,))
    row = c.fetchone()
    if not row:
        conn.close()
        return json_error("Не знайдено", 404)
    c.execute("DELETE FROM clients WHERE id=%s", (cid,))
    conn.close()
    log_action("client_delete", row["order_number"], row["full_name"], g.user["username"])
    return jsonify({"ok": True})

@app.route("/api/clients/<int:cid>/interactions", methods=["GET"])
@require_auth
def list_interactions(cid):
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM interactions WHERE client_id=%s ORDER BY created_at DESC", (cid,))
    rows = c.fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/clients/<int:cid>/interactions", methods=["POST"])
@require_auth
def add_interaction(cid):
    d = request.get_json() or {}
    if not d.get("subject") and not d.get("body"):
        return json_error("Заповніть")
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT order_number FROM clients WHERE id=%s", (cid,))
    row = c.fetchone()
    c.execute("""INSERT INTO interactions (client_id,channel,subject,body,user_name,created_at)
                 VALUES (%s,%s,%s,%s,%s,%s)""",
              (cid, d.get("channel", "note"), d.get("subject", ""), d.get("body", ""),
               g.user["username"], now_iso()))
    conn.close()
    log_action("interaction_add", row["order_number"] if row else "", d.get("channel", ""), g.user["username"])
    return jsonify({"ok": True})

# ---------- BACKUP ----------
@app.route("/api/backup", methods=["GET"])
@require_auth
def get_backup():
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)

    c.execute("SELECT * FROM clients ORDER BY id")
    clients = []
    for r in c.fetchall():
        c.execute("SELECT data FROM photos WHERE client_id=%s ORDER BY id", (r["id"],))
        photos = []
        for p in c.fetchall():
            b64 = get_photo_base64(p["data"])
            if b64:
                if not b64.startswith("data:image"):
                    photos.append("data:image/jpeg;base64," + b64)
                else:
                    photos.append(b64)
        d = dict(r)
        d["photos"] = photos
        clients.append(d)

    c.execute("""SELECT i.*, c.order_number FROM interactions i
                 LEFT JOIN clients c ON i.client_id = c.id ORDER BY i.id""")
    interactions = [dict(r) for r in c.fetchall()]

    c.execute("SELECT * FROM audit ORDER BY id")
    audit = [dict(r) for r in c.fetchall()]

    c.execute("SELECT * FROM finance WHERE id=1")
    finance_row = c.fetchone()
    finance = dict(finance_row) if finance_row else {"investment": 0, "current_amount": 0}

    conn.close()
    return jsonify({
        "clients": clients,
        "interactions": interactions,
        "audit": audit,
        "finance": finance
    })

@app.route("/api/backup", methods=["POST"])
@require_auth
def restore_backup():
    data = request.get_json() or {}
    if not isinstance(data, dict) or "clients" not in data:
        return json_error("Невірний формат файлу")

    conn = get_db()
    c = conn.cursor()

    imported = 0
    updated = 0
    has_changes = False

    for item in data.get("clients", []):
        try:
            order = item.get("order_number")
            if not order:
                continue

            c.execute("SELECT id FROM clients WHERE order_number=%s", (order,))
            existing = c.fetchone()

            if existing:
                cid = existing[0]
                updates, values = [], []
                for f in CLIENT_FIELDS:
                    if f in item:
                        updates.append(f"{f}=%s")
                        values.append(item[f])
                if updates:
                    updates.append("updated_at=%s")
                    values.append(now_iso())
                    values.append(cid)
                    c.execute(f"UPDATE clients SET {', '.join(updates)} WHERE id=%s", values)
                    updated += 1
            else:
                c.execute("""INSERT INTO clients
                    (order_number, full_name, phone, telegram, viber, preferred_messenger, city, district, address,
                     tech_type, tech_model, problem, company, edrpou, notes, source, status, created_by, created_at, updated_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                    (order, item.get("full_name", ""), item.get("phone", ""), item.get("telegram", ""),
                     item.get("viber", ""), item.get("preferred_messenger", "phone"), item.get("city", ""),
                     item.get("district", ""), item.get("address", ""), item.get("tech_type", ""),
                     item.get("tech_model", ""), item.get("problem", ""), item.get("company", ""),
                     item.get("edrpou", ""), item.get("notes", ""), item.get("source", ""),
                     item.get("status", "active"), item.get("created_by", g.user["username"]),
                     item.get("created_at", now_iso()), now_iso()))
                cid = c.fetchone()[0]
                imported += 1
                has_changes = True

            c.execute("DELETE FROM photos WHERE client_id=%s", (cid,))
            for photo in item.get("photos", []):
                if not photo:
                    continue
                if isinstance(photo, str):
                    if ',' in photo:
                        photo = photo.split(',')[1]
                    photo = photo.strip()
                    c.execute("INSERT INTO photos (client_id, data, created_at) VALUES (%s,%s,%s)",
                              (cid, photo, now_iso()))
                elif isinstance(photo, bytes):
                    b64_str = base64.b64encode(photo).decode('utf-8')
                    c.execute("INSERT INTO photos (client_id, data, created_at) VALUES (%s,%s,%s)",
                              (cid, b64_str, now_iso()))
        except Exception as e:
            print(f"Ошибка импорта клиента {item.get('order_number', 'unknown')}: {e}")
            continue

    if "interactions" in data:
        c.execute("SELECT COUNT(*) FROM interactions")
        db_int_count = c.fetchone()[0]
        if len(data["interactions"]) != db_int_count:
            has_changes = True
        c.execute("DELETE FROM interactions")
        for it in data["interactions"]:
            try:
                order_num = it.get("order_number")
                cid = None
                if order_num:
                    c.execute("SELECT id FROM clients WHERE order_number=%s", (order_num,))
                    row = c.fetchone()
                    if row:
                        cid = row[0]
                if cid:
                    c.execute("""INSERT INTO interactions (client_id, channel, subject, body, user_name, created_at)
                                 VALUES (%s,%s,%s,%s,%s,%s)""",
                              (cid, it.get("channel"), it.get("subject"), it.get("body"),
                               it.get("user_name"), it.get("created_at")))
            except Exception as e:
                print(f"Ошибка импорта истории: {e}")
                continue

    if "audit" in data:
        c.execute("SELECT COUNT(*) FROM audit")
        db_audit_count = c.fetchone()[0]
        if len(data["audit"]) != db_audit_count:
            has_changes = True
        c.execute("DELETE FROM audit")
        for l in data["audit"]:
            try:
                c.execute("""INSERT INTO audit (action, entity, details, user_name, ip, created_at)
                             VALUES (%s,%s,%s,%s,%s,%s)""",
                          (l.get("action"), l.get("entity"), l.get("details"),
                           l.get("user_name"), l.get("ip"), l.get("created_at")))
            except Exception as e:
                print(f"Ошибка импорта журнала: {e}")
                continue

    if "finance" in data:
        fin = data["finance"]
        if fin and isinstance(fin, dict):
            inv = float(fin.get("investment", 0))
            cur = float(fin.get("current_amount", 0))
            c.execute("UPDATE finance SET investment=%s, current_amount=%s, updated_at=%s WHERE id=1",
                      (inv, cur, now_iso()))
            has_changes = True

    conn.close()
    log_action("db_restore", "system", f"Імпортовано: {imported}, Оновлено: {updated}", g.user["username"])

    if not has_changes:
        return jsonify({"ok": True, "imported": 0, "updated": 0,
                        "msg": "База вже актуальна. Всі дані на місці."})
    return jsonify({"ok": True, "imported": imported, "updated": updated,
                    "msg": "Резервна копія успішно відновлена!"})

# ---------- FINANCE ----------
@app.route("/api/finance", methods=["GET"])
@require_auth
def get_finance():
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM finance WHERE id=1")
    row = c.fetchone()
    conn.close()
    if not row:
        return jsonify({"investment": 0, "current_amount": 0})
    return jsonify(dict(row))

@app.route("/api/finance", methods=["POST"])
@require_auth
def update_finance():
    if g.user["role"] != "root":
        return json_error("Тільки root може змінювати фінанси", 403)
    d = request.get_json() or {}
    inv = float(d.get("investment", 0))
    cur = float(d.get("current_amount", 0))
    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE finance SET investment=%s, current_amount=%s, updated_at=%s WHERE id=1",
              (inv, cur, now_iso()))
    conn.close()
    log_action("finance_update", "finance", f"Inv: {inv}, Cur: {cur}", g.user["username"])
    return jsonify({"ok": True})

# ---------- USERS ----------
@app.route("/api/users", methods=["GET"])
@require_auth
def list_users():
    if g.user["role"] != "root":
        return json_error("Тільки root", 403)
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT id,username,email,role,lang,active,locked,created_at,last_seen FROM users ORDER BY id")
    rows = c.fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/users/status", methods=["GET"])
@require_auth
def users_status():
    if g.user["role"] != "root":
        return json_error("Тільки root", 403)

    now = datetime.now(timezone.utc)
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT username, login_at, last_ping, expires FROM sessions")
    rows = c.fetchall()
    conn.close()

    online = {}
    for s in rows:
        if parse_iso(s["expires"]) <= now:
            continue
        if (now - parse_iso(s["last_ping"])).total_seconds() < 60:
            u = s["username"]
            la = parse_iso(s["login_at"])
            if u not in online or la > online[u]:
                online[u] = la

    out = {}
    for u, dt in online.items():
        out[u] = {"online": True, "time_online": int((now - dt).total_seconds() / 60)}
    return jsonify(out)

@app.route("/api/users", methods=["POST"])
@require_auth
def create_user():
    if g.user["role"] != "root":
        return json_error("Тільки root", 403)
    d = request.get_json() or {}
    u = (d.get("username") or "").strip()
    p = d.get("password") or ""
    if not u or not p:
        return json_error("Логін і пароль")
    if len(p) < 6:
        return json_error("Пароль мін. 6")
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT id FROM users WHERE username=%s", (u,))
    if c.fetchone():
        conn.close()
        return json_error("Логін існує")
    c.execute("""INSERT INTO users (username,email,password_hash,role,lang,active,locked,created_at)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
              (u, d.get("email", ""), generate_password_hash(p), "admin", "uk", 1, 0, now_iso()))
    conn.close()
    log_action("user_create", u, "admin", g.user["username"])
    return jsonify({"ok": True})

@app.route("/api/users/<int:uid>", methods=["DELETE"])
@require_auth
def delete_user(uid):
    if g.user["role"] != "root":
        return json_error("Тільки root", 403)
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT username, role FROM users WHERE id=%s", (uid,))
    row = c.fetchone()
    if not row:
        conn.close()
        return json_error("Не знайдено", 404)
    if uid == g.user["user_id"]:
        conn.close()
        return json_error("Ви не можете видалити свій власний акаунт")
    c.execute("DELETE FROM sessions WHERE user_id=%s", (uid,))
    c.execute("DELETE FROM users WHERE id=%s", (uid,))
    conn.close()
    log_action("user_delete", row["username"], "", g.user["username"])
    return jsonify({"ok": True})

# ---------- AUDIT ----------
@app.route("/api/audit", methods=["GET"])
@require_auth
def list_audit():
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM audit ORDER BY created_at DESC LIMIT 500")
    rows = c.fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/audit/clear", methods=["POST"])
def clear_audit_secure():
    data = request.get_json() or {}
    u = (data.get("username") or "").strip()
    p = data.get("password") or ""
    if not u or not p:
        return json_error("Введіть логін та пароль")
    conn = get_db()
    c = conn.cursor(row_factory=dict_row)
    c.execute("SELECT * FROM users WHERE username=%s", (u,))
    user = c.fetchone()
    if not user or not check_password_hash(user["password_hash"], p):
        conn.close()
        return json_error("Невірний логін або пароль", 401)
    if user["role"] != "root":
        conn.close()
        return json_error("Недостатньо прав для очищення", 403)
    c.execute("DELETE FROM audit")
    conn.close()
    log_action("audit_clear", "system", "Журнал очищено", u)
    return jsonify({"ok": True})

# ---------- HEALTH ----------
@app.route("/api/health")
def health():
    return jsonify({"ok": True, "time": now_iso()})

# ---------- Периодическая очистка сессий ----------
@app.before_request
def _maybe_cleanup():
    # Чистим просроченные сессии не на каждом запросе, а случайно (~1 из 50)
    if secrets.randbelow(50) == 0:
        cleanup_expired_sessions()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
