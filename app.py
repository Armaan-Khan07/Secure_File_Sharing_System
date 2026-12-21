"""SecureShare - Secure File Sharing System (Flask)
Network Security project.

Security features:
 1. Password hashing (scrypt via Werkzeug) + account lockout
 2. CSRF protection on every POST (Flask-WTF)
 3. Rate limiting against brute force (Flask-Limiter)
 4. AES-256-GCM encryption of files at rest (confidentiality + integrity)
 5. SHA-256 integrity check on every download
 6. Expiring, download-limited, revocable share links (random 256-bit tokens)
 7. Access control (owner-only; prevents IDOR)
 8. Upload validation (extension whitelist, size limit, secure_filename, random stored name)
 9. Secure headers (CSP, X-Frame-Options, nosniff, HSTS) + secure cookies
10. HTTPS/TLS support and audit logging
"""
import hashlib
import io
import os
import secrets
import sqlite3
import time
import uuid
from datetime import timedelta
from functools import wraps
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE = Path(__file__).parent
UPLOAD_DIR = BASE / "uploads"
KEY_DIR = BASE / "keys"
CERT = BASE / "certs" / "cert.pem"
KEY = BASE / "certs" / "key.pem"
DB_PATH = BASE / "secureshare.db"

ALLOWED_EXT = {"txt", "pdf", "png", "jpg", "jpeg", "docx", "xlsx", "pptx", "zip", "csv"}
MAX_FAILED = 5
LOCK_SECONDS = 300

UPLOAD_DIR.mkdir(exist_ok=True)
KEY_DIR.mkdir(exist_ok=True)


def load_key(name, nbytes):
    """Load a key from disk, or create a random one (0600 permissions)."""
    p = KEY_DIR / name
    if not p.exists():
        p.write_bytes(secrets.token_bytes(nbytes))
        os.chmod(p, 0o600)
    return p.read_bytes()


MASTER_KEY = load_key("master.key", 32)  # AES-256 key for files
HTTPS = CERT.exists() and KEY.exists()

app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_key("secret.key", 32).hex(),
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,  # 10 MB
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=HTTPS,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per hour"],
                  storage_uri="memory://")
DUMMY_HASH = generate_password_hash("dummy-password")  # equalises login timing


# ---------------------------------------------------------------- database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
        pw_hash TEXT NOT NULL, failed INTEGER DEFAULT 0, locked_until INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL, orig_name TEXT NOT NULL,
        stored_name TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
        created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS shares(
        id INTEGER PRIMARY KEY, file_id INTEGER NOT NULL, token TEXT UNIQUE NOT NULL,
        expires INTEGER NOT NULL, max_dl INTEGER NOT NULL, downloads INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS logs(
        id INTEGER PRIMARY KEY, ts INTEGER, username TEXT, ip TEXT, action TEXT, detail TEXT);
    """)
    con.commit()
    con.close()


def log(action, detail=""):
    db().execute("INSERT INTO logs(ts,username,ip,action,detail) VALUES(?,?,?,?,?)",
                 (int(time.time()), session.get("user", "-"), request.remote_addr, action, detail))
    db().commit()


# ---------------------------------------------------------------- helpers
def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def strong_password(p):
    return len(p) >= 8 and any(c.isdigit() for c in p) and any(c.isalpha() for c in p)


def encrypt_to_disk(data, stored_name):
    nonce = os.urandom(12)
    ct = AESGCM(MASTER_KEY).encrypt(nonce, data, stored_name.encode())
    (UPLOAD_DIR / stored_name).write_bytes(nonce + ct)


def decrypt_from_disk(f):
    blob = (UPLOAD_DIR / f["stored_name"]).read_bytes()
    try:
        data = AESGCM(MASTER_KEY).decrypt(blob[:12], blob[12:], f["stored_name"].encode())
    except InvalidTag:
        log("TAMPER_DETECTED", f["stored_name"])
        abort(500, "File integrity check failed (tampered).")
    if hashlib.sha256(data).hexdigest() != f["sha256"]:
        log("HASH_MISMATCH", f["stored_name"])
        abort(500, "SHA-256 mismatch.")
    return data


def own_file_or_404(fid):
    f = db().execute("SELECT * FROM files WHERE id=? AND owner_id=?",
                     (fid, session["uid"])).fetchone()
    if not f:
        abort(404)
    return f


@app.after_request
def secure_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    if HTTPS:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp


@app.errorhandler(413)
def too_big(_):
    flash("File too large (max 10 MB).", "err")
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------- auth
@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "").strip().lower()
        p = request.form.get("password", "")
        if not (3 <= len(u) <= 30 and u.isalnum()):
            flash("Username: 3-30 letters/digits.", "err")
        elif not strong_password(p):
            flash("Password: min 8 chars with letters and digits.", "err")
        else:
            try:
                db().execute("INSERT INTO users(username,pw_hash) VALUES(?,?)",
                             (u, generate_password_hash(p)))
                db().commit()
                log("REGISTER", u)
                flash("Account created. Please login.", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Username already taken.", "err")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "").strip().lower()
        p = request.form.get("password", "")
        row = db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        now = int(time.time())
        if row and row["locked_until"] > now:
            log("LOGIN_LOCKED", u)
            flash("Account locked for a few minutes. Try later.", "err")
            return render_template("login.html"), 429
        if row and check_password_hash(row["pw_hash"], p):
            db().execute("UPDATE users SET failed=0, locked_until=0 WHERE id=?", (row["id"],))
            db().commit()
            session.clear()  # prevents session fixation
            session.permanent = True
            session["uid"], session["user"] = row["id"], row["username"]
            log("LOGIN_OK")
            return redirect(url_for("dashboard"))
        if not row:
            check_password_hash(DUMMY_HASH, p)
        else:
            failed = row["failed"] + 1
            locked = now + LOCK_SECONDS if failed >= MAX_FAILED else 0
            db().execute("UPDATE users SET failed=?, locked_until=? WHERE id=?",
                         (0 if locked else failed, locked, row["id"]))
            db().commit()
        log("LOGIN_FAIL", u)
        flash("Invalid username or password.", "err")  # generic message
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    log("LOGOUT")
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- files
@app.route("/dashboard")
@login_required
def dashboard():
    files = db().execute("SELECT * FROM files WHERE owner_id=? ORDER BY created DESC",
                         (session["uid"],)).fetchall()
    return render_template("dashboard.html", files=files)


@app.route("/upload", methods=["POST"])
@login_required
def upload():
    up = request.files.get("file")
    if not up or not up.filename:
        flash("No file selected.", "err")
        return redirect(url_for("dashboard"))
    name = secure_filename(up.filename)
    if "." not in name or name.rsplit(".", 1)[1].lower() not in ALLOWED_EXT:
        flash("File type not allowed.", "err")
        log("UPLOAD_REJECTED", name)
        return redirect(url_for("dashboard"))
    data = up.read()
    stored = uuid.uuid4().hex  # random name on disk, never the user's
    encrypt_to_disk(data, stored)
    db().execute("INSERT INTO files(owner_id,orig_name,stored_name,sha256,size,created) "
                 "VALUES(?,?,?,?,?,?)",
                 (session["uid"], name, stored, hashlib.sha256(data).hexdigest(),
                  len(data), int(time.time())))
    db().commit()
    log("UPLOAD", name)
    flash("Uploaded and encrypted (AES-256-GCM).", "ok")
    return redirect(url_for("dashboard"))


@app.route("/download/<int:fid>")
@login_required
def download(fid):
    f = own_file_or_404(fid)
    data = decrypt_from_disk(f)
    log("DOWNLOAD", f["orig_name"])
    return send_file(io.BytesIO(data), as_attachment=True, download_name=f["orig_name"])


@app.route("/delete/<int:fid>", methods=["POST"])
@login_required
def delete(fid):
    f = own_file_or_404(fid)
    (UPLOAD_DIR / f["stored_name"]).unlink(missing_ok=True)
    db().execute("DELETE FROM shares WHERE file_id=?", (fid,))
    db().execute("DELETE FROM files WHERE id=?", (fid,))
    db().commit()
    log("DELETE", f["orig_name"])
    flash("File deleted.", "ok")
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------- sharing
@app.route("/share/<int:fid>", methods=["POST"])
@login_required
@limiter.limit("20 per hour")
def share(fid):
    f = own_file_or_404(fid)
    try:
        minutes = min(max(int(request.form.get("minutes", 15)), 1), 1440)
        max_dl = min(max(int(request.form.get("max_dl", 1)), 1), 10)
    except ValueError:
        abort(400)
    token = secrets.token_urlsafe(32)  # 256-bit random
    db().execute("INSERT INTO shares(file_id,token,expires,max_dl) VALUES(?,?,?,?)",
                 (fid, token, int(time.time()) + minutes * 60, max_dl))
    db().commit()
    log("SHARE_CREATED", f"{f['orig_name']} {minutes}min/{max_dl}dl")
    flash("Share link: " + url_for("share_page", token=token, _external=True), "ok")
    return redirect(url_for("dashboard"))


def valid_share(token):
    s = db().execute("SELECT s.*, f.orig_name, f.stored_name, f.sha256, f.size "
                     "FROM shares s JOIN files f ON f.id=s.file_id WHERE s.token=?",
                     (token,)).fetchone()
    if not s or s["expires"] < time.time() or s["downloads"] >= s["max_dl"]:
        return None
    return s


@app.route("/s/<token>")
@limiter.limit("30 per minute")
def share_page(token):
    s = valid_share(token)
    if not s:
        abort(404)
    return render_template("share.html", s=s, token=token)


@app.route("/s/<token>/download", methods=["POST"])
@limiter.limit("10 per minute")
def share_download(token):
    s = valid_share(token)
    if not s:
        abort(404)
    # atomic counter update stops race conditions on download limit
    cur = db().execute("UPDATE shares SET downloads=downloads+1 "
                       "WHERE token=? AND downloads<max_dl", (token,))
    db().commit()
    if cur.rowcount == 0:
        abort(404)
    data = decrypt_from_disk(s)
    log("SHARE_DOWNLOAD", s["orig_name"])
    return send_file(io.BytesIO(data), as_attachment=True, download_name=s["orig_name"])


@app.route("/logs")
@login_required
def logs():
    rows = db().execute("SELECT * FROM logs WHERE username=? ORDER BY id DESC LIMIT 100",
                        (session["user"],)).fetchall()
    return render_template("logs.html", rows=rows)


# Initialize database when the application starts
init_db()

if __name__ == "__main__":
    ctx = (str(CERT), str(KEY)) if HTTPS else None

    print("HTTPS ON" if HTTPS else "HTTP mode")

    app.run(
        host="127.0.0.1",
        port=5000,
        ssl_context=ctx,
        debug=False
    )