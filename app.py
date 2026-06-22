import os
import json
import sqlite3
import secrets
import hashlib
from pathlib import Path
from datetime import datetime, timedelta
from functools import wraps
from flask import (
    Flask, render_template, send_file, abort, jsonify,
    request, Response, session, redirect, url_for, flash,
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))

COURSE_DATA_PATH = Path("data/course.json")
# All persistent data lives under the Railway-mounted volume at /data/videos
VIDEO_DIR  = Path(os.environ.get("VIDEO_DIR",  "/data/videos"))
DOC_DIR    = Path(os.environ.get("DOC_DIR",    "/data/videos/documents"))
DB_PATH    = Path(os.environ.get("DB_PATH",    "/data/videos/users.db"))


# ───────────────────────── DB SETUP ──────────────────────────

def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with get_db() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                username  TEXT UNIQUE NOT NULL,
                email     TEXT UNIQUE NOT NULL,
                password  TEXT NOT NULL,
                role      TEXT NOT NULL DEFAULT 'student',
                active    INTEGER NOT NULL DEFAULT 1,
                created   TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS invites (
                token      TEXT PRIMARY KEY,
                created_by INTEGER NOT NULL,
                used       INTEGER NOT NULL DEFAULT 0,
                used_by    INTEGER,
                expires    TEXT NOT NULL,
                created    TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS documents (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                lesson_id     TEXT NOT NULL,
                filename      TEXT NOT NULL,
                original_name TEXT NOT NULL,
                size_bytes    INTEGER NOT NULL,
                uploaded_by   INTEGER NOT NULL,
                uploaded      TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS progress (
                user_id   INTEGER NOT NULL,
                lesson_id TEXT NOT NULL,
                completed INTEGER NOT NULL DEFAULT 1,
                updated   TEXT NOT NULL,
                PRIMARY KEY (user_id, lesson_id)
            );
        """)
        # Create admin from env if no admin exists yet
        admin_pw = os.environ.get("ADMIN_PASSWORD")
        if admin_pw:
            row = db.execute("SELECT id FROM users WHERE role='admin' LIMIT 1").fetchone()
            if not row:
                db.execute(
                    "INSERT OR IGNORE INTO users (username, email, password, role, created) VALUES (?,?,?,?,?)",
                    ("admin", "admin@coding20.de", _hash(admin_pw), "admin", _now()),
                )
                db.commit()


def _hash(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()


def _now() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M")


# ───────────────────────── AUTH HELPERS ──────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        if session.get("role") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return decorated


def current_user():
    if "user_id" not in session:
        return None
    with get_db() as db:
        return db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()


# ───────────────────────── COURSE HELPERS ────────────────────

def load_course():
    with open(COURSE_DATA_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def find_lesson(course, lesson_id):
    for section in course["sections"]:
        for lesson in section["lessons"]:
            if lesson["id"] == lesson_id:
                return section, lesson
    return None, None


# ───────────────────────── AUTH ROUTES ───────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("index"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute(
                "SELECT * FROM users WHERE (username=? OR email=?) AND active=1",
                (username, username),
            ).fetchone()
        if user and user["password"] == _hash(password):
            session.permanent = True
            app.permanent_session_lifetime = timedelta(days=30)
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            next_url = request.args.get("next") or url_for("index")
            return redirect(next_url)
        error = "Benutzername oder Passwort falsch."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/register/<token>", methods=["GET", "POST"])
def register(token):
    with get_db() as db:
        invite = db.execute(
            "SELECT * FROM invites WHERE token=? AND used=0", (token,)
        ).fetchone()
    if not invite or invite["expires"] < _now():
        return render_template("login.html", error="Dieser Einladungslink ist ungültig oder abgelaufen.", invite_invalid=True)

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")
        if not username or not email or not password:
            error = "Bitte alle Felder ausfüllen."
        elif password != password2:
            error = "Passwörter stimmen nicht überein."
        elif len(password) < 8:
            error = "Passwort muss mindestens 8 Zeichen haben."
        else:
            try:
                with get_db() as db:
                    db.execute(
                        "INSERT INTO users (username, email, password, role, created) VALUES (?,?,?,?,?)",
                        (username, email, _hash(password), "student", _now()),
                    )
                    user_id = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
                    db.execute(
                        "UPDATE invites SET used=1, used_by=? WHERE token=?",
                        (user_id, token),
                    )
                    db.commit()
                session["user_id"] = user_id
                session["username"] = username
                session["role"] = "student"
                return redirect(url_for("index"))
            except sqlite3.IntegrityError:
                error = "Benutzername oder E-Mail bereits vergeben."
    return render_template("register.html", token=token, error=error)


# ───────────────────────── ADMIN ROUTES ──────────────────────

@app.route("/admin")
@admin_required
def admin():
    with get_db() as db:
        users = db.execute("SELECT * FROM users ORDER BY created DESC").fetchall()
        invites = db.execute("""
            SELECT i.*, u.username AS creator
            FROM invites i LEFT JOIN users u ON i.created_by = u.id
            ORDER BY i.created DESC LIMIT 50
        """).fetchall()
    course = load_course()
    total_lessons = sum(len(s["lessons"]) for s in course["sections"])
    return render_template("admin.html", users=users, invites=invites,
                           total_lessons=total_lessons, now=_now())


@app.route("/admin/invite", methods=["POST"])
@admin_required
def create_invite():
    days = int(request.form.get("days", 7))
    token = secrets.token_urlsafe(24)
    expires = (datetime.utcnow() + timedelta(days=days)).strftime("%Y-%m-%d %H:%M")
    with get_db() as db:
        db.execute(
            "INSERT INTO invites (token, created_by, expires, created) VALUES (?,?,?,?)",
            (token, session["user_id"], expires, _now()),
        )
        db.commit()
    flash(f"Einladungslink erstellt — gültig für {days} Tage.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/user/<int:user_id>/toggle", methods=["POST"])
@admin_required
def toggle_user(user_id):
    if user_id == session["user_id"]:
        flash("Sie können sich nicht selbst deaktivieren.", "error")
        return redirect(url_for("admin"))
    with get_db() as db:
        user = db.execute("SELECT active FROM users WHERE id=?", (user_id,)).fetchone()
        if user:
            db.execute("UPDATE users SET active=? WHERE id=?", (0 if user["active"] else 1, user_id))
            db.commit()
    return redirect(url_for("admin"))


@app.route("/admin/user/<int:user_id>/reset", methods=["POST"])
@admin_required
def reset_password(user_id):
    new_pw = request.form.get("new_password", "").strip()
    if len(new_pw) < 8:
        flash("Passwort muss mindestens 8 Zeichen haben.", "error")
        return redirect(url_for("admin"))
    with get_db() as db:
        db.execute("UPDATE users SET password=? WHERE id=?", (_hash(new_pw), user_id))
        db.commit()
    flash("Passwort wurde zurückgesetzt.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/user/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    if user_id == session["user_id"]:
        flash("Sie können sich nicht selbst löschen.", "error")
        return redirect(url_for("admin"))
    with get_db() as db:
        db.execute("DELETE FROM users WHERE id=?", (user_id,))
        db.commit()
    flash("Benutzer gelöscht.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/invite/<token>/revoke", methods=["POST"])
@admin_required
def revoke_invite(token):
    with get_db() as db:
        db.execute("UPDATE invites SET used=1 WHERE token=? AND used=0", (token,))
        db.commit()
    flash("Einladungslink deaktiviert.", "success")
    return redirect(url_for("admin"))


# ───────────────────────── VIDEO MANAGER ─────────────────────

ALLOWED_EXTENSIONS = {".mp4", ".mov", ".webm", ".avi", ".mkv"}


def _video_list():
    if not VIDEO_DIR.exists():
        return []
    files = []
    for f in sorted(VIDEO_DIR.iterdir()):
        if f.suffix.lower() in ALLOWED_EXTENSIONS:
            files.append({
                "name": f.name,
                "size_mb": round(f.stat().st_size / 1_048_576, 1),
            })
    return files


def _expected_videos():
    course = load_course()
    return [l["video_file"] for s in course["sections"] for l in s["lessons"] if l["video_file"]]


@app.route("/admin/videos")
@admin_required
def admin_videos():
    existing = {v["name"] for v in _video_list()}
    expected = _expected_videos()
    videos = _video_list()
    missing = [name for name in expected if name not in existing]
    return render_template("admin_videos.html",
                           videos=videos, missing=missing, expected=expected)


@app.route("/admin/videos/upload", methods=["POST"])
@admin_required
def upload_video():
    VIDEO_DIR.mkdir(parents=True, exist_ok=True)
    files = request.files.getlist("videos")
    if not files or all(f.filename == "" for f in files):
        flash("Keine Dateien ausgewählt.", "error")
        return redirect(url_for("admin_videos"))

    uploaded, skipped = [], []
    for f in files:
        if not f.filename:
            continue
        suffix = Path(f.filename).suffix.lower()
        if suffix not in ALLOWED_EXTENSIONS:
            skipped.append(f.filename)
            continue
        dest = VIDEO_DIR / f.filename
        f.save(str(dest))
        uploaded.append(f.filename)

    if uploaded:
        flash(f"{len(uploaded)} Datei(en) hochgeladen: {', '.join(uploaded)}", "success")
    if skipped:
        flash(f"Übersprungen (falsches Format): {', '.join(skipped)}", "error")
    return redirect(url_for("admin_videos"))


@app.route("/admin/videos/delete/<filename>", methods=["POST"])
@admin_required
def delete_video(filename):
    path = VIDEO_DIR / filename
    if path.exists() and path.suffix.lower() in ALLOWED_EXTENSIONS:
        path.unlink()
        flash(f"{filename} gelöscht.", "success")
    else:
        flash("Datei nicht gefunden.", "error")
    return redirect(url_for("admin_videos"))


# ───────────────────────── PROGRESS API ──────────────────────

@app.route("/api/progress")
@login_required
def get_progress():
    uid = session["user_id"]
    with get_db() as db:
        rows = db.execute(
            "SELECT lesson_id, completed FROM progress WHERE user_id=?", (uid,)
        ).fetchall()
    return jsonify({r["lesson_id"]: bool(r["completed"]) for r in rows})


@app.route("/api/progress/<lesson_id>", methods=["POST"])
@login_required
def toggle_progress(lesson_id):
    uid = session["user_id"]
    with get_db() as db:
        row = db.execute(
            "SELECT completed FROM progress WHERE user_id=? AND lesson_id=?",
            (uid, lesson_id),
        ).fetchone()
        if row is None:
            db.execute(
                "INSERT INTO progress (user_id, lesson_id, completed, updated) VALUES (?,?,1,?)",
                (uid, lesson_id, _now()),
            )
            completed = True
        else:
            completed = not bool(row["completed"])
            db.execute(
                "UPDATE progress SET completed=?, updated=? WHERE user_id=? AND lesson_id=?",
                (int(completed), _now(), uid, lesson_id),
            )
        db.commit()
    return jsonify({"lesson_id": lesson_id, "completed": completed})


# ───────────────────────── DOCUMENT ROUTES ───────────────────

DOC_ALLOWED = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt",
               ".txt", ".zip", ".png", ".jpg", ".jpeg"}


@app.route("/admin/documents/upload", methods=["POST"])
@admin_required
def upload_document():
    DOC_DIR.mkdir(parents=True, exist_ok=True)
    lesson_id = request.form.get("lesson_id", "").strip()
    if not lesson_id:
        flash("Keine Lektion angegeben.", "error")
        return redirect(request.referrer or url_for("admin"))

    files = request.files.getlist("documents")
    uploaded, skipped = [], []
    for f in files:
        if not f.filename:
            continue
        suffix = Path(f.filename).suffix.lower()
        if suffix not in DOC_ALLOWED:
            skipped.append(f.filename)
            continue
        # store with unique prefix to avoid collisions
        safe = secrets.token_hex(8) + "_" + f.filename
        dest = DOC_DIR / safe
        f.save(str(dest))
        size = dest.stat().st_size
        with get_db() as db:
            db.execute(
                "INSERT INTO documents (lesson_id, filename, original_name, size_bytes, uploaded_by, uploaded) "
                "VALUES (?,?,?,?,?,?)",
                (lesson_id, safe, f.filename, size, session["user_id"], _now()),
            )
            db.commit()
        uploaded.append(f.filename)

    if uploaded:
        flash(f"{len(uploaded)} Dokument(e) hochgeladen.", "success")
    if skipped:
        flash(f"Übersprungen (falsches Format): {', '.join(skipped)}", "error")
    return redirect(request.referrer or url_for("admin"))


@app.route("/admin/documents/<int:doc_id>/delete", methods=["POST"])
@admin_required
def delete_document(doc_id):
    with get_db() as db:
        doc = db.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        if doc:
            path = DOC_DIR / doc["filename"]
            if path.exists():
                path.unlink()
            db.execute("DELETE FROM documents WHERE id=?", (doc_id,))
            db.commit()
            flash(f"{doc['original_name']} gelöscht.", "success")
    return redirect(request.referrer or url_for("admin"))


@app.route("/dokument/<int:doc_id>")
@login_required
def download_document(doc_id):
    with get_db() as db:
        doc = db.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    if not doc:
        abort(404)
    path = DOC_DIR / doc["filename"]
    if not path.exists():
        abort(404)
    return send_file(str(path), as_attachment=True,
                     download_name=doc["original_name"])


@app.route("/api/documents/<lesson_id>")
@login_required
def lesson_documents(lesson_id):
    with get_db() as db:
        docs = db.execute(
            "SELECT id, original_name, size_bytes, uploaded FROM documents WHERE lesson_id=? ORDER BY uploaded",
            (lesson_id,),
        ).fetchall()
    return jsonify([{
        "id": d["id"],
        "name": d["original_name"],
        "size_kb": round(d["size_bytes"] / 1024, 1),
        "uploaded": d["uploaded"],
    } for d in docs])


# ───────────────────────── COURSE ROUTES ─────────────────────

@app.route("/")
@login_required
def index():
    course = load_course()
    total_lessons = sum(len(s["lessons"]) for s in course["sections"])
    return render_template("index.html", course=course, total_lessons=total_lessons,
                           user=current_user())


@app.route("/kurs")
@app.route("/kurs/<lesson_id>")
@login_required
def course_player(lesson_id=None):
    course = load_course()
    if lesson_id is None:
        lesson_id = course["sections"][0]["lessons"][0]["id"]

    section, lesson = find_lesson(course, lesson_id)
    if lesson is None:
        abort(404)

    total_lessons = sum(len(s["lessons"]) for s in course["sections"])
    with get_db() as db:
        docs = db.execute(
            "SELECT id, original_name, size_bytes FROM documents WHERE lesson_id=? ORDER BY uploaded",
            (lesson_id,),
        ).fetchall()
    is_admin = session.get("role") == "admin"
    return render_template(
        "lesson.html",
        course=course,
        current_section=section,
        current_lesson=lesson,
        total_lessons=total_lessons,
        lesson_id=lesson_id,
        user=current_user(),
        documents=docs,
        is_admin=is_admin,
    )


@app.route("/video/<path:filename>")
@login_required
def serve_video(filename):
    video_path = VIDEO_DIR / filename
    if not video_path.exists():
        abort(404)
    return send_file(str(video_path), mimetype="video/mp4", conditional=True)


@app.route("/api/video-status/<path:filename>")
@login_required
def video_status(filename):
    return jsonify({"available": (VIDEO_DIR / filename).exists()})


@app.route("/admin/storage-debug")
@admin_required
def storage_debug():
    """Admin diagnostic: shows actual runtime storage paths and their status."""
    def dir_info(p):
        exists = p.exists()
        files = sorted(p.iterdir()) if exists else []
        return {
            "path": str(p),
            "exists": exists,
            "file_count": len(files),
            "files": [f.name for f in files[:20]]
        }
    return jsonify({
        "VIDEO_DIR": dir_info(VIDEO_DIR),
        "DOC_DIR":   dir_info(DOC_DIR),
        "DB_PATH":   {"path": str(DB_PATH), "exists": DB_PATH.exists(),
                      "size_bytes": DB_PATH.stat().st_size if DB_PATH.exists() else 0}
    })


# ───────────────────────── BOOTSTRAP ─────────────────────────

with app.app_context():
    init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
