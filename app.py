import os, sqlite3, uuid
from datetime import datetime
from functools import wraps
from io import BytesIO
from flask import (Flask, render_template, request, redirect, url_for, session,
                   flash, g, send_from_directory, abort)
from werkzeug.security import generate_password_hash, check_password_hash
import stego

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "change-me-in-production"),
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
)
UPLOADS = os.path.join(BASE, "uploads")
DB = os.path.join(BASE, "instance", "stegochat.db")
ALLOWED = {"png", "jpg", "jpeg", "bmp"}


# ---------- database ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


def init_db():
    os.makedirs(UPLOADS, exist_ok=True)
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    with sqlite3.connect(DB) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL REFERENCES users(id),
            receiver_id INTEGER NOT NULL REFERENCES users(id),
            image_file TEXT NOT NULL,
            encrypted INTEGER NOT NULL DEFAULT 0,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL);
        """)


# ---------- auth ----------
@app.before_request
def check_session_user():
    """Drop a login whose user no longer exists (e.g. after the database was reset)."""
    uid = session.get("uid")
    if uid is None:
        return
    row = db().execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
    if not row or row["username"] != session.get("username"):
        session.clear()


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("login", next=request.path))
        return f(*a, **kw)
    return wrapper


@app.route("/")
def index():
    return redirect(url_for("inbox" if "uid" in session else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        if not (3 <= len(u) <= 30) or not u.replace("_", "").isalnum():
            flash("Username must be 3-30 letters/numbers/underscores.", "error")
        elif len(p) < 8:
            flash("Password must be at least 8 characters.", "error")
        else:
            try:
                db().execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                             (u, generate_password_hash(p), datetime.utcnow().isoformat()))
                db().commit()
                flash("Account created. Please log in.", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Username already taken.", "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE username=?",
                           (request.form.get("username", "").strip(),)).fetchone()
        if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
            session.clear()
            session["uid"], session["username"] = row["id"], row["username"]
            return redirect(url_for("inbox"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- messaging ----------
def _ext_ok(name):
    return "." in name and name.rsplit(".", 1)[1].lower() in ALLOWED


@app.route("/send", methods=["GET", "POST"])
@login_required
def send():
    users = db().execute("SELECT username FROM users WHERE id!=? ORDER BY username",
                         (session["uid"],)).fetchall()
    if request.method == "POST":
        to = request.form.get("to", "")
        text = request.form.get("message", "").strip()
        key = request.form.get("secret_key", "")
        f = request.files.get("cover")
        rcv = db().execute("SELECT id FROM users WHERE username=?", (to,)).fetchone()
        if not rcv:
            flash("Recipient not found.", "error")
        elif not text:
            flash("Message cannot be empty.", "error")
        elif not key:
            flash("A secret key is required: every message is encrypted.", "error")
        elif not f or not _ext_ok(f.filename):
            flash("Upload a PNG/JPG/BMP cover image.", "error")
        else:
            try:
                png = stego.encode(f.read(), text, key)
                name = uuid.uuid4().hex + ".png"
                with open(os.path.join(UPLOADS, name), "wb") as out:
                    out.write(png)
                db().execute("INSERT INTO messages(sender_id,receiver_id,image_file,encrypted,created_at) VALUES(?,?,?,?,?)",
                             (session["uid"], rcv["id"], name, 1, datetime.utcnow().isoformat()))
                db().commit()
                flash("Message hidden in image and sent!", "ok")
                return redirect(url_for("history"))
            except stego.StegoError as e:
                flash(str(e), "error")
    return render_template("send.html", users=users)


def _my_messages(where, col):
    return db().execute(f"""
        SELECT m.*, s.username AS sender, r.username AS receiver FROM messages m
        JOIN users s ON s.id=m.sender_id JOIN users r ON r.id=m.receiver_id
        WHERE {where}=? ORDER BY m.id DESC""", (session["uid"],)).fetchall()


@app.route("/inbox")
@login_required
def inbox():
    return render_template("inbox.html", msgs=_my_messages("m.receiver_id", "r"))


@app.route("/history")
@login_required
def history():
    return render_template("history.html", msgs=_my_messages("m.sender_id", "s"))


@app.route("/image/<int:mid>")
@login_required
def image(mid):
    m = db().execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not m or session["uid"] not in (m["sender_id"], m["receiver_id"]):
        abort(404)
    return send_from_directory(UPLOADS, m["image_file"], mimetype="image/png",
                               as_attachment=request.args.get("dl") == "1",
                               download_name=f"stegochat_{mid}.png")


@app.route("/read/<int:mid>", methods=["GET", "POST"])
@login_required
def read(mid):
    m = db().execute("""SELECT m.*, s.username AS sender, r.username AS receiver FROM messages m
        JOIN users s ON s.id=m.sender_id JOIN users r ON r.id=m.receiver_id WHERE m.id=?""", (mid,)).fetchone()
    if not m or m["receiver_id"] != session["uid"]:
        abort(404)
    text = None
    if request.method == "POST":
        try:
            with open(os.path.join(UPLOADS, m["image_file"]), "rb") as fh:
                text = stego.decode(fh.read(), request.form.get("secret_key", ""))
            db().execute("UPDATE messages SET is_read=1 WHERE id=?", (mid,))
            db().commit()
        except stego.StegoError as e:
            flash(str(e), "error")
    return render_template("read.html", m=m, text=text)


@app.route("/decode", methods=["GET", "POST"])
@login_required
def decode_page():
    text = None
    if request.method == "POST":
        f = request.files.get("image")
        if not f or not f.filename:
            flash("Choose a stego image.", "error")
        else:
            try:
                text = stego.decode(f.read(), request.form.get("secret_key", ""))
            except stego.StegoError as e:
                flash(str(e), "error")
    return render_template("decode.html", text=text)


@app.errorhandler(413)
def too_big(_):
    flash("File too large (max 8 MB).", "error")
    return redirect(request.referrer or url_for("index"))


init_db()
if __name__ == "__main__":
    # Local development only; on Render the app is served by gunicorn.
    app.run(debug=os.environ.get("FLASK_DEBUG", "1") == "1")
