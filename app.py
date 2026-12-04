
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, send_file, send_from_directory,
    render_template_string
)
from pathlib import Path
from datetime import datetime, timezone
from PIL import Image
from functools import wraps
import os
import secrets
import hmac
import io
import json
import qrcode

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("RENDER"))

UPLOADS = Path(os.environ.get("UPLOAD_DIR", "uploads"))
UPLOADS.mkdir(exist_ok=True)

ADMIN_USER = os.environ.get("ADMIN_USERNAME", "")
ADMIN_PASS = os.environ.get("ADMIN_PASSWORD", "")


def admin_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper


@app.route("/")
def home():
    return redirect(url_for("verify"))


@app.route("/verify")
def verify():
    return render_template("index.html")


@app.route("/upload", methods=["POST"])
def upload():
    if request.form.get("consent") != "yes":
        return "Permission is required.", 403

    photo = request.files.get("photo")
    if not photo:
        return "No photo received.", 400

    filename = secrets.token_hex(16) + ".jpg"
    destination = UPLOADS / filename

    try:
        image = Image.open(photo.stream)

        if image.format not in ("JPEG", "PNG"):
            return "Only JPEG and PNG photos are accepted.", 400

        image.verify()
        photo.stream.seek(0)

        image = Image.open(photo.stream).convert("RGB")
        image.save(destination, "JPEG", quality=85)

    except Exception:
        return "Invalid image.", 400

    metadata = {
        "time": datetime.now(timezone.utc).isoformat(),
        "filename": filename
    }

    (UPLOADS / (filename + ".json")).write_text(
        json.dumps(metadata),
        encoding="utf-8"
    )

    return "Photo uploaded successfully."


@app.route("/admin/login", methods=["GET", "POST"])
def login():
    if not ADMIN_USER or not ADMIN_PASS:
        return "Admin credentials are not configured.", 503

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if (
            hmac.compare_digest(username, ADMIN_USER)
            and hmac.compare_digest(password, ADMIN_PASS)
        ):
            session.clear()
            session["admin_logged_in"] = True
            return redirect(url_for("dashboard"))

        return render_template_string(LOGIN_HTML, error="Invalid login.")

    return render_template_string(LOGIN_HTML, error="")


LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Admin Login</title>
<style>
body{background:#101827;color:white;font-family:Arial;
display:grid;place-items:center;min-height:90vh}
.card{background:#1e293b;padding:28px;border-radius:15px;width:85%;max-width:350px}
input,button{box-sizing:border-box;width:100%;padding:13px;
margin:9px 0;border:0;border-radius:7px}
button{background:#2563eb;color:white;font-weight:bold}
.error{color:#ff7777}
</style>
</head>
<body>
<div class="card">
<h2>Admin Login</h2>
<form method="POST">
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
<button type="submit">Login</button>
</form>
<p class="error">{{ error }}</p>
</div>
</body>
</html>
"""


@app.route("/admin")
@admin_required
def dashboard():
    photos = []

    for file in sorted(
        UPLOADS.glob("*.jpg"),
        key=lambda item: item.stat().st_mtime,
        reverse=True
    ):
        metadata_file = UPLOADS / (file.name + ".json")

        if metadata_file.exists():
            try:
                metadata = json.loads(
                    metadata_file.read_text(encoding="utf-8")
                )
                photos.append({
                    "filename": file.name,
                    "time": metadata.get("time", "Unknown")
                })
            except Exception:
                continue

    return render_template_string(
        DASHBOARD_HTML,
        photos=photos
    )


DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Admin Dashboard</title>
<style>
body{background:#101827;color:white;font-family:Arial;padding:20px}
.card{background:#1e293b;padding:18px;border-radius:12px;
margin:15px auto;max-width:650px}
img{max-width:100%;border-radius:10px}
a{color:#60a5fa}
button{padding:12px;background:#2563eb;color:white;border:0;
border-radius:7px;cursor:pointer}
</style>
</head>
<body>
<h2>Admin Dashboard</h2>
<div class="card">
<h3>Your QR Code</h3>
<img src="{{ url_for('admin_qr') }}" width="220" alt="Verification QR">
<p><a href="{{ url_for('verify', _external=True) }}">Open verification page</a></p>
</div>

<div class="card">
<h3>Submitted Photos ({{ photos|length }})</h3>
{% for photo in photos %}
<div class="card">
<img src="{{ url_for('admin_photo', filename=photo.filename) }}" alt="Submitted photo">
<p>Time: {{ photo.time }}</p>
</div>
{% else %}
<p>No photos submitted yet.</p>
{% endfor %}
</div>

<form method="POST" action="{{ url_for('logout') }}">
<button type="submit">Logout</button>
</form>
</body>
</html>
"""


@app.route("/admin/qr.png")
@admin_required
def admin_qr():
    link = url_for("verify", _external=True)
    qr = qrcode.make(link)
    output = io.BytesIO()
    qr.save(output, format="PNG")
    output.seek(0)
    return send_file(output, mimetype="image/png")


@app.route("/admin/photo/<filename>")
@admin_required
def admin_photo(filename):
    if Path(filename).name != filename or not filename.endswith(".jpg"):
        return "Invalid filename.", 400

    response = send_from_directory(UPLOADS, filename)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/admin/logout", methods=["POST"])
@admin_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.path.startswith("/admin"):
        response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
