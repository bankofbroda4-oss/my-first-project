
from flask import Flask, render_template, request, redirect, url_for
from datetime import datetime
from pathlib import Path
import qrcode
import secrets

app = Flask(__name__)

BASE = Path(__file__).resolve().parent
UPLOADS = BASE / "uploads"
UPLOADS.mkdir(exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/upload", methods=["POST"])
def upload():
    if request.form.get("consent") != "yes":
        return "Photo sharing consent is required.", 400

    photo = request.files.get("photo")
    if not photo or photo.mimetype not in ("image/jpeg", "image/png"):
        return "Please select a valid photo.", 400

    filename = secrets.token_hex(12) + ".jpg"
    photo.save(UPLOADS / filename)

    (UPLOADS / (filename + ".txt")).write_text(
        datetime.now().strftime("%d-%m-%Y %I:%M:%S %p"),
        encoding="utf-8"
    )
    return "Photo submitted successfully."

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
    
