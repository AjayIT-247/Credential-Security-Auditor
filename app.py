import os
import secrets
from functools import wraps
from flask import Flask, flash, redirect, render_template, request, session, url_for, send_file
from werkzeug.utils import secure_filename

from auditor import assess_vault, make_report
from breach_checker import check_password_breach
from password_tools import generate_password
from vault import Vault, VaultError

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Strict"

VAULT_PATH = os.environ.get("VAULT_PATH", "vault.enc")
vault = Vault(VAULT_PATH)
unlocked_records = None


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_post_requests():
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not secrets.compare_digest(supplied, expected):
            return "Invalid or missing CSRF token. Refresh and try again.", 400


def require_unlocked(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if unlocked_records is None:
            return redirect(url_for("unlock"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/", methods=["GET", "POST"])
def unlock():
    global unlocked_records
    if request.method == "POST":
        master_password = request.form.get("master_password", "")
        try:
            unlocked_records = vault.unlock(master_password)
            session["unlocked"] = True
            flash("Vault unlocked. Use test credentials for demonstrations.", "success")
            return redirect(url_for("dashboard"))
        except VaultError as error:
            flash(str(error), "error")
    return render_template("unlock.html", vault_exists=vault.exists())


@app.route("/dashboard")
@require_unlocked
def dashboard():
    report = assess_vault(unlocked_records)
    return render_template("dashboard.html", records=unlocked_records, report=report)


@app.route("/accounts/add", methods=["POST"])
@require_unlocked
def add_account():
    site = request.form.get("site", "").strip()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not site or not username or not password:
        flash("Website, username/email and password are required.", "error")
    elif len(site) > 120 or len(username) > 254 or len(password) > 256:
        flash("One or more fields are too long.", "error")
    else:
        unlocked_records.append({
            "id": secrets.token_hex(8),
            "site": site,
            "username": username,
            "password": password
        })
        vault.save(unlocked_records)
        flash("Account saved in the encrypted local vault.", "success")
    return redirect(url_for("dashboard"))


@app.route("/accounts/<record_id>/delete", methods=["POST"])
@require_unlocked
def delete_account(record_id):
    global unlocked_records
    unlocked_records = [item for item in unlocked_records if item["id"] != record_id]
    vault.save(unlocked_records)
    flash("Account removed.", "success")
    return redirect(url_for("dashboard"))


@app.route("/generate")
@require_unlocked
def generate():
    return render_template("generate.html", generated=generate_password())


@app.route("/breach-check", methods=["POST"])
@require_unlocked
def breach_check():
    password = request.form.get("password", "")
    if not password:
        flash("Enter a test password to check.", "error")
    else:
        try:
            count = check_password_breach(password)
            if count:
                flash(f"This password appears {count:,} times in the Pwned Passwords corpus. Do not use it.", "error")
            else:
                flash("No match found in the checked Pwned Passwords corpus. This does not prove the password is safe.", "success")
        except Exception as error:
            flash(f"Breach check could not be completed: {error}", "error")
    return redirect(url_for("dashboard"))


@app.route("/report")
@require_unlocked
def report():
    report_data = make_report(unlocked_records)
    os.makedirs("reports", exist_ok=True)
    report_path = os.path.join("reports", "security-assessment.json")
    with open(report_path, "w", encoding="utf-8") as report_file:
        import json
        json.dump(report_data, report_file, indent=2)
    return send_file(report_path, as_attachment=True, download_name="security-assessment.json")


@app.route("/lock", methods=["POST"])
@require_unlocked
def lock():
    global unlocked_records
    unlocked_records = None
    session.clear()
    return redirect(url_for("unlock"))


if __name__ == "__main__":
    # Local-only by design. Do not expose this development server to the internet.
    app.run(host="127.0.0.1", port=5000, debug=False)
