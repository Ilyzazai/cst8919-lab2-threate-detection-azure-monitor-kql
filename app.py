import logging
import os
from datetime import datetime, timezone
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# Demo credentials for the lab only.
# In Azure, set these as App Service environment variables.
DEMO_USERNAME = os.getenv("DEMO_USERNAME", "admin")
DEMO_PASSWORD = os.getenv("DEMO_PASSWORD", "Password123!")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)


def get_client_ip():
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.remote_addr or "unknown"


def write_login_log(event_type, username):
    ip = get_client_ip()
    user_agent = request.headers.get("User-Agent", "unknown")
    timestamp = datetime.now(timezone.utc).isoformat()

    # This exact text is used by Azure Monitor / KQL.
    app.logger.warning(
        "SECURITY_EVENT event_type=%s username=%s ip=%s path=/login timestamp=%s user_agent=%s",
        event_type,
        username,
        ip,
        timestamp,
        user_agent,
    )


@app.route("/")
def home():
    return render_template_string("""
    <h1>CST8919 Lab 2 - Flask Threat Detection Demo</h1>
    <p>This app logs successful and failed login attempts for Azure Monitor and KQL.</p>

    <form method="post" action="/login">
        <label>Username:</label><br>
        <input name="username" value="admin"><br><br>

        <label>Password:</label><br>
        <input name="password" type="password"><br><br>

        <button type="submit">Login</button>
    </form>

    <p>Correct demo username: <strong>admin</strong></p>
    <p>Correct demo password is stored in environment variable DEMO_PASSWORD.</p>
    """)


@app.route("/health")
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return jsonify({
            "message": "Send POST /login with username and password."
        }), 200

    data = request.get_json(silent=True) or request.form or {}
    username = str(data.get("username", "unknown"))
    password = str(data.get("password", ""))

    if username == DEMO_USERNAME and password == DEMO_PASSWORD:
        write_login_log("LOGIN_SUCCESS", username)
        return jsonify({
            "status": "success",
            "message": "Login successful"
        }), 200

    write_login_log("LOGIN_FAILED", username)
    return jsonify({
        "status": "failed",
        "message": "Invalid username or password"
    }), 401


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8000"))
    app.run(host="0.0.0.0", port=port)
