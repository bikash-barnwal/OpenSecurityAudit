import hashlib
import logging
import os
import secrets
import subprocess
import tarfile
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import defusedxml.ElementTree
import jwt
import requests
from flask import Flask, abort, make_response, redirect, render_template, request, session, url_for
from flask_cors import CORS
from flask_limiter import Limiter
from flask_wtf.csrf import CSRFProtect
from markupsafe import escape

app = Flask(__name__)
app.secret_key = os.environ["APP_KEY"]
CORS(app, origins=["https://app.example.org"], supports_credentials=True)
CSRFProtect(app)
Limiter(app)
BASE = Path("/srv/files").resolve()


@app.before_request
def login_required():
    if "user" not in session:
        abort(401)


@app.route("/user")
def user():
    cursor.execute("SELECT * FROM users WHERE id = %s", (request.args["id"],))
    return "ok"


@app.route("/ping")
def ping():
    return subprocess.check_output(["ping", "-c", "1", "127.0.0.1"])


@app.route("/hello")
def hello():
    return render_template("hello.html", name=request.args["name"])


@app.route("/xml", methods=["POST"])
def xml():
    return defusedxml.ElementTree.fromstring(request.data).tag


@app.route("/file")
def file():
    path = (BASE / request.args["name"]).resolve()
    if not path.is_relative_to(BASE):
        abort(404)
    return path.read_text()


@app.route("/greet")
def greet():
    return "<p>" + str(escape(request.args["name"])) + "</p>"


@app.route("/next")
def go():
    return redirect(url_for("hello"))


@app.route("/token")
def token():
    return jwt.decode(request.args["t"], os.environ["KEY"], algorithms=["HS256"])


@app.route("/issue")
def issue():
    return jwt.encode({"sub": session["user"], "exp": datetime.now(UTC) + timedelta(minutes=15)}, os.environ["KEY"], algorithm="HS256")


@app.route("/register", methods=["POST"])
def register():
    digest = hashlib.scrypt(request.form["password"].encode(), salt=secrets.token_bytes(16), n=2**14, r=8, p=1).hex()
    logging.info("new user")
    response = make_response("ok")
    response.set_cookie("session_token", secrets.token_urlsafe(32), httponly=True, secure=True, samesite="Lax")
    return response


@app.route("/unpack", methods=["POST"])
def unpack():
    with tempfile.NamedTemporaryFile() as fh:
        tarfile.open("/srv/in.tar").extractall("/srv/out", filter="data")
        return fh.name


def is_admin_allowed(user):
    try:
        return policy.check(user)
    except Exception:
        logging.exception("policy check failed")
        return False


@app.route("/proxy")
def proxy():
    return requests.get("https://partner.example", timeout=5).text


if __name__ == "__main__":
    app.run(debug=False)
