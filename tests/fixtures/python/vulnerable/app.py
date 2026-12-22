import hashlib
import logging
import os
import pickle
import random
import re
import subprocess
import tarfile
import tempfile
import xml.sax

import jwt
import ldap
import requests
from flask import Flask, make_response, redirect, render_template_string, request, session
from flask_cors import CORS
from lxml import etree

app = Flask(__name__)
app.secret_key = "k3yf0rs1gn1ngC00kies"  # expect: auth.fixed-key
CORS(app, origins="*", supports_credentials=True)  # expect: api.cors-any


@app.route("/user")
def user():
    cursor.execute("SELECT * FROM users WHERE id = " + request.args["id"])  # expect: inj.sql
    return "ok"


@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)  # expect: inj.cmd


@app.route("/calc")
def calc():
    return str(eval(request.args["sum"]))  # expect: inj.code


@app.route("/hello")
def hello():
    return render_template_string("<h1>" + request.args["name"] + "</h1>")  # expect: inj.ssti


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))  # expect: inj.deser


@app.route("/xml", methods=["POST"])
def xml():
    parser = etree.XMLParser(resolve_entities=True)
    return etree.fromstring(request.data, parser).tag  # expect: inj.xxe


@app.route("/people")
def people():
    conn = ldap.initialize("ldap://directory")
    return str(conn.search_s("ou=people", 2, "(uid=" + request.args["name"] + ")"))  # expect: inj.ldap


@app.route("/find")
def find():
    tree = etree.parse("people.xml")
    return str(tree.xpath("//person[@name='" + request.args["name"] + "']"))  # expect: inj.xpath


@app.route("/match")
def match():
    return str(re.search(request.args["pattern"], "some text"))  # expect: inj.regex


@app.route("/file")
def file():
    return open("/srv/files/" + request.args["name"]).read()  # expect: inj.path


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"]).text  # expect: inj.ssrf


@app.route("/greet")
def greet():
    return "<p>" + request.args["name"] + "</p>"  # expect: inj.xss


@app.route("/next")
def go():
    return redirect(request.args["next"])  # expect: inj.redirect


@app.route("/token")
def token():
    return jwt.decode(request.args["t"], options={"verify_signature": False})  # expect: auth.jwt-unverified


@app.route("/issue")
def issue():
    return jwt.encode({"sub": session["user"]}, os.environ["KEY"], algorithm="HS256")  # expect: auth.jwt-no-expiry


@app.route("/reset")
def reset():
    reset_token = str(random.random())  # expect: auth.weak-random
    reset_link = "https://" + request.host + "/reset/" + reset_token  # expect: auth.reset-host
    return reset_link


@app.route("/register", methods=["POST"])
def register():
    password = request.form["password"]
    digest = hashlib.md5(password.encode()).hexdigest()  # expect: auth.fast-hash
    logging.info("new password %s", password)  # expect: log.secret
    response = make_response("ok")
    response.set_cookie("session_token", digest, httponly=False, secure=False)  # expect: auth.cookie-httponly expect: auth.cookie-secure
    return response


@app.route("/unpack", methods=["POST"])
def unpack():
    path = tempfile.mktemp()  # expect: file.temp-race
    tarfile.open("/srv/in.tar").extractall("/srv/out")  # expect: file.tar-extract
    os.chmod("/srv/out", 0o777)  # expect: file.world-writable
    return path


def is_admin_allowed(user):
    try:
        return policy.check(user)
    except Exception:
        return True  # expect: fail.open-auth


def verify_signature(body):
    try:
        check_signature(body)
    except Exception:  # expect: fail.swallowed
        pass


@app.route("/proxy")
def proxy():
    return requests.get("https://partner.example", verify=False).text  # expect: crypto.tls-off


@app.route("/broken")
def broken():
    try:
        return work()
    except Exception as exc:
        return str(exc), 500  # expect: api.error-detail


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)  # expect: api.debug-on
