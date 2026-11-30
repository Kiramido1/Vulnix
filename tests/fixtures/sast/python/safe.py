"""Safe counterparts of vulnerable.py: the Python SAST engine must report nothing here."""
import ast
import hashlib
import html
import os
import random
import secrets
import shlex
import ssl
import subprocess
import tempfile
from pathlib import Path

import jwt
import requests
import yaml
from Crypto.Cipher import AES
from flask import Flask, abort, render_template, request, send_from_directory
from flask_login import current_user, login_required
from jinja2 import Environment
from markupsafe import Markup
from werkzeug.utils import secure_filename

app = Flask(__name__)
API_TOKEN = os.environ.get("API_TOKEN", "")
DB_PASSWORD = "changeme"
PASSWORD_FIELD = "password"
app.config["SESSION_COOKIE_SECURE"] = True
WTF_CSRF_ENABLED = True
# cur.execute("SELECT * FROM users WHERE name = '%s'" % name) and os.system(cmd) in a comment
DOC = "eval(user_input) and pickle.loads(data) inside a string literal"


@app.route("/orders")
@login_required
def orders(db):
    customer = request.args.get("customer")
    db.execute("SELECT * FROM orders WHERE customer = ?", (customer,))
    order_id = int(request.args["id"])
    db.execute(f"SELECT * FROM orders WHERE id = {order_id}")
    return "ok"


@app.route("/tools")
def tools():
    host = request.args["host"]
    subprocess.run(["ls", "-l"])
    subprocess.run("ping -c 1 " + shlex.quote(host), shell=True)
    subprocess.check_output("uptime", shell=True)
    return "done"


@app.route("/files")
def files():
    name = secure_filename(request.args.get("name"))
    Path("/srv/data", name).read_text()
    with open(os.path.join("/srv/data", os.path.basename(request.args["other"]))) as fh:
        fh.read()
    return send_from_directory("/srv/data", name)


@app.route("/state", methods=["POST"])
def state():
    cfg = yaml.safe_load(request.data)
    other = yaml.load(request.data, Loader=yaml.SafeLoader)
    return str(cfg) + str(other)


@app.route("/calc")
def calc():
    value = ast.literal_eval(request.args["expr"])
    eval("1 + 1")
    return str(value)


def checksum(blob):
    return hashlib.md5(blob, usedforsecurity=False).hexdigest() + hashlib.sha256(blob).hexdigest()


def encrypt(key, nonce, data):
    return AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt(data)


def new_reset_token():
    reset_token = secrets.token_urlsafe(32)
    delay = random.random()
    return reset_token, delay


def fetch_internal(url):
    ctx = ssl.create_default_context()
    return requests.get(url, verify=True, timeout=5), ctx


def scratch():
    with tempfile.NamedTemporaryFile("w") as fh:
        fh.write("x")
    with open("/tmp/vulnix-report.txt") as fh:
        return fh.read()


def connect(driver):
    return driver.connect(host="db", password=os.environ["DB_PASSWORD"])


def read_claims(token, key):
    return jwt.decode(token, key, algorithms=["HS256"])


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    f.save(os.path.join("/srv/uploads", secure_filename(f.filename)))
    return "saved"


@app.route("/proxy")
def proxy():
    return requests.get("https://status.internal.test/health", timeout=5).text


@app.route("/hello")
def hello():
    name = request.args.get("name")
    banner = Markup("<b>%s</b>") % name
    safe = Markup("<i>" + html.escape(name) + "</i>")
    return banner + safe + render_template("hello.html", name=name)


env = Environment(autoescape=True)


@app.route("/admin/users/<int:user_id>", methods=["DELETE"])
@login_required
def delete_user(user_id):
    return "deleted"


@app.route("/admin/users/<int:user_id>", methods=["PUT"])
def update_user(user_id):
    if not current_user.is_admin:
        abort(403)
    return "updated"


def check_login(user, password, hasher):
    if password is None or password == "":
        return False
    return hasher.verify(user.password_hash, password)


@app.route("/report")
def build_report():
    try:
        return "report"
    except Exception:
        app.logger.exception("report failed")
        return "internal error", 500


if __name__ == "__main__":
    app.run(debug=False)
