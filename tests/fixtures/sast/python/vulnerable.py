"""Deliberately weak code for the Python SAST tests. Never imported or executed."""
import hashlib
import os
import pickle
import random
import shutil
import ssl
import subprocess as sp
import sys
import tempfile
import traceback
from os import system
from pathlib import Path

import jwt
import requests
import yaml
from Crypto.Cipher import AES, DES
from django.views.decorators.csrf import csrf_exempt
from flask import Flask, render_template_string, send_file
from flask import request as rq
from jinja2 import Environment
from markupsafe import Markup

app = Flask(__name__)
API_TOKEN = "fixture-token-9f8e7d6c5b4a"
app.config["SESSION_COOKIE_SECURE"] = False
WTF_CSRF_ENABLED = False


@app.route("/orders")
def orders(db):
    raw = rq.args.get("customer")
    customer = raw
    query = f"SELECT * FROM orders WHERE customer = '{customer}'"
    db.execute(query)
    db.execute("SELECT * FROM orders WHERE id = %s" % rq.form["id"])
    return "ok"


def report(db, table):
    return db.execute("SELECT count(*) FROM " + table)


@app.route("/tools")
def tools():
    host = rq.args["host"]
    system("ping -c 1 " + host)
    sp.run(f"nslookup {host}", shell=True)
    sp.call(["dig", host])
    return "done"


@app.route("/files")
def files():
    name = rq.args.get("name")
    Path("/srv/data", name).read_text()
    shutil.copy(os.path.join("/srv/data", name), "/srv/out")
    return send_file(name)


@app.route("/state", methods=["POST"])
def state():
    obj = pickle.loads(rq.data)
    cfg = yaml.load(rq.data, Loader=yaml.Loader)
    return str(obj) + str(cfg)


@app.route("/calc")
def calc():
    expr = rq.args["expr"]
    result = eval(expr)
    module = __import__(rq.args["mod"])
    return str(result) + str(module)


def run_plugin(source):
    exec(source)


def checksum(blob):
    return hashlib.md5(blob).hexdigest()


def encrypt(key, data):
    legacy = DES.new(key)
    cipher = AES.new(key, AES.MODE_ECB)
    return legacy, cipher.encrypt(data)


def new_reset_token():
    reset_token = "".join(random.choice("abcdef0123456789") for _ in range(32))
    return reset_token


def fetch_internal(url):
    ctx = ssl._create_unverified_context()
    return requests.get(url, verify=False), ctx


def scratch():
    name = tempfile.mktemp()
    with open("/tmp/vulnix-report.txt", "w") as fh:
        fh.write(name)


def connect(driver):
    return driver.connect(host="db", password="fixture-pass-1a2b3c4d")


def read_claims(token):
    return jwt.decode(token, options={"verify_signature": False})


@app.route("/upload", methods=["POST"])
def upload():
    f = rq.files["file"]
    f.save(os.path.join("/srv/uploads", f.filename))
    return "saved"


@app.route("/proxy")
def proxy():
    target = rq.args.get("url")
    return requests.get(target).text


@app.route("/hello")
def hello():
    name = rq.args.get("name")
    banner = Markup("<b>" + name + "</b>")
    page = render_template_string("<h1>%s</h1>" % name)
    return banner + page


env = Environment(autoescape=False)


@app.route("/admin/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    return "deleted"


def check_login(user, password):
    if user.password == password:
        return True
    return hashlib.sha256(password.encode()).hexdigest() == user.digest


@csrf_exempt
def webhook(request):
    return "ok"


@app.route("/report")
def build_report():
    try:
        return "report"
    except Exception as exc:
        return str(exc), 500


@app.route("/trace")
def trace():
    return traceback.format_exc()


if __name__ == "__main__":
    app.run(debug=True)
    os.system("convert " + sys.argv[1])
