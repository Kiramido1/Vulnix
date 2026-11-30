import hashlib
import os
import pickle
import random
import secrets
import sqlite3
import subprocess
import tempfile

import requests
import yaml
from flask import Flask, redirect, render_template_string, request, send_file

app = Flask(__name__)
db = sqlite3.connect("x.db")


@app.route("/a")
def a():
    uid = request.args.get("id")
    query = "SELECT * FROM t WHERE id = " + uid
    return str(db.execute(query).fetchall())  # EXPECT[SQLI]


@app.route("/a2")
def a2():
    uid = request.args.get("id")
    return str(db.execute("SELECT * FROM t WHERE id = ?", (uid,)).fetchall())  # SAFE[SQLI]


@app.route("/a3")
def a3():
    name = request.form["name"]
    sql = "SELECT * FROM t WHERE name = '%s'" % name
    cur = db.cursor()
    cur.execute(sql)  # EXPECT[SQLI]
    return "ok"


@app.route("/a4")
def a4():
    table = "users"
    return str(db.execute(f"SELECT count(*) FROM {table}").fetchall())  # SAFE[SQLI]


@app.route("/a5")
def a5():
    n = int(request.args["n"])
    return str(db.execute(f"SELECT * FROM t LIMIT {n}").fetchall())  # SAFE[SQLI]


@app.route("/b")
def b():
    host = request.args["host"]
    os.system("ping -c1 " + host)  # EXPECT[CMDI]
    return "ok"


@app.route("/b2")
def b2():
    host = request.args["host"]
    subprocess.run(["ping", "-c1", host], check=False)  # SAFE[CMDI]
    return "ok"


@app.route("/b3")
def b3():
    cmd = request.json["cmd"]
    return subprocess.check_output(cmd, shell=True)  # EXPECT[CMDI]


def b4():
    return subprocess.check_output("uptime", shell=True)  # SAFE[CMDI]


@app.route("/c")
def c():
    name = request.args["f"]
    return send_file(os.path.join("/srv/files", name))  # EXPECT[PATH-TRAVERSAL]


@app.route("/c2")
def c2():
    name = os.path.basename(request.args["f"])
    return send_file(os.path.join("/srv/files", name))  # SAFE[PATH-TRAVERSAL]


@app.route("/c3")
def c3():
    with open("/srv/static/index.html") as fh:  # SAFE[PATH-TRAVERSAL]
        return fh.read()


@app.route("/d", methods=["POST"])
def d():
    return str(pickle.loads(request.get_data()))  # EXPECT[DESERIALIZATION]


@app.route("/d2", methods=["POST"])
def d2():
    return str(yaml.safe_load(request.get_data()))  # SAFE[DESERIALIZATION]


@app.route("/d3", methods=["POST"])
def d3():
    return str(yaml.load(request.get_data(), Loader=yaml.Loader))  # EXPECT[DESERIALIZATION]


@app.route("/e")
def e():
    return str(eval(request.args["expr"]))  # EXPECT[EVAL]


@app.route("/f")
def f():
    return requests.get(request.args["url"], timeout=5).text  # EXPECT[SSRF]


@app.route("/f2")
def f2():
    return requests.get("https://api.example.com/status", timeout=5).text  # SAFE[SSRF]


@app.route("/g")
def g():
    return render_template_string("<h1>" + request.args["q"] + "</h1>")  # EXPECT[XSS]


@app.route("/g2")
def g2():
    return render_template_string("<h1>{{ q }}</h1>", q=request.args["q"])  # SAFE[XSS]


def h(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()  # EXPECT[AUTH-WEAK]


def h2(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()  # SAFE[WEAK-HASH]


def i() -> str:
    token = str(random.randint(0, 10**9))  # EXPECT[WEAK-RANDOM]
    return token


def i2() -> str:
    token = secrets.token_urlsafe(32)  # SAFE[WEAK-RANDOM]
    return token


def i3() -> int:
    dice = random.randint(1, 6)  # SAFE[WEAK-RANDOM]
    return dice


def j() -> str:
    return requests.get("https://internal.example", verify=False, timeout=5).text  # EXPECT[TLS-VERIFY]


def k() -> str:
    return tempfile.mktemp()  # EXPECT[TEMPFILE]


def k2() -> str:
    fd, path = tempfile.mkstemp()  # SAFE[TEMPFILE]
    os.close(fd)
    return path


API_TOKEN = "corpus-token-9f8e7d6c5b4a"  # EXPECT[HARDCODED-CREDENTIAL]
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")  # SAFE[HARDCODED-CREDENTIAL]
PASSWORD_FIELD_NAME = "password"  # SAFE[HARDCODED-CREDENTIAL]


@app.route("/l")
def l_():
    return redirect(request.args["next"])  # no label: open redirect is not a claimed Python rule


if __name__ == "__main__":
    app.run(debug=True)  # EXPECT[DEBUG]
