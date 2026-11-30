import sqlite3
import subprocess


def get_user(conn: sqlite3.Connection, name: str):
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


def uptime() -> bytes:
    return subprocess.check_output(["uptime"])
