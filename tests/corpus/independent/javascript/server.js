const express = require("express");
const { exec, execFile } = require("child_process");
const fs = require("fs");
const crypto = require("crypto");
const https = require("https");
const app = express();

app.get("/a", (req, res) => {
  const id = req.query.id;
  db.query("SELECT * FROM users WHERE id = " + id, (e, rows) => res.json(rows)); // EXPECT[SQLI]
});

app.get("/a2", (req, res) => {
  db.query("SELECT * FROM users WHERE id = ?", [req.query.id], (e, rows) => res.json(rows)); // SAFE[SQLI]
});

app.get("/a3", (req, res) => {
  const name = req.query.name;
  db.query(`SELECT * FROM users WHERE name = '${name}'`, (e, rows) => res.json(rows)); // EXPECT[SQLI]
});

app.get("/b", (req, res) => {
  exec("ls " + req.query.dir, (e, out) => res.send(out)); // EXPECT[CMDI]
});

app.get("/b2", (req, res) => {
  execFile("ls", ["-l", "/srv"], (e, out) => res.send(out)); // SAFE[CMDI]
});

app.get("/c", (req, res) => {
  fs.readFile("/srv/data/" + req.query.file, (e, data) => res.send(data)); // EXPECT[PATH-TRAVERSAL]
});

app.get("/c2", (req, res) => {
  fs.readFile("/srv/data/index.html", (e, data) => res.send(data)); // SAFE[PATH-TRAVERSAL]
});

app.get("/d", (req, res) => {
  res.send(String(eval(req.query.code))); // EXPECT[EVAL]
});

app.get("/e", (req, res) => {
  res.redirect(req.query.next); // EXPECT[OPEN-REDIRECT]
});

app.get("/e2", (req, res) => {
  res.redirect("/login"); // SAFE[OPEN-REDIRECT]
});

const agent = new https.Agent({ rejectUnauthorized: false }); // EXPECT[TLS-VERIFY]
const okAgent = new https.Agent({ rejectUnauthorized: true }); // SAFE[TLS-VERIFY]

function sessionToken() {
  const token = Math.random().toString(36); // EXPECT[WEAK-RANDOM]
  return token;
}

function safeToken() {
  const token = crypto.randomBytes(32).toString("hex"); // SAFE[WEAK-RANDOM]
  return token;
}

function jitter() {
  return Math.random() * 100; // SAFE[WEAK-RANDOM]
}

const digest = crypto.createHash("md5").update("x").digest("hex"); // EXPECT[WEAK-CRYPTO]
const strong = crypto.createHash("sha256").update("x").digest("hex"); // SAFE[WEAK-CRYPTO]

const apiSecret = "corpus-js-secret-1a2b3c4d5e"; // EXPECT[HARDCODED-CREDENTIAL]
const fromEnv = process.env.API_SECRET; // SAFE[HARDCODED-CREDENTIAL]

// db.query("SELECT * FROM users WHERE id = " + id)  SAFE[SQLI]
const help = "run exec('ls ' + dir) to list"; // SAFE[CMDI]

app.use((err, req, res, next) => {
  res.status(500).send(err.stack); // EXPECT[INFO-LEAK]
});
