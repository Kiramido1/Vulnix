const express = require('express');
const { exec, execSync } = require('child_process');
const fs = require('fs');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const serialize = require('node-serialize');
const yaml = require('js-yaml');
const axios = require('axios');
const multer = require('multer');
const cors = require('cors');
const app = express();

app.get('/users', (req, res) => {
  const id = req.query.id;
  db.query("SELECT * FROM users WHERE id = " + id);
  db.query(`SELECT * FROM users WHERE name = '${name}'`);
});

app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host);
  const cmd = `ls ${dir}`;
  execSync(cmd);
});

app.get('/file', (req, res) => {
  const name = req.params.name;
  fs.readFile('/srv/data/' + name, (err, data) => res.end(data));
  res.sendFile(req.query.path);
});

app.post('/load', (req, res) => {
  const obj = serialize.unserialize(req.body.data);
  const doc = yaml.load(input, { schema: yaml.DEFAULT_UNSAFE_SCHEMA });
});

app.post('/calc', (req, res) => {
  const result = eval(req.body.expr);
  const fn = new Function('a', 'return ' + body);
  setTimeout("refresh(" + delay + ")", 1000);
  vm.runInNewContext(req.body.code, {});
});

const digest = crypto.createHash('md5').update(data).digest('hex');
const cipher = crypto.createCipheriv('des-ecb', key, null);

function makeResetToken() {
  return Math.random().toString(36).slice(2);
}
const sessionId = Math.random().toString(16);

const agent = new https.Agent({ rejectUnauthorized: false });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

function render(message) {
  document.getElementById('out').innerHTML = message;
  document.write('<p>' + location.hash + '</p>');
  el.insertAdjacentHTML('beforeend', message);
  $('#box').html(message);
  this.sanitizer.bypassSecurityTrustHtml(message);
}

app.get('/go', (req, res) => {
  res.redirect(req.query.next);
});

const dbPassword = "Sup3rS3cretValue";
const config = { apiKey: 'AKIA1234567890ABCD' };

function check(token) {
  jwt.verify(token, secret, { algorithms: ['HS256', 'none'] });
  jwt.verify(token, secret, { ignoreExpiration: true });
  return jwt.decode(token);
}

app.get('/cookie', (req, res) => {
  res.cookie('sid', value, { httpOnly: false });
  res.cookie('sid', value, { secure: false, httpOnly: true });
});

app.use(cors({ origin: true, credentials: true }));
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

const upload = multer({ dest: 'uploads/' });

app.use((err, req, res, next) => {
  res.status(500).send(err.stack);
  res.status(500).json({ error: err });
});

function login(user, password) {
  if (password === 'letmein') return true;
}
app.delete('/admin/users/:id', (req, res) => {
  removeUser(1);
});

fs.writeFileSync('/tmp/export.csv', rows);

app.get('/proxy', async (req, res) => {
  const target = req.query.url;
  const r = await axios.get(target);
  fetch(req.body.callback);
});
