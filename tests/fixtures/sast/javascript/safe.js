const express = require('express');
const { execFile, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const yaml = require('js-yaml');
const axios = require('axios');
const multer = require('multer');
const cors = require('cors');
const app = express();
app.use(requireAuth);

// db.query("SELECT * FROM users WHERE id = " + id); eval(req.body.x)
/* exec('rm -rf ' + req.query.dir); res.redirect(req.query.next) */
const help = "Never call eval(userInput) or db.query('SELECT ' + x) or innerHTML = y";

app.get('/users', (req, res) => {
  const id = req.query.id;
  db.query("SELECT * FROM users WHERE id = ?", [id]);
  db.query('SELECT * FROM users WHERE name = $1 AND org = $2', [req.query.name, org]);
  const sql = "SELECT * FROM " + TABLE_NAME + " WHERE id = ?";
  db.query(sql, [id]);
  db.query(`SELECT * FROM users ORDER BY id LIMIT 10`);
});

app.get('/ping', (req, res) => {
  execFile('ping', ['-c', '1', req.query.host]);
  spawn('ls', ['-la', dir]);
  const match = /^[a-z]+$/.exec(req.query.host);
});

app.get('/file', (req, res) => {
  const name = path.basename(req.params.name);
  fs.readFile(path.join('/srv/data', name), (err, data) => res.end(data));
  fs.readFileSync('./config/default.json');
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.post('/load', (req, res) => {
  const obj = JSON.parse(req.body.data);
  const doc = yaml.load(req.body.doc);
});

app.post('/calc', (req, res) => {
  setTimeout(() => refresh(req.body.delay), 1000);
  setInterval(tick, 500);
  const evaluate = mathjs.evaluate(req.body.expr);
});

const digest = crypto.createHash('sha256').update(data).digest('hex');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);

function makeResetToken() {
  return crypto.randomBytes(32).toString('hex');
}
const sessionId = crypto.randomUUID();
const jitter = Math.random() * 100;
const color = palette[Math.floor(Math.random() * palette.length)];

const agent = new https.Agent({ rejectUnauthorized: true });

function render(message) {
  document.getElementById('out').textContent = message;
  document.getElementById('out').innerHTML = '';
  document.getElementById('out').innerHTML = '<b>ready</b>';
  el.insertAdjacentHTML('beforeend', '<hr>');
  $('#box').text(message);
  $('#box').html('<b>static</b>');
  const html = $('#box').html();
}

app.get('/go', (req, res) => {
  res.redirect('/dashboard');
  res.redirect(302, '/login');
});

const dbPassword = process.env.DB_PASSWORD;
const config = { apiKey: 'changeme', token: '', secret: '<your-secret>', passwordField: 'pwd-input' };
const tokenUrl = "https://auth.example.com/oauth/token";

function check(token) {
  return jwt.verify(token, secret, { algorithms: ['HS256'] });
}

app.get('/cookie', (req, res) => {
  res.cookie('sid', value, { httpOnly: true, secure: true, sameSite: 'strict' });
});

app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

const upload = multer({ dest: 'uploads/', limits: { fileSize: 1048576 }, fileFilter: onlyImages });

app.use((err, req, res, next) => {
  logger.error(err.stack);
  res.status(500).json({ error: 'Internal error' });
});

function login(user, password) {
  return bcrypt.compare(password, user.passwordHash);
}
app.delete('/admin/users/:id', requireAdmin, (req, res) => {
  removeUser(req.params.id);
});

fs.writeFileSync(path.join(os.tmpdir(), name), rows);

app.get('/proxy', async (req, res) => {
  const r = await axios.get('https://api.example.com/v1/status');
  const s = await fetch(`${BASE_URL}/health`);
});
