// ============================================================
// VULNERABILIDADES: A03 SQL Injection (S3649), A02 Weak Crypto (S4790)
// ============================================================

const express = require('express');
const router = express.Router();
const md5 = require('md5');
const { db } = require('../db/database');

// ----------------------------------------------------------------
// [VULN-A03] SQL Injection - S3649
// El usuario puede bypassear autenticación con: ' OR '1'='1' --
// SonarCloud lo detecta como taint desde req.body hasta db.prepare()
// ----------------------------------------------------------------
router.post('/login', (req, res) => {
  const { username, password } = req.body;

  // VULNERABLE: concatenación directa sin parametrizar
  const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${md5(password)}'`; // NOSONAR - S3649
  const user = db.prepare(query).get();

  if (user) {
    req.session.user = { id: user.id, username: user.username, role: user.role };
    res.redirect('/');
  } else {
    res.render('login', { error: 'Invalid credentials' });
  }
});

router.get('/login', (req, res) => {
  res.render('login', { error: null });
});

// ----------------------------------------------------------------
// [VULN-A03] SQL Injection en registro - S3649
// ----------------------------------------------------------------
router.post('/register', (req, res) => {
  const { username, password, email } = req.body;

  // VULNERABLE: input sin sanitizar en query
  const checkQuery = `SELECT * FROM users WHERE username = '${username}'`; // NOSONAR - S3649
  const existing = db.prepare(checkQuery).get();

  if (existing) {
    return res.render('register', { error: 'Username already exists' });
  }

  // [VULN-A02] MD5 es un hash débil para contraseñas - S4790
  const hashedPassword = md5(password); // NOSONAR - S4790

  const insertQuery = `INSERT INTO users (username, password, email) VALUES ('${username}', '${hashedPassword}', '${email}')`; // NOSONAR - S3649
  db.prepare(insertQuery).run();

  res.redirect('/auth/login');
});

router.get('/register', (req, res) => {
  res.render('register', { error: null });
});

router.get('/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/');
});

module.exports = router;
