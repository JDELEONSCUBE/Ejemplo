// ============================================================
// VULNERABILIDADES: A01 Broken Access Control (S5122), A02 Sensitive Data
// ============================================================

const express = require('express');
const router = express.Router();
const { db } = require('../db/database');

// ----------------------------------------------------------------
// [VULN-A01] IDOR - Insecure Direct Object Reference
// GET /users/1 → muestra datos de cualquier usuario incluyendo
// credit_card, ssn y password hash sin verificar autenticación
// ----------------------------------------------------------------
router.get('/:id', (req, res) => {
  const userId = req.params.id;

  // VULNERABLE: no hay verificación req.session.user.id === userId
  // ni verificación de que el usuario esté autenticado
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);

  if (!user) return res.status(404).json({ error: 'User not found' });

  // [VULN-A02] Expone credit_card, ssn, password hash en la respuesta
  res.json(user); // NOSONAR - S5122: exposes all fields including sensitive PII
});

// ----------------------------------------------------------------
// [VULN-A01] Mass Assignment / Privilege Escalation
// Payload: PUT /users/1/update con body { "role": "admin" }
// Un usuario normal puede darse permisos de admin
// ----------------------------------------------------------------
router.put('/:id/update', (req, res) => {
  const userId = req.params.id;
  const data = req.body; // VULNERABLE: acepta cualquier campo sin whitelist

  // Sin autorización: cualquiera puede actualizar a cualquier usuario
  const fields = Object.keys(data).map(k => `${k} = '${data[k]}'`).join(', '); // NOSONAR - S3649
  const query = `UPDATE users SET ${fields} WHERE id = ${userId}`; // NOSONAR - S3649

  db.prepare(query).run();
  res.json({ status: 'updated', query }); // También expone la query SQL construida
});

// ----------------------------------------------------------------
// [VULN-A07] Missing Rate Limiting / Brute Force
// Sin límite de peticiones para buscar usuarios por email
// ----------------------------------------------------------------
router.get('/find', (req, res) => {
  const email = req.query.email;
  // VULNERABLE: SQLi + sin protección contra enumeración de usuarios
  const user = db.prepare(`SELECT id, username, email FROM users WHERE email = '${email}'`).get(); // NOSONAR - S3649
  res.json(user || { error: 'not found' });
});

module.exports = router;
