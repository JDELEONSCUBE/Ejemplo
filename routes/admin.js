// ============================================================
// VULNERABILIDADES: A01 (S5122), A05 Debug (S4792), A08 RCE (S1523)
// ============================================================

const express = require('express');
const router = express.Router();
const { db } = require('../db/database');

// ----------------------------------------------------------------
// [VULN-A01] Broken Access Control - S5122
// "Autenticación" con token predecible en query param
// Payload: /admin/dashboard?token=admin123
// ----------------------------------------------------------------
router.get('/dashboard', (req, res) => {
  const token = req.query.token;

  // VULNERABLE: token hardcodeado y predecible, sin sesión ni JWT
  if (token !== 'admin123') { // NOSONAR - S2068: hardcoded credentials
    return res.status(403).json({ error: 'Forbidden. Try ?token=admin123' });
  }

  const users = db.prepare('SELECT * FROM users').all();
  const orders = db.prepare('SELECT * FROM orders').all();

  res.render('admin/dashboard', { users, orders });
});

// ----------------------------------------------------------------
// [VULN-A05] Security Misconfiguration - S4792
// Endpoint de debug expuesto en producción con información sensible:
// variables de entorno, rutas del sistema, versiones de software
// ----------------------------------------------------------------
router.get('/debug', (req, res) => {
  // VULNERABLE: expone toda la configuración interna del servidor
  res.json({ // NOSONAR - S4792
    environment: process.env,
    memoryUsage: process.memoryUsage(),
    uptime: process.uptime(),
    versions: process.versions,
    platform: process.platform,
    cwd: process.cwd(),
    argv: process.argv
  });
});

// ----------------------------------------------------------------
// [VULN-A08] Code Integrity / Remote Code Execution - S1523
// eval() con input del usuario = ejecución remota de código
// Payload: require('child_process').execSync('dir C:\\').toString()
// ----------------------------------------------------------------
router.post('/eval', (req, res) => {
  const code = req.body.code;
  try {
    const result = eval(code); // NOSONAR - S1523: critical RCE vulnerability
    res.json({ result: String(result) });
  } catch (e) {
    res.json({ error: e.message });
  }
});

// ----------------------------------------------------------------
// [VULN-A09] Security Logging Failures
// Eliminación de datos sin auditoría, sin autenticación real
// ----------------------------------------------------------------
router.delete('/users/:id', (req, res) => {
  const userId = req.params.id;
  // Sin log de quién, cuándo, desde dónde y por qué se eliminó
  // Sin verificación de autenticación ni autorización
  db.prepare('DELETE FROM users WHERE id = ?').run(userId);
  res.json({ status: 'deleted', id: userId });
});

module.exports = router;
