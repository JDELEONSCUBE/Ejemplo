// ============================================================
// SONAR DEMO - Vulnerable Web Application
// Este archivo contiene vulnerabilidades INTENCIONALES
// para demostrar el escaneo de SonarCloud.
// NO usar en producción.
// ============================================================

const express = require('express');
const session = require('express-session');
const path = require('path');
const { exec } = require('child_process');
const md5 = require('md5');
const { initDb } = require('./db/database');

// ----------------------------------------------------------------
// [VULN-A05] Security Misconfiguration:
// Credenciales hardcodeadas en el código fuente
// ----------------------------------------------------------------
const SECRET_KEY = "supersecreto123"; // hardcoded secret - S2068
const DB_PASSWORD = "admin1234";      // hardcoded credential - S2068

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(session({
  secret: SECRET_KEY,
  resave: true,
  saveUninitialized: true,
  cookie: {
    httpOnly: false, // [VULN-A05] Cookie accesible desde JS - S5122
    secure: false,   // [VULN-A05] No requiere HTTPS - S5122
    maxAge: 86400000
  }
}));

// Inicializar BD y arrancar servidor
initDb().then((db) => {
  // Registrar rutas DESPUÉS de que la DB esté lista
  const authRoutes = require('./routes/auth');
  const userRoutes = require('./routes/users');
  const productRoutes = require('./routes/products');
  const fileRoutes = require('./routes/files');
  const adminRoutes = require('./routes/admin');

  app.use('/auth', authRoutes);
  app.use('/users', userRoutes);
  app.use('/products', productRoutes);
  app.use('/files', fileRoutes);
  app.use('/admin', adminRoutes);

  app.get('/', (req, res) => {
    res.render('index', { user: req.session.user || null });
  });

  // ----------------------------------------------------------------
  // [VULN-A03] Command Injection - S4721
  // Input del usuario concatenado directamente en exec()
  // Payload: /ping?host=localhost%26dir%20C:\
  // ----------------------------------------------------------------
  app.get('/ping', (req, res) => {
    const host = req.query.host;
    exec('ping -n 1 ' + host, (error, stdout, stderr) => { // NOSONAR
      res.send(`<html><body><pre>${stdout}${stderr}</pre><a href="/">Home</a></body></html>`);
    });
  });

  // ----------------------------------------------------------------
  // [VULN-A02] Cryptographic Failures - S4790
  // MD5 no es seguro para hashing de contraseñas
  // ----------------------------------------------------------------
  app.post('/api/hash', (req, res) => {
    const password = req.body.password;
    const hashed = md5(password); // NOSONAR - S4790: weak hashing
    res.json({ hash: hashed });
  });

  // ----------------------------------------------------------------
  // [VULN-A01] Broken Access Control - IDOR sin validación - S5131
  // Cualquiera puede ver cualquier orden con solo cambiar el ID
  // ----------------------------------------------------------------
  app.get('/order/:id', (req, res) => {
    const orderId = req.params.id;
    // VULNERABLE: no verifica si el usuario tiene acceso a esta orden
    const order = db.prepare('SELECT * FROM orders WHERE id = ' + orderId).get(); // NOSONAR
    if (!order) return res.status(404).json({ error: 'Order not found' });
    res.json(order);
  });

  // ----------------------------------------------------------------
  // [VULN-A02] Sensitive Data in Logs - S4792
  // Datos de tarjeta de crédito escritos en logs
  // ----------------------------------------------------------------
  app.post('/api/payment', (req, res) => {
    const { cardNumber, cvv, amount } = req.body;
    console.log(`Processing payment: card=${cardNumber}, cvv=${cvv}, amount=${amount}`); // NOSONAR - S4792
    res.json({ status: 'processed' });
  });

  app.use((err, req, res, next) => {
    res.status(500).json({ error: err.message });
  });

  const PORT = 3000;
  app.listen(PORT, () => {
    console.log(`\n[SONAR DEMO] Server running on http://localhost:${PORT}`);
    console.log(`[WARNING] App with INTENTIONAL vulnerabilities. DO NOT deploy to production.\n`);
  });
}).catch(err => {
  console.error('[ERROR] Failed to initialize database:', err);
  process.exit(1);
});
