// ============================================================
// VULNERABILIDADES: A01 Path Traversal (S6096), A04 Unrestricted Upload
// ============================================================

const express = require('express');
const router = express.Router();
const path = require('path');
const fs = require('fs');
const multer = require('multer');

// ----------------------------------------------------------------
// [VULN-A04] Unrestricted File Upload
// Sin validación de tipo de archivo, extensión ni tamaño
// ----------------------------------------------------------------
const storage = multer.diskStorage({
  destination: './public/uploads/',
  filename: (req, file, cb) => {
    // VULNERABLE: nombre de archivo original sin sanitizar
    // Permite: ../../../server.js, xss.html, shell.php
    cb(null, file.originalname); // NOSONAR - S6096: path traversal via filename
  }
});

const upload = multer({
  storage,
  // Sin fileFilter → acepta cualquier tipo MIME
  // Sin limits → sin restricción de tamaño (Denial of Service)
});

// ----------------------------------------------------------------
// [VULN-A01] Path Traversal - S6096
// Permite leer archivos arbitrarios del sistema
// Payloads:
//   /files/read?name=../../server.js
//   /files/read?name=../../db/demo.db
//   /files/read?name=../../.gitignore
// ----------------------------------------------------------------
router.get('/read', (req, res) => {
  const filename = req.query.name;

  // VULNERABLE: sin normalizar el path ni validar que esté dentro del directorio permitido
  const filePath = path.join('./public/uploads/', filename); // NOSONAR - S6096

  fs.readFile(filePath, 'utf8', (err, data) => {
    if (err) {
      // Error sin sanitizar - puede revelar paths del sistema
      return res.status(404).json({ error: err.message }); // NOSONAR
    }
    res.send(`<html><body><pre style="background:#0f1117;color:#68d391;padding:1rem">${data}</pre><a href="/">Home</a></body></html>`);
  });
});

// ----------------------------------------------------------------
// [VULN-A04] Unrestricted File Upload - S2083
// Subir un .html con XSS y acceder en /uploads/xss.html
// ----------------------------------------------------------------
router.post('/upload', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file provided' });

  // Sin validación de extensión (permite .js, .html, .exe, etc.)
  const fileUrl = '/uploads/' + req.file.originalname;
  res.json({
    status: 'uploaded',
    url: fileUrl,
    filename: req.file.originalname,
    size: req.file.size
  });
});

router.get('/', (req, res) => {
  res.render('files/index');
});

module.exports = router;
