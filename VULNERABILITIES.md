# Vulnerabilidades incluidas para el demo de SonarCloud

## Mapa de Vulnerabilidades → Archivos → Endpoints

| OWASP | Regla Sonar | Archivo | Endpoint/Línea | Payload de Demo |
|-------|------------|---------|----------------|-----------------|
| A01 - Broken Access Control (IDOR) | S5122 | `routes/users.js:14` | `GET /users/1` | Cambiar el ID en la URL |
| A01 - Mass Assignment | S3649 | `routes/users.js:29` | `PUT /users/1/update` | `{"role":"admin"}` |
| A01 - Admin Bypass | S2068 | `routes/admin.js:15` | `GET /admin/dashboard` | `?token=admin123` |
| A01 - Path Traversal | S6096 | `routes/files.js:36` | `GET /files/read` | `?name=../../server.js` |
| A02 - MD5 Weak Hash | S4790 | `routes/auth.js:20` | `POST /auth/login` | Ver código fuente |
| A02 - Sensitive Data Exposed | S5122 | `routes/users.js:22` | `GET /users/1` | Devuelve credit_card y SSN |
| A02 - Sensitive Data in Logs | S4792 | `server.js:64` | `POST /api/payment` | Datos de tarjeta en console.log |
| A03 - SQL Injection (Login) | S3649 | `routes/auth.js:20` | `POST /auth/login` | `' OR '1'='1' --` |
| A03 - SQL Injection (Search) | S3649 | `routes/products.js:18` | `GET /products/search` | `' OR '1'='1` |
| A03 - Reflected XSS | S5131 | `routes/products.js:36` | `GET /products/error` | `?msg=<script>alert(1)</script>` |
| A03 - Stored XSS | S5131 | `views/products/detail.ejs:33` | `POST /products/comment` | `<script>alert('stored')</script>` |
| A03 - Command Injection | S4721 | `server.js:52` | `GET /ping` | `?host=localhost%26whoami` |
| A04 - Unrestricted Upload | S2083 | `routes/files.js:51` | `POST /files/upload` | Subir archivo .html con XSS |
| A05 - Hardcoded Secret | S2068 | `server.js:17-18` | — | Ver código fuente |
| A05 - Debug Info Exposed | S4792 | `routes/admin.js:30` | `GET /admin/debug` | Muestra process.env |
| A05 - Insecure Cookie | S5122 | `server.js:34-35` | — | httpOnly:false, secure:false |
| A08 - Remote Code Execution | S1523 | `routes/admin.js:41` | `POST /admin/eval` | `require('os').hostname()` |

## Pasos del Demo

### 1. Escaneo con SonarCloud
```bash
# Configurar sonar-project.properties con tu org y project key
# Subir código a GitHub y conectar SonarCloud
# O ejecutar sonar-scanner localmente
```

### 2. Ver resultados
- SonarCloud detectará las vulnerabilidades marcadas como **Security Hotspots** e **Issues**
- Cada issue tendrá el número de regla (S3649, S4790, etc.)

### 3. Aplicar Sonar AI Fix
- En cada issue, usar el botón "Fix with AI" de SonarCloud
- El AI Fix aplicará las correcciones: queries parametrizadas, bcrypt, helmet, etc.

## Credenciales de prueba
- admin / admin
- alice / password  
- bob / password123
