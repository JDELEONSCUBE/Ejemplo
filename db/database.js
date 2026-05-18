// ============================================================
// Database wrapper usando sql.js (WASM - sin compilación nativa)
// Provee la misma API sincrona que better-sqlite3
// ============================================================

const initSqlJs = require('sql.js');
const path = require('path');
const fs = require('fs');

const DB_PATH = path.join(__dirname, 'demo.db');

// sql.js usa WASM, inicialización asíncrona al arrancar
let _db = null;

function getDb() {
  if (!_db) throw new Error('Database not initialized. Call initDb() first.');
  return _db;
}

// Wrapper para que las rutas usen la misma API sincrona
const dbProxy = {
  prepare(sql) {
    return {
      get(...params) {
        const db = getDb();
        const stmt = db.prepare(sql);
        stmt.bind(params);
        if (stmt.step()) {
          const row = stmt.getAsObject();
          stmt.free();
          return row;
        }
        stmt.free();
        return undefined;
      },
      all(...params) {
        const db = getDb();
        const stmt = db.prepare(sql);
        if (params.length > 0) stmt.bind(params);
        const rows = [];
        while (stmt.step()) rows.push(stmt.getAsObject());
        stmt.free();
        return rows;
      },
      run(...params) {
        const db = getDb();
        db.run(sql, params);
        _saveDb();
        return { changes: 1 };
      }
    };
  },
  exec(sql) {
    const db = getDb();
    db.run(sql);
    _saveDb();
  }
};

function _saveDb() {
  const data = _db.export();
  fs.writeFileSync(DB_PATH, Buffer.from(data));
}

async function initDb() {
  const SQL = await initSqlJs();

  if (fs.existsSync(DB_PATH)) {
    const fileBuffer = fs.readFileSync(DB_PATH);
    _db = new SQL.Database(fileBuffer);
  } else {
    _db = new SQL.Database();
    _db.run(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        email TEXT,
        role TEXT DEFAULT 'user',
        credit_card TEXT,
        ssn TEXT
      );
      CREATE TABLE IF NOT EXISTS products (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        description TEXT,
        price REAL,
        stock INTEGER
      );
      CREATE TABLE IF NOT EXISTS orders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        product_id INTEGER,
        quantity INTEGER,
        total REAL,
        status TEXT DEFAULT 'pending'
      );
      CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        product_id INTEGER,
        username TEXT,
        content TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
      );
    `);

    _db.run(`
      INSERT INTO users (username, password, email, role, credit_card, ssn) VALUES
        ('admin', '21232f297a57a5a743894a0e4a801fc3', 'admin@demo.com', 'admin', '4111111111111111', '123-45-6789'),
        ('alice', '6384e2b2184bcbf58eccf10ca7a6563c', 'alice@demo.com', 'user', '4222222222222222', '987-65-4321'),
        ('bob', '42f749ade7f9e195bf475f37a44cafcb', 'bob@demo.com', 'user', '4333333333333333', '111-22-3333');
      INSERT INTO products (name, description, price, stock) VALUES
        ('Laptop Pro', 'High performance laptop', 999.99, 50),
        ('Wireless Mouse', 'Ergonomic wireless mouse', 29.99, 200),
        ('Mechanical Keyboard', 'RGB mechanical keyboard', 89.99, 100);
      INSERT INTO orders (user_id, product_id, quantity, total, status) VALUES
        (1, 1, 1, 999.99, 'completed'),
        (2, 2, 2, 59.98, 'pending'),
        (3, 3, 1, 89.99, 'shipped');
      INSERT INTO comments (product_id, username, content) VALUES
        (1, 'alice', 'Great laptop!'),
        (1, 'bob', 'Very fast, highly recommended');
    `);

    _saveDb();
  }

  console.log('[DB] SQLite initialized via sql.js (WASM)');
  return dbProxy;
}

module.exports = { initDb, db: dbProxy };
