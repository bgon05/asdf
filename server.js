const express = require('express');
const cors = require('cors');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const dotenv = require('dotenv');
const path = require('path');

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());
app.use((_req, res, next) => {
  // Prevent stale frontend files during local development.
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.set('Pragma', 'no-cache');
  res.set('Expires', '0');
  next();
});
app.use(
  express.static(__dirname, {
    etag: false,
    lastModified: false,
    setHeaders: (res) => {
      res.set('Cache-Control', 'no-store');
      res.set('Pragma', 'no-cache');
      res.set('Expires', '0');
    },
  })
);

const dbConfig = {
  host: process.env.DB_HOST || 'localhost',
  port: Number(process.env.DB_PORT) || 3306,
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASS || '',
  database: process.env.DB_NAME || 'testDataBase',
};

const APP_PORT = Number(process.env.PORT) || 3000;
let pool;

function describeDbError(err) {
  switch (err.code) {
    case 'ER_ACCESS_DENIED_ERROR':
      return 'MySQL rejected the username/password. Check DB_USER and DB_PASS.';
    case 'ER_DBACCESS_DENIED_ERROR':
      return 'MySQL user does not have permission for this database.';
    case 'ECONNREFUSED':
      return 'Could not reach MySQL. Make sure MySQL is running on the configured host/port.';
    case 'ENOTFOUND':
      return 'MySQL host was not found. Check DB_HOST.';
    default:
      return 'Unexpected MySQL startup error.';
  }
}

function calculateEstimate(serviceType, propertySize) {
  const baseByService = {
    'Lawn Mowing': 45,
    'Landscape Design': 180,
    Mulching: 120,
    'Seasonal Cleanup': 95,
    'Tree Trimming': 140,
  };

  const sizeMultiplier = {
    Small: 1.0,
    Medium: 1.4,
    Large: 1.9,
  };

  const base = baseByService[serviceType] || 75;
  const multiplier = sizeMultiplier[propertySize] || 1.0;
  return Number((base * multiplier).toFixed(2));
}

async function initializeDatabase() {
  const bootstrapConn = await mysql.createConnection({
    host: dbConfig.host,
    port: dbConfig.port,
    user: dbConfig.user,
    password: dbConfig.password,
  });

  try {
    await bootstrapConn.query(
      'CREATE DATABASE IF NOT EXISTS ?? CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci',
      [dbConfig.database]
    );
    await bootstrapConn.query('USE ??', [dbConfig.database]);

    await bootstrapConn.query(`
      CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(150) NOT NULL,
        email VARCHAR(255) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    await bootstrapConn.query(`
      CREATE TABLE IF NOT EXISTS profiles (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL UNIQUE,
        property_size VARCHAR(50),
        services_interested VARCHAR(255),
        address VARCHAR(255),
        phone VARCHAR(20),
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      )
    `);

    await bootstrapConn.query(`
      CREATE TABLE IF NOT EXISTS quotes (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        service_type VARCHAR(100) NOT NULL,
        property_size VARCHAR(50) NOT NULL,
        notes VARCHAR(500),
        estimated_price DECIMAL(10, 2) NOT NULL,
        status VARCHAR(30) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      )
    `);
  } finally {
    await bootstrapConn.end();
  }

  pool = mysql.createPool({
    ...dbConfig,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,
  });

  // Fast-fail on startup if pool cannot connect.
  const checkConn = await pool.getConnection();
  checkConn.release();
}

// Simple in-memory token storage (stores: token -> user_id)
const sessions = new Map();

app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'ls-login.html'));
});

app.get('/favicon.ico', (_req, res) => {
  res.status(204).end();
});

// ===== SIGNUP =====
app.post('/api/signup', async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password) {
    return res.status(400).json({ message: 'Name, email, and password required' });
  }

  try {
    const conn = await pool.getConnection();
    try {
      // Check if email exists
      const [existing] = await conn.execute('SELECT id FROM users WHERE email = ?', [email]);
      if (existing.length > 0) {
        return res.status(409).json({ message: 'Email already registered' });
      }

      // Hash password and insert user
      const hash = await bcrypt.hash(password, 10);
      const [result] = await conn.execute(
        'INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)',
        [name, email, hash]
      );

      res.status(201).json({ message: 'Sign up successful', user_id: result.insertId });
    } finally {
      conn.release();
    }
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ===== LOGIN =====
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ message: 'Email and password required' });
  }

  try {
    const conn = await pool.getConnection();
    try {
      // Get user by email
      const [users] = await conn.execute('SELECT id, name, password_hash FROM users WHERE email = ?', [email]);
      if (users.length === 0) {
        return res.status(401).json({ message: 'Invalid email or password' });
      }

      const user = users[0];
      const passwordMatch = await bcrypt.compare(password, user.password_hash);
      if (!passwordMatch) {
        return res.status(401).json({ message: 'Invalid email or password' });
      }

      // Create session token
      const token = crypto.randomBytes(16).toString('hex');
      sessions.set(token, user.id);

      res.json({ token, user_id: user.id, name: user.name });
    } finally {
      conn.release();
    }
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ===== GET PROFILE =====
app.get('/api/profile/:user_id', async (req, res) => {
  const user_id = Number(req.params.user_id);
  if (!Number.isInteger(user_id) || user_id <= 0) {
    return res.status(400).json({ message: 'Invalid user_id' });
  }

  try {
    const conn = await pool.getConnection();
    try {
      const [profile] = await conn.execute('SELECT * FROM profiles WHERE user_id = ?', [user_id]);
      res.json(profile[0] || {});
    } finally {
      conn.release();
    }
  } catch (err) {
    console.error('Profile fetch error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ===== SAVE PROFILE =====
app.post('/api/profile/:user_id', async (req, res) => {
  const user_id = Number(req.params.user_id);
  if (!Number.isInteger(user_id) || user_id <= 0) {
    return res.status(400).json({ message: 'Invalid user_id' });
  }

  const { property_size, services_interested, address, phone } = req.body || {};

  try {
    const conn = await pool.getConnection();
    try {
      // Check if profile exists
      const [existing] = await conn.execute('SELECT id FROM profiles WHERE user_id = ?', [user_id]);

      if (existing.length > 0) {
        // Update existing profile
        await conn.execute(
          'UPDATE profiles SET property_size = ?, services_interested = ?, address = ?, phone = ? WHERE user_id = ?',
          [property_size, services_interested, address, phone, user_id]
        );
      } else {
        // Create new profile
        await conn.execute(
          'INSERT INTO profiles (user_id, property_size, services_interested, address, phone) VALUES (?, ?, ?, ?, ?)',
          [user_id, property_size, services_interested, address, phone]
        );
      }

      res.json({
        message: 'Profile saved',
        profile: { user_id, property_size, services_interested, address, phone },
      });
    } finally {
      conn.release();
    }
  } catch (err) {
    console.error('Profile save error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ===== QUOTES =====
app.get('/api/quotes/:user_id', async (req, res) => {
  const user_id = Number(req.params.user_id);
  if (!Number.isInteger(user_id) || user_id <= 0) {
    return res.status(400).json({ message: 'Invalid user_id' });
  }

  try {
    const conn = await pool.getConnection();
    try {
      const [quotes] = await conn.execute(
        `SELECT id, service_type, property_size, notes, estimated_price, status, created_at
         FROM quotes WHERE user_id = ? ORDER BY created_at DESC`,
        [user_id]
      );
      res.json(quotes);
    } finally {
      conn.release();
    }
  } catch (err) {
    console.error('Quotes fetch error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

app.post('/api/quotes/:user_id', async (req, res) => {
  const user_id = Number(req.params.user_id);
  if (!Number.isInteger(user_id) || user_id <= 0) {
    return res.status(400).json({ message: 'Invalid user_id' });
  }

  const { service_type, property_size, notes } = req.body || {};
  if (!service_type || !property_size) {
    return res.status(400).json({ message: 'service_type and property_size are required' });
  }

  const estimated_price = calculateEstimate(service_type, property_size);

  try {
    const conn = await pool.getConnection();
    try {
      const [result] = await conn.execute(
        `INSERT INTO quotes (user_id, service_type, property_size, notes, estimated_price)
         VALUES (?, ?, ?, ?, ?)`,
        [user_id, service_type, property_size, notes || '', estimated_price]
      );

      res.status(201).json({
        message: 'Quote submitted',
        quote: {
          id: result.insertId,
          user_id,
          service_type,
          property_size,
          notes: notes || '',
          estimated_price,
          status: 'pending',
        },
      });
    } finally {
      conn.release();
    }
  } catch (err) {
    console.error('Quote submit error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

async function startServer() {
  try {
    await initializeDatabase();
    app.listen(APP_PORT, () => {
      console.log(`Server running on http://localhost:${APP_PORT}`);
      console.log(`MySQL connected at ${dbConfig.host}:${dbConfig.port}, database "${dbConfig.database}"`);
    });
  } catch (err) {
    console.error('Database startup failed.');
    console.error(`Reason: ${describeDbError(err)}`);
    console.error(`MySQL target: ${dbConfig.host}:${dbConfig.port}`);
    console.error(`MySQL user: ${dbConfig.user}`);
    console.error(`MySQL database: ${dbConfig.database}`);
    if (err.code) {
      console.error(`Error code: ${err.code}`);
    }
    console.error(`Raw error: ${err.message}`);
    process.exit(1);
  }
}

startServer();
