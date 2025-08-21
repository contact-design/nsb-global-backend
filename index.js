const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
require('dotenv').config();

const app = express();
app.use(express.json());

// Rate limiter middleware
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100
});
app.use(limiter);

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

// Auth middleware
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Access token missing' });

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: 'Invalid token' });
    req.user = user;
    next();
  });
}

// Admin check
function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ message: 'Admin access required' });
  }
  next();
}

// Register
app.post('/register', async (req, res) => {
  const { email, password, role } = req.body;
  if (!email || !password || !role) {
    return res.status(400).json({ message: 'All fields required' });
  }
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const result = await pool.query(
      'INSERT INTO users (email, password, role) VALUES ($1, $2, $3) RETURNING id, email, role',
      [email, hashedPassword, role]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error(err);
    if (err.code === '23505') {
      return res.status(400).json({ message: 'Email already exists' });
    }
    res.status(500).json({ message: 'Server error' });
  }
});

// Login
app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  try {
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    const user = result.rows[0];
    if (!user) return res.status(404).json({ message: 'User not found' });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(403).json({ message: 'Invalid password' });

    const payload = { id: user.id, role: user.role };
    const accessToken = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '15m' });
    const refreshToken = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '7d' });

    res.json({ accessToken, refreshToken });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Refresh Token
app.post('/refresh-token', (req, res) => {
  const { token } = req.body;
  if (!token) return res.status(401).json({ message: 'Refresh token missing' });

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: 'Invalid refresh token' });
    const newAccessToken = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '15m' });
    res.json({ accessToken: newAccessToken });
  });
});

// Logout
app.post('/logout', (req, res) => {
  res.json({ message: 'Logout successful (client must discard tokens)' });
});

// Protected Route
app.get('/protected', authenticateToken, (req, res) => {
  res.json({ message: '🔒 This is protected data!', user: req.user });
});

// Admin Only
app.get('/admin', authenticateToken, requireAdmin, (req, res) => {
  res.json({ message: '👑 Welcome, Admin!', user: req.user });
});

// 2FA Setup
app.post('/2fa/setup', authenticateToken, async (req, res) => {
  const secret = speakeasy.generateSecret({ name: 'NSB Global Portal 2FA' });
  const qrCode = await qrcode.toDataURL(secret.otpauth_url);

  await pool.query('UPDATE users SET totp_secret = $1 WHERE id = $2', [secret.base32, req.user.id]);

  res.json({ message: '2FA setup complete', secret: secret.base32, qrCode });
});

// 2FA Verify
app.post('/2fa/verify', authenticateToken, async (req, res) => {
  const { token } = req.body;
  const result = await pool.query('SELECT totp_secret FROM users WHERE id = $1', [req.user.id]);
  const secret = result.rows[0]?.totp_secret;

  if (!secret) return res.status(400).json({ message: '2FA not set up yet' });

  const verified = speakeasy.totp.verify({
    secret,
    encoding: 'base32',
    token,
    window: 1
  });

  if (!verified) return res.status(403).json({ message: 'Invalid 2FA token' });

  res.json({ message: '2FA verified ✅' });
});

// Forgot Password (Mock Email)
app.post('/forgot-password', async (req, res) => {
  const { email } = req.body;
  const result = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
  const user = result.rows[0];

  if (!user) return res.status(404).json({ message: 'Email not found' });

  const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '15m' });

  console.log('📧 [MOCK EMAIL]');
  console.log(`To: ${email}`);
  console.log('Subject: Reset Your NSB Global Portal Password');
  console.log('Token:', token);

  res.json({ message: 'Reset token generated (check console)' });
});

// Reset Password
app.post('/reset-password', async (req, res) => {
  const { token, newPassword } = req.body;

  jwt.verify(token, process.env.JWT_SECRET, async (err, user) => {
    if (err) return res.status(403).json({ message: 'Invalid or expired token' });

    const hashed = await bcrypt.hash(newPassword, 10);
    await pool.query('UPDATE users SET password = $1 WHERE id = $2', [hashed, user.id]);

    res.json({ message: 'Password reset successful ✅' });
  });
});

// Start Server
app.listen(5000, () => {
  console.log('✅ Auth service running at http://localhost:5000');
});