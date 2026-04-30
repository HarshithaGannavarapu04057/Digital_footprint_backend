const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const app = express();
app.use(cors());
app.use(express.json());
const JWT_SECRET = 'digital_footprint_secret_key_2026';
const dbConfig = {
    host: process.env.DB_HOST || 'localhost',
    port: process.env.DB_PORT || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || 'YOUR_LOCAL_PASSWORD',
    database: process.env.DB_NAME || 'DigitalFootprintDB',
    waitForConnections: true,
    connectionLimit: 10
};
const pool = mysql.createPool(dbConfig);
async function testConnection() {
    try {
        const conn = await pool.getConnection();
        console.log('✅ MySQL Connected Successfully');
        conn.release();
    } catch (err) {
        console.error('❌ MySQL Connection Failed:', err.message);
    }
}
testConnection();
function authenticateToken(req, res, next) {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access token required' });
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid or expired token' });
        req.user = user;
        next();
    });
}
app.post('/api/register', async (req, res) => {
    const { user_name, email_id, password } = req.body;
    if (!user_name || !email_id || !password)
        return res.status(400).json({ error: 'All fields required' });
    try {
        const hashed = await bcrypt.hash(password, 10);
        const [result] = await pool.execute(
            'INSERT INTO user (user_name, email_id, password_hash) VALUES (?, ?, ?)',
            [user_name, email_id, hashed]
        );
        res.json({ message: 'User registered successfully', user_id: result.insertId });
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY')
            return res.status(400).json({ error: 'Email already registered' });
        res.status(500).json({ error: err.message });
    }
});
app.post('/api/login', async (req, res) => {
    const { email_id, password } = req.body;
    try {
        const [rows] = await pool.execute('SELECT * FROM user WHERE email_id = ?', [email_id]);
        if (rows.length === 0) return res.status(401).json({ error: 'Invalid credentials' });
        const user = rows[0];
        const valid = await bcrypt.compare(password, user.password_hash);
        if (!valid) return res.status(401).json({ error: 'Invalid credentials' });
        const token = jwt.sign(
            { user_id: user.user_id, email_id: user.email_id, user_name: user.user_name },
            JWT_SECRET, { expiresIn: '24h' }
        );
 res.json({ token, user: { user_id: user.user_id, user_name: user.user_name, email_id: user.email_id } });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.get('/api/dashboard', authenticateToken, async (req, res) => {
    try {
        const [summary] = await pool.execute(
            'SELECT * FROM user_risk_summary WHERE user_id = ?',
            [req.user.user_id]
        );
        const [recentActivities] = await pool.execute(
            `SELECT df.*, op.platform_name, pr.risk_level, pr.risk_description
             FROM digital_footprint df
             JOIN online_platform op ON df.platform_id = op.platform_id
             LEFT JOIN privacy_risk pr ON df.footprint_id = pr.footprint_id
             WHERE df.user_id = ?
             ORDER BY df.activity_time DESC LIMIT 5`,
            [req.user.user_id]
        );
        res.json({ summary: summary[0] || {}, recentActivities });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.get('/api/footprints', authenticateToken, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT df.*, op.platform_name, pr.risk_level, pr.risk_description, pr.risk_id
             FROM digital_footprint df
             JOIN online_platform op ON df.platform_id = op.platform_id
             LEFT JOIN privacy_risk pr ON df.footprint_id = pr.footprint_id
             WHERE df.user_id = ?
             ORDER BY df.activity_time DESC`,
            [req.user.user_id]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.post('/api/footprints', authenticateToken, async (req, res) => {
    const { activity_type, activity_time, platform_id, data_sensitivity } = req.body;
    if (!activity_type || !activity_time || !platform_id)
        return res.status(400).json({ error: 'All fields required' });
    try {
        const [result] = await pool.execute(
            'INSERT INTO digital_footprint (activity_type, activity_time, data_sensitivity, user_id, platform_id) VALUES (?, ?, ?, ?, ?)',
            [activity_type, activity_time, data_sensitivity || 'Medium', req.user.user_id, platform_id]
        );
        let riskLevel = 'Low';
        let riskDesc = 'Minimal data exposure detected';
        if (data_sensitivity === 'High' || ['Post Upload', 'Purchase', 'Profile Update'].includes(activity_type)) {
            riskLevel = 'High';
            riskDesc = `High sensitivity activity: ${activity_type} may expose personal data`;
        } else if (data_sensitivity === 'Medium' || ['Login', 'Message Sent', 'Search Query'].includes(activity_type)) {
            riskLevel = 'Medium';
            riskDesc = `Moderate exposure from ${activity_type} activity`;
        }
        await pool.execute(
            'INSERT INTO privacy_risk (risk_level, risk_description, footprint_id) VALUES (?, ?, ?)',
            [riskLevel, riskDesc, result.insertId]
        );
        res.json({ message: 'Footprint added and risk evaluated', footprint_id: result.insertId });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.delete('/api/footprints/:id', authenticateToken, async (req, res) => {
    try {
        await pool.execute(
            'DELETE FROM digital_footprint WHERE footprint_id = ? AND user_id = ?',
            [req.params.id, req.user.user_id]
        );
        res.json({ message: 'Footprint deleted' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.get('/api/alerts', authenticateToken, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT a.*, pr.risk_level, pr.risk_description
             FROM alert a
             JOIN privacy_risk pr ON a.risk_id = pr.risk_id
             WHERE a.user_id = ?
             ORDER BY a.alert_time DESC`,
            [req.user.user_id]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.put('/api/alerts/:id/read', authenticateToken, async (req, res) => {
    try {
        await pool.execute(
            'UPDATE alert SET is_read = 1 WHERE alert_id = ? AND user_id = ?',
            [req.params.id, req.user.user_id]
        );
        res.json({ message: 'Alert marked as read' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.get('/api/recommendations', authenticateToken, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT r.*, pr.risk_level, pr.risk_description
             FROM recommendation r
             JOIN privacy_risk pr ON r.risk_id = pr.risk_id
             JOIN digital_footprint df ON pr.footprint_id = df.footprint_id
             WHERE df.user_id = ?`,
            [req.user.user_id]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.get('/api/platforms', async (req, res) => {
    try {
        const [rows] = await pool.execute('SELECT * FROM online_platform');
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.get('/api/risks', authenticateToken, async (req, res) => {
    try {
        const [rows] = await pool.execute(
            `SELECT pr.*, df.activity_type, df.activity_time, op.platform_name
             FROM privacy_risk pr
             JOIN digital_footprint df ON pr.footprint_id = df.footprint_id
             JOIN online_platform op ON df.platform_id = op.platform_id
             WHERE df.user_id = ?
             ORDER BY pr.generated_date DESC`,
            [req.user.user_id]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`\n🚀 Server running at http://localhost:${PORT}\n`);
});