const mysql = require('mysql2/promise');
const pool = mysql.createPool({ host: process.env.DB_HOST, user: 'chat', password: process.env.DB_PASSWORD });

async function saveMessage(userId, room, text) {
  await pool.query('INSERT INTO messages (user_id, room, body) VALUES (?, ?, ?)', [userId, room, text]);
}
module.exports = { saveMessage };
