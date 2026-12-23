import pg from 'pg';
const pool = new pg.Pool();

export async function recordTick(symbol, price) {
  await pool.query('INSERT INTO ticks (symbol, price) VALUES ($1, $2)', [symbol, price]);
}
