import pg from 'pg';

const pool = new pg.Pool();
export const query = (text: string, values: unknown[]) => pool.query(text, values);
export async function saveEvent(name: string) {
  await pool.query('INSERT INTO events (name) VALUES ($1)', [name]);
}
