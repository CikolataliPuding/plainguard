import { Pool } from "pg";

const pool = new Pool();

export async function findUser(email: string) {
  const result = await pool.query(`SELECT id, email FROM users WHERE email = '${email}'`);
  return result.rows[0];
}
