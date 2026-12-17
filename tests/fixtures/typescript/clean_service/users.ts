import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export async function findUser(email: string) {
  const result = await pool.query("SELECT id, email FROM users WHERE email = $1", [email]);
  return result.rows[0];
}
