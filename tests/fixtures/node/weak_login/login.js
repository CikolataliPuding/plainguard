const crypto = require("crypto");

async function login(db, email, password) {
  const hash = crypto.createHash("md5").update(password).digest("hex");
  const query = "SELECT id FROM users WHERE hash = '" + hash + "' AND email = '" + email + "'";
  return (await db.query(query)).rows[0];
}

module.exports = { login };
