require("dotenv").config();
const bcrypt = require("bcrypt");
const pool = require("./db");

(async () => {
  try {
    console.log("Starting password hashing process...");

    const users = await pool.query("SELECT id, password FROM users");

    let updated = 0;
    let skipped = 0;

    for (const user of users.rows) {
      const password = String(user.password || "");

      // Skip if already bcrypt hashed
      if (password.startsWith("$2")) {
        skipped++;
        continue;
      }

      const hash = await bcrypt.hash(password, 10);

      await pool.query(
        "UPDATE users SET password = $1 WHERE id = $2",
        [hash, user.id]
      );

      console.log(`Hashed password for user ID ${user.id}`);
      updated++;
    }

    console.log("Password hashing completed.");
    console.log(`Updated: ${updated}`);
    console.log(`Skipped (already hashed): ${skipped}`);

  } catch (err) {
    console.error("Error hashing passwords:", err);
  } finally {
    await pool.end();
    process.exit(0);
  }
})();