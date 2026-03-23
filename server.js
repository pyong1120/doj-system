require("dotenv").config();

const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

const pool = require("./db");
const auth = require("./auth");

const app = express();
const PORT = process.env.PORT || 3000;

/* =====================================
   ENV / CONFIG
===================================== */
const JWT_SECRET = process.env.JWT_SECRET;
const OTP_EXP_MINUTES = Number(process.env.OTP_EXP_MINUTES || 10);
const SMTP_HOST = process.env.SMTP_HOST;
const SMTP_PORT = Number(process.env.SMTP_PORT || 587);
const SMTP_SECURE = String(process.env.SMTP_SECURE).toLowerCase() === "true";
const SMTP_USER = process.env.SMTP_USER;
const SMTP_PASS = process.env.SMTP_PASS;

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);

/* =====================================
   STARTUP LOGS
===================================== */
console.log("Starting DOJ backend...");
console.log("Config loaded:", {
  port: PORT,
  jwtSecretExists: !!JWT_SECRET,
  otpExpMinutes: OTP_EXP_MINUTES,
  smtpConfigured: !!(SMTP_HOST && SMTP_USER && SMTP_PASS),
  allowedOrigins: ALLOWED_ORIGINS.length ? ALLOWED_ORIGINS : "all origins allowed in dev",
});

/* =====================================
   MIDDLEWARE
===================================== */
app.use(
  cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);

      if (ALLOWED_ORIGINS.length === 0) {
        return callback(null, true);
      }

      if (ALLOWED_ORIGINS.includes(origin)) {
        return callback(null, true);
      }

      return callback(new Error("Not allowed by CORS"));
    },
    credentials: true,
  })
);

app.use(express.json({ limit: "2mb" }));

/* =====================================
   EMAIL TRANSPORT
===================================== */
function createTransporter() {
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
    console.warn("SMTP is not fully configured. Email sending will fail.");
  }

  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_SECURE,
    auth: {
      user: SMTP_USER,
      pass: SMTP_PASS,
    },
  });
}

const transporter = createTransporter();

transporter.verify((err, success) => {
  if (err) {
    console.error("SMTP verify failed:", err.message);
  } else {
    console.log("SMTP ready:", success);
  }
});

async function sendOtpEmail(toEmail, otp, subject = "Password Reset OTP") {
  const text =
    `Your OTP is: ${otp}\n` +
    `This code expires in ${OTP_EXP_MINUTES} minutes.\n\n` +
    `If you did not request this, please ignore this email.`;

  const info = await transporter.sendMail({
    from: `DOJ Masterlist <${SMTP_USER}>`,
    to: toEmail,
    subject,
    text,
  });

  console.log("Email sent:", {
    to: toEmail,
    accepted: info.accepted,
    rejected: info.rejected,
    messageId: info.messageId,
  });

  return info;
}

/* =====================================
   HELPERS
===================================== */
function generateOtp() {
  const n = crypto.randomInt(0, 1000000);
  return String(n).padStart(6, "0");
}

function requireJwtSecret(res) {
  if (!JWT_SECRET) {
    res.status(500).json({ message: "JWT_SECRET is not set." });
    return false;
  }
  return true;
}

function pickAny(obj, ...keys) {
  for (const k of keys) {
    if (obj && obj[k] != null && obj[k] !== "") return obj[k];
  }
  return null;
}

function deriveYearFromDate(value) {
  if (!value) return null;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return null;
  return d.getUTCFullYear();
}

function isPositiveId(value) {
  const id = Number(value);
  return Number.isFinite(id) && id > 0;
}

/* =====================================
   BASIC / HEALTH ROUTES
===================================== */
app.get("/", (req, res) => {
  res.send("DOJ Backend Running");
});

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      ok: true,
      message: "Server and database are running",
    });
  } catch (err) {
    console.error("Health check failed:", err);
    res.status(500).json({
      ok: false,
      message: "Database connection failed",
    });
  }
});

app.get("/api/routes-check", (req, res) => {
  res.json({ ok: true, message: "Routes are loading from this server.js" });
});

/* =====================================
   OPTIONAL TEST EMAIL ROUTE
   Protect with env flag:
   ENABLE_TEST_EMAIL_ROUTE=true
===================================== */
app.get("/api/test-email", async (req, res) => {
  try {
    if (String(process.env.ENABLE_TEST_EMAIL_ROUTE).toLowerCase() !== "true") {
      return res.status(404).json({ message: "Route not available." });
    }

    const to = req.query.to || SMTP_USER;
    if (!to) {
      return res.status(500).json({ message: "No recipient email found." });
    }

    const info = await transporter.sendMail({
      from: `DOJ Masterlist <${SMTP_USER}>`,
      to,
      subject: "SMTP Test Email",
      text: "If you received this, SMTP is working.",
    });

    return res.json({
      message: "Test email attempted.",
      accepted: info.accepted,
      rejected: info.rejected,
      response: info.response,
      messageId: info.messageId,
    });
  } catch (e) {
    console.error("Test email failed:", e);
    return res.status(500).json({
      message: "Test email failed",
      error: String(e?.message || e),
    });
  }
});

/* =====================================
   LOGIN
===================================== */
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};

    if (!email || !password) {
      return res.status(400).json({ message: "Email and password required." });
    }

    const result = await pool.query("SELECT * FROM users WHERE email = $1", [email]);

    if (result.rows.length === 0) {
      return res.status(401).json({ message: "Invalid credentials." });
    }

    const user = result.rows[0];
    const ok = await bcrypt.compare(password, user.password);

    if (!ok) {
      return res.status(401).json({ message: "Invalid credentials." });
    }

    if (!requireJwtSecret(res)) return;

    const token = jwt.sign(
      { id: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: "8h" }
    );

    return res.json({
      token,
      user: {
        id: user.id,
        email: user.email,
      },
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

/* =====================================
   FORGOT PASSWORD - SEND OTP
===================================== */
app.post("/api/forgot-password", async (req, res) => {
  try {
    const { email } = req.body || {};

    if (!email) {
      return res.status(400).json({ message: "Email is required." });
    }

    const genericMsg = "If that email exists, we sent an OTP.";

    const userRes = await pool.query(
      "SELECT id, email FROM users WHERE email = $1",
      [email]
    );

    if (userRes.rows.length === 0) {
      return res.json({ message: genericMsg });
    }

    const user = userRes.rows[0];
    const otp = generateOtp();
    const otpHash = await bcrypt.hash(otp, 10);
    const expiresAt = new Date(Date.now() + OTP_EXP_MINUTES * 60 * 1000);

    await pool.query(
      "UPDATE password_reset_otps SET used = TRUE WHERE user_id = $1 AND used = FALSE",
      [user.id]
    );

    await pool.query(
      `INSERT INTO password_reset_otps (user_id, otp_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [user.id, otpHash, expiresAt]
    );

    await sendOtpEmail(user.email, otp, "Password Reset OTP");

    return res.json({ message: genericMsg });
  } catch (err) {
    console.error("Forgot password error:", err);
    return res.status(500).json({
      message: "Server error",
      error: String(err?.message || err),
    });
  }
});

/* =====================================
   VERIFY OTP
===================================== */
app.post("/api/verify-otp", async (req, res) => {
  try {
    const { email, otp } = req.body || {};

    if (!email || !otp) {
      return res.status(400).json({ message: "Email and OTP required." });
    }

    const userRes = await pool.query(
      "SELECT id, email FROM users WHERE email = $1",
      [email]
    );

    if (userRes.rows.length === 0) {
      return res.status(400).json({ message: "Invalid OTP." });
    }

    const user = userRes.rows[0];

    const otpRes = await pool.query(
      `SELECT *
       FROM password_reset_otps
       WHERE user_id = $1 AND used = FALSE
       ORDER BY created_at DESC
       LIMIT 1`,
      [user.id]
    );

    if (otpRes.rows.length === 0) {
      return res.status(400).json({ message: "Invalid OTP." });
    }

    const row = otpRes.rows[0];

    if (row.attempts >= 5) {
      return res.status(429).json({ message: "Too many attempts. Request a new OTP." });
    }

    if (new Date(row.expires_at) < new Date()) {
      return res.status(400).json({ message: "OTP expired." });
    }

    const isOk = await bcrypt.compare(String(otp), row.otp_hash);

    if (!isOk) {
      await pool.query(
        "UPDATE password_reset_otps SET attempts = attempts + 1 WHERE id = $1",
        [row.id]
      );
      return res.status(400).json({ message: "Invalid OTP." });
    }

    await pool.query("UPDATE password_reset_otps SET used = TRUE WHERE id = $1", [row.id]);

    if (!requireJwtSecret(res)) return;

    const resetToken = jwt.sign(
      { userId: user.id, purpose: "password_reset" },
      JWT_SECRET,
      { expiresIn: "10m" }
    );

    return res.json({ resetToken });
  } catch (err) {
    console.error("Verify OTP error:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

/* =====================================
   RESET PASSWORD
===================================== */
app.post("/api/reset-password", async (req, res) => {
  try {
    const { resetToken, newPassword } = req.body || {};

    if (!resetToken || !newPassword) {
      return res.status(400).json({ message: "resetToken and newPassword required." });
    }

    if (!requireJwtSecret(res)) return;

    let payload;
    try {
      payload = jwt.verify(resetToken, JWT_SECRET);
    } catch (e) {
      return res.status(401).json({ message: "Invalid or expired reset token." });
    }

    if (payload.purpose !== "password_reset") {
      return res.status(401).json({ message: "Invalid reset token." });
    }

    if (String(newPassword).length < 8) {
      return res.status(400).json({ message: "Password must be at least 8 characters." });
    }

    const hash = await bcrypt.hash(newPassword, 10);

    await pool.query("UPDATE users SET password = $1 WHERE id = $2", [
      hash,
      payload.userId,
    ]);

    return res.json({ message: "Password updated successfully." });
  } catch (err) {
    console.error("Reset password error:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

/* =====================================
   GET RECORDS BY YEAR
===================================== */
app.get("/api/records/:year", auth, async (req, res) => {
  try {
    const year = Number(req.params.year);

    if (!Number.isFinite(year) || year < 1900) {
      return res.status(400).json({ message: "Invalid year" });
    }

    const includeArchived = req.query.includeArchived === "1";

    const sql = includeArchived
      ? `
          SELECT *
          FROM masterlist_records
          WHERE EXTRACT(YEAR FROM date_received) = $1
          ORDER BY date_received ASC NULLS LAST, id ASC
        `
      : `
          SELECT *
          FROM masterlist_records
          WHERE EXTRACT(YEAR FROM date_received) = $1
            AND archived = FALSE
          ORDER BY date_received ASC NULLS LAST, id ASC
        `;

    const result = await pool.query(sql, [year]);
    return res.json(result.rows);
  } catch (err) {
    console.error("Get records error:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

/* =====================================
   ADD RECORD
===================================== */
app.post("/api/records", auth, async (req, res) => {
  try {
    const r = req.body || {};

    if (!r.ccno || !r.petitioner) {
      return res.status(400).json({ message: "ccno and petitioner are required." });
    }

    const incomingDateReceived = pickAny(r, "dateReceived", "date_received");
    const finalYear =
      deriveYearFromDate(incomingDateReceived) ??
      (r.year != null && r.year !== "" ? Number(r.year) : null);

    if (!finalYear) {
      return res.status(400).json({ message: "dateReceived/date_received is required." });
    }

    const query = `
      INSERT INTO masterlist_records (
        year,
        referral,
        petitioner,
        address,
        ccno,
        court,
        offense,
        sentence,
        date_received,
        date_of_order,
        officer,
        psir_date,
        denial_date,
        withdraw_date,
        cancel_date,
        docket_no,
        classification,
        supervising_officer,
        date_received_ppo,
        probation_starts,
        probation_ends,
        final_termination,
        final_revocation,
        final_extension,
        termination_type,
        termination_revocation,
        extension_probation_period,
        termination_transfer_combined,
        archived,
        created_by
      )
      VALUES (
        $1,$2,$3,$4,$5,$6,$7,$8,
        $9,$10,$11,$12,$13,$14,$15,
        $16,$17,$18,$19,$20,$21,$22,
        $23,$24,$25,$26,$27,$28,$29,$30
      )
      RETURNING *;
    `;

    const values = [
      finalYear,
      pickAny(r, "referral") || null,
      pickAny(r, "petitioner") || null,
      pickAny(r, "address") || null,
      pickAny(r, "ccno") || null,
      pickAny(r, "court") || null,
      pickAny(r, "offense") || null,
      pickAny(r, "sentence") || null,
      pickAny(r, "dateReceived", "date_received") || null,
      pickAny(r, "dateOfOrder", "date_of_order") || null,
      pickAny(r, "officer") || null,
      pickAny(r, "psirDate", "psir_date") || null,
      pickAny(r, "denialDate", "denial_date") || null,
      pickAny(r, "withdrawDate", "withdraw_date") || null,
      pickAny(r, "cancelDate", "cancel_date") || null,
      pickAny(r, "docketNo", "docket_no") || null,
      pickAny(r, "classification") || null,
      pickAny(r, "supervisingOfficer", "supervising_officer") || null,
      pickAny(r, "dateReceivedPPO", "date_received_ppo") || null,
      pickAny(r, "probationStarts", "probation_starts") || null,
      pickAny(r, "probationEnds", "probation_ends") || null,
      pickAny(r, "finalTermination", "final_termination") || null,
      pickAny(r, "finalRevocation", "final_revocation") || null,
      pickAny(r, "finalExtension", "final_extension") || null,
      pickAny(r, "terminationType", "termination_type") || null,
      pickAny(r, "terminationRevocation", "termination_revocation") || null,
      pickAny(r, "extensionProbationPeriod", "extension_probation_period") || null,
      pickAny(r, "terminationTransferCombined", "termination_transfer_combined") || null,
      false,
      req.user?.id || null,
    ];

    const result = await pool.query(query, values);
    return res.json(result.rows[0]);
  } catch (err) {
    console.error("Insert error:", err);
    return res.status(500).json({
      message: "Server error",
      error: String(err?.message || err),
    });
  }
});

/* =====================================
   UPDATE RECORD
===================================== */
app.put("/api/records/:id", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!isPositiveId(id)) {
      return res.status(400).json({ message: "Invalid id" });
    }

    const r = req.body || {};

    if (!r.ccno || !r.petitioner) {
      return res.status(400).json({ message: "ccno and petitioner are required." });
    }

    const current = await pool.query(
      "SELECT year, date_received FROM masterlist_records WHERE id = $1",
      [id]
    );

    if (current.rows.length === 0) {
      return res.status(404).json({ message: "Record not found." });
    }

    const incomingDateReceived = pickAny(r, "dateReceived", "date_received");
    const finalYear =
      deriveYearFromDate(incomingDateReceived) ??
      (r.year != null && r.year !== "" ? Number(r.year) : current.rows[0].year);

    const query = `
      UPDATE masterlist_records SET
        year = $1,
        referral = $2,
        petitioner = $3,
        address = $4,
        ccno = $5,
        court = $6,
        offense = $7,
        sentence = $8,
        date_received = $9,
        date_of_order = $10,
        officer = $11,
        psir_date = $12,
        denial_date = $13,
        withdraw_date = $14,
        cancel_date = $15,
        docket_no = $16,
        classification = $17,
        supervising_officer = $18,
        date_received_ppo = $19,
        probation_starts = $20,
        probation_ends = $21,
        final_termination = $22,
        final_revocation = $23,
        final_extension = $24,
        termination_type = $25,
        termination_revocation = $26,
        extension_probation_period = $27,
        termination_transfer_combined = $28
      WHERE id = $29
      RETURNING *;
    `;

    const values = [
      finalYear,
      pickAny(r, "referral") || null,
      pickAny(r, "petitioner") || null,
      pickAny(r, "address") || null,
      pickAny(r, "ccno") || null,
      pickAny(r, "court") || null,
      pickAny(r, "offense") || null,
      pickAny(r, "sentence") || null,
      pickAny(r, "dateReceived", "date_received") || null,
      pickAny(r, "dateOfOrder", "date_of_order") || null,
      pickAny(r, "officer") || null,
      pickAny(r, "psirDate", "psir_date") || null,
      pickAny(r, "denialDate", "denial_date") || null,
      pickAny(r, "withdrawDate", "withdraw_date") || null,
      pickAny(r, "cancelDate", "cancel_date") || null,
      pickAny(r, "docketNo", "docket_no") || null,
      pickAny(r, "classification") || null,
      pickAny(r, "supervisingOfficer", "supervising_officer") || null,
      pickAny(r, "dateReceivedPPO", "date_received_ppo") || null,
      pickAny(r, "probationStarts", "probation_starts") || null,
      pickAny(r, "probationEnds", "probation_ends") || null,
      pickAny(r, "finalTermination", "final_termination") || null,
      pickAny(r, "finalRevocation", "final_revocation") || null,
      pickAny(r, "finalExtension", "final_extension") || null,
      pickAny(r, "terminationType", "termination_type") || null,
      pickAny(r, "terminationRevocation", "termination_revocation") || null,
      pickAny(r, "extensionProbationPeriod", "extension_probation_period") || null,
      pickAny(r, "terminationTransferCombined", "termination_transfer_combined") || null,
      id,
    ];

    const result = await pool.query(query, values);
    return res.json(result.rows[0]);
  } catch (err) {
    console.error("Update error:", err);
    return res.status(500).json({
      message: "Server error",
      error: String(err?.message || err),
    });
  }
});

/* =====================================
   DELETE RECORD
===================================== */
app.delete("/api/records/:id", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!isPositiveId(id)) {
      return res.status(400).json({ message: "Invalid id" });
    }

    const result = await pool.query(
      "DELETE FROM masterlist_records WHERE id = $1 RETURNING id",
      [id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ message: "Record not found." });
    }

    return res.json({
      message: "Record deleted.",
      id: result.rows[0].id,
    });
  } catch (err) {
    console.error("Delete error:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

/* =====================================
   ARCHIVE / UNARCHIVE RECORD
===================================== */
app.patch("/api/records/:id/archive", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!isPositiveId(id)) {
      return res.status(400).json({ message: "Invalid id" });
    }

    const { archived } = req.body || {};

    const result = await pool.query(
      "UPDATE masterlist_records SET archived = $1 WHERE id = $2 RETURNING *",
      [!!archived, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ message: "Record not found." });
    }

    return res.json(result.rows[0]);
  } catch (err) {
    console.error("Archive error:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

/* =====================================
   404 HANDLER
===================================== */
app.use((req, res) => {
  res.status(404).json({ message: "Route not found" });
});

/* =====================================
   GLOBAL ERROR HANDLER
===================================== */
app.use((err, req, res, next) => {
  console.error("Unhandled error:", err);

  if (err.message === "Not allowed by CORS") {
    return res.status(403).json({ message: "CORS blocked this origin." });
  }

  return res.status(500).json({ message: "Internal server error" });
});

/* =====================================
   SERVER START
===================================== */
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});