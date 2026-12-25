const http = require("http");
const dns = require("dns").promises;
const crypto = require("crypto");
const express = require("express");
const nodemailer = require("nodemailer");

const app = express();
const PORT = process.env.PORT || 3001;
const otps = new Map();

app.use(express.json());
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

app.post("/api/check-email-domain", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const domain = email.split("@")[1];
  if (!domain) return res.status(400).json({ valid: false, error: "Invalid email" });
  try {
    const mx = await dns.resolveMx(domain);
    res.json({ valid: Array.isArray(mx) && mx.length > 0 });
  } catch {
    res.json({ valid: false, error: "Email domain cannot receive mail" });
  }
});

app.post("/api/send-otp", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!email.includes("@")) return res.status(400).json({ ok: false, error: "Invalid email" });
  const code = String(crypto.randomInt(100000, 999999));
  otps.set(email, { code, expires: Date.now() + 10 * 60 * 1000 });
  try {
    await transporter.sendMail({
      from: process.env.SMTP_USER,
      to: email,
      subject: "Your EaseCart verification code",
      text: `Your 6-digit EaseCart code is: ${code}`,
    });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/verify-otp", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const code = String(req.body?.code || "").trim();
  const entry = otps.get(email);
console.log("CHECK:", { email, typed: code, saved: entry?.code, expired: entry ? Date.now() > entry.expires : "no entry" });

  if (!entry || Date.now() > entry.expires || entry.code !== code) {
    return res.status(400).json({ ok: false, error: "Invalid or expired code" });
  }
  otps.delete(email);
  res.json({ ok: true });
});

http.createServer(app).listen(PORT, () => {
  console.log(`Email verifier running on http://localhost:${PORT}`);
});
