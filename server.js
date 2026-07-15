const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const path = require("path");

const app = express();
app.use(cors());
app.use(express.json({ limit: "6mb" })); // raised so base64 logo/deck uploads fit

// Plain JSON file as the "database" — zero native dependencies, so it
// always installs cleanly. On hosts with an ephemeral filesystem (like
// Render's free tier) this file resets on redeploy/restart, so switch to
// a managed Postgres for anything real (see README.md).
const DB_FILE = path.join(__dirname, "users.json");

function loadUsers() {
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  } catch (e) {
    return [];
  }
}
function saveUsers(users) {
  fs.writeFileSync(DB_FILE, JSON.stringify(users, null, 2));
}

const JWT_SECRET = process.env.JWT_SECRET || "change-this-secret-before-deploying";

function signToken(user) {
  return jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: "30d" });
}

// Fields a user is allowed to set about their own profile.
const PROFILE_FIELDS = [
  "org", "tagline", "city", "founded", "employees", "stage",
  "sectors", "about", "problem", "solution", "traction",
  "website", "linkedin", "logo", "deckFile", "visible",
  "type", "knownFor", "portfolio", "capitalToInvest", "previousInvestments", "people",
];

function toPublicUser(u) {
  const out = { id: u.id, name: u.name, email: u.email, role: u.role, joined: u.createdAt };
  PROFILE_FIELDS.forEach((f) => { out[f] = u[f] !== undefined ? u[f] : null; });
  return out;
}

// Shape a founder account as a "startup card" the frontend directory/map expects.
function toStartupCard(u) {
  return {
    id: u.id,
    source: "user",
    name: u.org || u.name,
    initials: (u.org || u.name || "??").split(" ").filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase(),
    tagline: u.tagline || "",
    sectors: Array.isArray(u.sectors) ? u.sectors : [],
    stage: u.stage || "Pre-seed",
    city: u.city || "",
    founded: u.founded || new Date(u.createdAt).getFullYear(),
    employees: u.employees || "—",
    raised: "—",
    verified: false,
    website: u.website || "",
    linkedin: u.linkedin || "",
    logo: u.logo || null,
    deckFile: u.deckFile || null,
    about: u.about || "",
    problem: u.problem || "",
    solution: u.solution || "",
    traction: u.traction || "",
    funding: [],
    marketTAM: "—", marketSAM: "—", marketSOM: "—",
    founders: [{ name: u.name, role: "Founder", linkedin: u.linkedin || "" }],
  };
}

// Shape an investor account as an "investor card".
function toInvestorCard(u) {
  return {
    id: u.id,
    source: "user",
    name: u.org || u.name,
    initials: (u.org || u.name || "??").split(" ").filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase(),
    type: u.type || "Angel",
    city: u.city || "",
    sectors: Array.isArray(u.sectors) ? u.sectors : [],
    portfolio: u.portfolio ? Number(u.portfolio) || 0 : 0,
    match: 60,
    about: u.about || "",
    website: u.website || "",
    linkedin: u.linkedin || "",
    logo: u.logo || null,
    deckFile: u.deckFile || null,
    knownFor: u.knownFor || "",
    capitalToInvest: u.capitalToInvest || "",
    previousInvestments: u.previousInvestments || "",
    people: [{ name: u.name, role: "Contact", linkedin: u.linkedin || "" }],
  };
}

app.post("/api/signup", (req, res) => {
  const { name, email, password, org, role, linkedin, website, city, sectors } = req.body || {};
  if (!name || !email || !password) {
    return res.status(400).json({ error: "Name, email, and password are required." });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: "Password must be at least 6 characters." });
  }
  const normalizedEmail = String(email).trim().toLowerCase();
  const users = loadUsers();
  if (users.some((u) => u.email === normalizedEmail)) {
    return res.status(400).json({ error: "An account with that email already exists." });
  }
  const user = {
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 8),
    name: name.trim(),
    email: normalizedEmail,
    passwordHash: bcrypt.hashSync(password, 10),
    org: org || "",
    role: role || "founder",
    linkedin: linkedin || "",
    website: website || "",
    city: city || "",
    sectors: Array.isArray(sectors) ? sectors : [],
    visible: req.body.visible !== false, // default true — shown in directory unless explicitly opted out
    createdAt: Date.now(),
  };
  users.push(user);
  saveUsers(users);
  res.json({ token: signToken(user), user: toPublicUser(user) });
});

app.post("/api/signin", (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: "Email and password are required." });
  const users = loadUsers();
  const user = users.find((u) => u.email === String(email).trim().toLowerCase());
  if (!user || !bcrypt.compareSync(password, user.passwordHash)) {
    return res.status(401).json({ error: "Invalid email or password." });
  }
  res.json({ token: signToken(user), user: toPublicUser(user) });
});

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Not signed in." });
  try {
    req.userId = jwt.verify(token, JWT_SECRET).id;
    next();
  } catch (e) {
    return res.status(401).json({ error: "Session expired — please sign in again." });
  }
}

app.get("/api/me", requireAuth, (req, res) => {
  const users = loadUsers();
  const user = users.find((u) => u.id === req.userId);
  if (!user) return res.status(404).json({ error: "Account not found." });
  res.json({ user: toPublicUser(user) });
});

// Update the calling user's own profile (bio fields, sectors, logo, visibility, etc).
app.patch("/api/me/profile", requireAuth, (req, res) => {
  const users = loadUsers();
  const idx = users.findIndex((u) => u.id === req.userId);
  if (idx === -1) return res.status(404).json({ error: "Account not found." });
  const body = req.body || {};

  // Basic size guard on base64 uploads so the JSON file store doesn't blow up.
  if (body.logo && typeof body.logo === "string" && body.logo.length > 1_800_000) {
    return res.status(400).json({ error: "Logo image is too large. Please use an image under ~1.3MB." });
  }
  if (body.deckFile && body.deckFile.dataUrl && body.deckFile.dataUrl.length > 4_500_000) {
    return res.status(400).json({ error: "File is too large. Please use a file under ~3MB." });
  }

  PROFILE_FIELDS.forEach((f) => {
    if (Object.prototype.hasOwnProperty.call(body, f)) users[idx][f] = body[f];
  });
  saveUsers(users);
  res.json({ user: toPublicUser(users[idx]) });
});

app.delete("/api/me", requireAuth, (req, res) => {
  const users = loadUsers();
  const remaining = users.filter((u) => u.id !== req.userId);
  if (remaining.length === users.length) return res.status(404).json({ error: "Account not found." });
  saveUsers(remaining);
  res.json({ success: true });
});

// Public directory listings — only accounts that opted in with visible !== false.
app.get("/api/startups", (req, res) => {
  const users = loadUsers().filter((u) => u.role === "founder" && u.visible !== false && u.org);
  res.json({ startups: users.map(toStartupCard) });
});
app.get("/api/investors", (req, res) => {
  const users = loadUsers().filter((u) => u.role === "investor" && u.visible !== false && u.org);
  res.json({ investors: users.map(toInvestorCard) });
});

// Lightweight city tally for the map (founder accounts only, visible + has a city).
app.get("/api/cities", (req, res) => {
  const users = loadUsers().filter((u) => u.role === "founder" && u.visible !== false && u.city);
  const counts = {};
  users.forEach((u) => {
    const key = u.city.trim();
    counts[key] = (counts[key] || 0) + 1;
  });
  res.json({ counts });
});

app.get("/api/health", (req, res) => res.json({ ok: true, time: Date.now() }));

// Serve the frontend (index.html, right next to server.js) from the same
// service — one Render deployment for both the site and the API, no
// separate static host and no nested folder to upload incorrectly.
const ROOT_DIR = __dirname;
const INDEX_FILE = path.join(ROOT_DIR, "index.html");
if (fs.existsSync(INDEX_FILE)) {
  app.get("/", (req, res) => res.sendFile(INDEX_FILE));
  app.get("*", (req, res, next) => {
    if (req.path.startsWith("/api/")) return next();
    res.sendFile(INDEX_FILE);
  });
} else {
  app.get("/", (req, res) => res.send("Taraqi API is running. (No index.html found next to server.js.)"));
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Taraqi API listening on port ${PORT}`));
