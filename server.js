require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const db = new sqlite3.Database(process.env.DB_PATH || "./data.sqlite");

const required = [
  "ADMIN_USERNAME",
  "ADMIN_PASSWORD",
  "SESSION_SECRET"
];

for (const key of required) {
  if (!process.env[key]) {
    console.error(`Missing ${key}`);
    process.exit(1);
  }
}

const adminHash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);

function query(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) =>
      err ? reject(err) : resolve(row)
    );
  });
}

function all(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) =>
      err ? reject(err) : resolve(rows)
    );
  });
}

function run(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      err ? reject(err) : resolve(this);
    });
  });
}

// Database setup and migration
async function setupDatabase() {
  await run(`
    CREATE TABLE IF NOT EXISTS settings (
      id INTEGER PRIMARY KEY CHECK(id=1),
      site_title TEXT NOT NULL,
      task_name TEXT NOT NULL,
      task_url TEXT NOT NULL,
      tutorial_url TEXT NOT NULL,
      wallet_name TEXT NOT NULL,
      wallet_address TEXT NOT NULL,
      minimum_amount REAL NOT NULL,
      currency TEXT NOT NULL
    )
  `);

  await run(`
    INSERT OR IGNORE INTO settings
    (id,site_title,task_name,task_url,tutorial_url,
     wallet_name,wallet_address,minimum_amount,currency)
    VALUES (1,?,?,?,?,?,?,?,?)
  `, [
    "🇧🇩 HD FUTURE DRIM BD EARNING",
    "VK Surfing",
    "",
    "",
    "Volet",
    "",
    100,
    "RUB"
  ]);

  await run(`
    CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      task_name TEXT NOT NULL,
      image_url TEXT DEFAULT '',
      task_url TEXT DEFAULT '',
      tutorial_url TEXT DEFAULT '',
      wallet_name TEXT NOT NULL,
      wallet_address TEXT DEFAULT '',
      minimum_amount REAL NOT NULL,
      currency TEXT NOT NULL DEFAULT 'RUB',
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await run(`
    CREATE TABLE IF NOT EXISTS withdrawals (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_name TEXT NOT NULL,
      task_name TEXT NOT NULL,
      amount REAL NOT NULL,
      method TEXT NOT NULL,
      wallet_address TEXT NOT NULL,
      note TEXT,
      status TEXT NOT NULL DEFAULT 'Pending',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Existing database migration
  const columns = await all("PRAGMA table_info(withdrawals)");

  if (!columns.some(c => c.name === "task_id")) {
    await run("ALTER TABLE withdrawals ADD COLUMN task_id INTEGER");
  }

  // Create the first task from existing settings
  const count = await query("SELECT COUNT(*) AS total FROM tasks");

  if (count.total === 0) {
    const s = await query("SELECT * FROM settings WHERE id=1");

    if (s) {
      await run(`
        INSERT INTO tasks
        (task_name,task_url,tutorial_url,wallet_name,
         wallet_address,minimum_amount,currency)
        VALUES (?,?,?,?,?,?,?)
      `, [
        s.task_name,
        s.task_url,
        s.tutorial_url,
        s.wallet_name,
        s.wallet_address,
        s.minimum_amount,
        s.currency
      ]);
    }
  }

  console.log("Database ready");
}

// Security
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use(express.urlencoded({ extended: false, limit: "30kb" }));

app.use(session({
  store: new SQLiteStore({
    db: "sessions.sqlite",
    dir: process.env.SESSION_DIR || "./"
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 4 * 60 * 60 * 1000
  }
}));

app.use(express.static(path.join(__dirname, "public")));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8
});

const submitLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5
});

function admin(req, res, next) {
  if (req.session?.admin) return next();

  res.status(401).json({
    error: "প্রথমে অ্যাডমিন লগইন করুন।"
  });
}

function csrf(req, res, next) {
  const token = req.get("x-csrf-token");

  if (!req.session.csrf || token !== req.session.csrf) {
    return res.status(403).json({
      error: "নিরাপত্তা যাচাই ব্যর্থ হয়েছে।"
    });
  }

  next();
}

function validUrl(value) {
  if (!value) return true;

  try {
    const u = new URL(value);
    return u.protocol === "https:" || u.protocol === "http:";
  } catch {
    return false;
  }
}

// Public website settings
app.get("/api/public", async (req, res) => {
  try {
    const s = await query(
      "SELECT site_title FROM settings WHERE id=1"
    );

    res.json(s);
  } catch {
    res.status(500).json({ error: "তথ্য পাওয়া যায়নি।" });
  }
});

// All active tasks
app.get("/api/tasks", async (req, res) => {
  try {
    const tasks = await all(`
      SELECT id,task_name,image_url,task_url,tutorial_url,
      wallet_name,wallet_address,minimum_amount,currency
      FROM tasks
      WHERE active=1
      ORDER BY id DESC
    `);

    res.json(tasks);
  } catch {
    res.status(500).json({ error: "কাজ লোড করা যায়নি।" });
  }
});

// Submit withdrawal
app.post("/api/withdrawals", submitLimiter, async (req, res) => {
  const {
    userName,
    taskId,
    amount,
    method,
    walletAddress,
    note
  } = req.body || {};

  const n = Number(amount);

  if (
    typeof userName !== "string" ||
    !userName.trim() ||
    userName.length > 70 ||
    !Number.isInteger(Number(taskId)) ||
    !Number.isFinite(n) ||
    n <= 0 ||
    typeof method !== "string" ||
    !method.trim() ||
    method.length > 40 ||
    typeof walletAddress !== "string" ||
    !walletAddress.trim() ||
    walletAddress.length > 160 ||
    (note || "").length > 500
  ) {
    return res.status(400).json({
      error: "সব তথ্য সঠিকভাবে পূরণ করুন।"
    });
  }

  try {
    const task = await query(
      "SELECT * FROM tasks WHERE id=? AND active=1",
      [Number(taskId)]
    );

    if (!task) {
      return res.status(404).json({
        error: "কাজটি পাওয়া যায়নি।"
      });
    }

    if (n < task.minimum_amount) {
      return res.status(400).json({
        error: `সর্বনিম্ন উত্তোলন ${task.minimum_amount} ${task.currency}।`
      });
    }

    const result = await run(`
      INSERT INTO withdrawals
      (task_id,user_name,task_name,amount,method,wallet_address,note)
      VALUES(?,?,?,?,?,?,?)
    `, [
      task.id,
      userName.trim(),
      task.task_name,
      n,
      method.trim(),
      walletAddress.trim(),
      (note || "").trim()
    ]);

    res.json({
      ok: true,
      id: result.lastID,
      message: "Withdraw আবেদন গ্রহণ করা হয়েছে।"
    });

  } catch {
    res.status(500).json({
      error: "আবেদন জমা হয়নি।"
    });
  }
});

// CSRF token
app.get("/api/csrf", (req, res) => {
  req.session.csrf = crypto.randomBytes(24).toString("hex");
  res.json({ token: req.session.csrf });
});

// Admin login
app.post("/api/admin/login", loginLimiter, (req, res) => {
  const { username, password } = req.body || {};

  if (
    username !== process.env.ADMIN_USERNAME ||
    typeof password !== "string" ||
    !bcrypt.compareSync(password, adminHash)
  ) {
    return res.status(401).json({
      error: "ইউজারনেম অথবা পাসওয়ার্ড ভুল।"
    });
  }

  req.session.regenerate(err => {
    if (err) {
      return res.status(500).json({
        error: "লগইন করা যায়নি।"
      });
    }

    req.session.admin = true;
    req.session.csrf = crypto.randomBytes(24).toString("hex");

    res.json({
      ok: true,
      csrf: req.session.csrf
    });
  });
});

app.get("/api/admin/me", admin, (req, res) => {
  res.json({
    ok: true,
    csrf: req.session.csrf
  });
});

// Admin task list
app.get("/api/admin/tasks", admin, async (req, res) => {
  try {
    res.json(await all(
      "SELECT * FROM tasks ORDER BY id DESC"
    ));
  } catch {
    res.status(500).json({ error: "কাজ পাওয়া যায়নি।" });
  }
});

// Add task
app.post("/api/admin/tasks", admin, csrf, async (req, res) => {
  const x = req.body || {};
  const min = Number(x.minimum_amount);

  if (
    typeof x.task_name !== "string" ||
    !x.task_name.trim() ||
    x.task_name.length > 70 ||
    typeof x.wallet_name !== "string" ||
    !x.wallet_name.trim() ||
    !Number.isFinite(min) ||
    min <= 0 ||
    !validUrl(x.image_url) ||
    !validUrl(x.task_url) ||
    !validUrl(x.tutorial_url)
  ) {
    return res.status(400).json({
      error: "কাজের তথ্য সঠিকভাবে পূরণ করুন।"
    });
  }

  try {
    const r = await run(`
      INSERT INTO tasks
      (task_name,image_url,task_url,tutorial_url,
       wallet_name,wallet_address,minimum_amount,currency)
      VALUES(?,?,?,?,?,?,?,?)
    `, [
      x.task_name.trim(),
      x.image_url || "",
      x.task_url || "",
      x.tutorial_url || "",
      x.wallet_name.trim(),
      x.wallet_address || "",
      min,
      (x.currency || "RUB").slice(0, 8)
    ]);

    res.json({ ok: true, id: r.lastID });

  } catch {
    res.status(500).json({ error: "কাজ যোগ করা যায়নি।" });
  }
});

// Edit task
app.put("/api/admin/tasks/:id", admin, csrf, async (req, res) => {
  const x = req.body || {};
  const min = Number(x.minimum_amount);

  if (
    typeof x.task_name !== "string" ||
    !x.task_name.trim() ||
    typeof x.wallet_name !== "string" ||
    !x.wallet_name.trim() ||
    !Number.isFinite(min) ||
    min <= 0 ||
    !validUrl(x.image_url) ||
    !validUrl(x.task_url) ||
    !validUrl(x.tutorial_url)
  ) {
    return res.status(400).json({
      error: "তথ্য যাচাই করুন।"
    });
  }

  try {
    const r = await run(`
      UPDATE tasks SET
      task_name=?,image_url=?,task_url=?,tutorial_url=?,
      wallet_name=?,wallet_address=?,minimum_amount=?,currency=?
      WHERE id=?
    `, [
      x.task_name.trim(),
      x.image_url || "",
      x.task_url || "",
      x.tutorial_url || "",
      x.wallet_name.trim(),
      x.wallet_address || "",
      min,
      (x.currency || "RUB").slice(0, 8),
      Number(req.params.id)
    ]);

    if (!r.changes) {
      return res.status(404).json({
        error: "কাজ পাওয়া যায়নি।"
      });
    }

    res.json({ ok: true });

  } catch {
    res.status(500).json({ error: "পরিবর্তন করা যায়নি।" });
  }
});

// Delete task (soft delete to preserve withdrawal history)
app.delete("/api/admin/tasks/:id", admin, csrf, async (req, res) => {
  try {
    const r = await run(
      "UPDATE tasks SET active=0 WHERE id=? AND active=1",
      [Number(req.params.id)]
    );

    if (!r.changes) {
      return res.status(404).json({
        error: "কাজ পাওয়া যায়নি।"
      });
    }

    res.json({ ok: true });

  } catch {
    res.status(500).json({ error: "কাজ বন্ধ করা যায়নি।" });
  }
});

// Withdrawal list
app.get("/api/admin/withdrawals", admin, async (req, res) => {
  try {
    res.json(await all(`
      SELECT * FROM withdrawals
      ORDER BY id DESC LIMIT 300
    `));
  } catch {
    res.status(500).json({
      error: "আবেদন পাওয়া যায়নি।"
    });
  }
});

// Update withdrawal status
app.patch("/api/admin/withdrawals/:id", admin, csrf, async (req, res) => {
  const allowed = ["Pending", "Approved", "Paid", "Rejected"];
  const status = req.body?.status;

  if (!allowed.includes(status)) {
    return res.status(400).json({
      error: "স্ট্যাটাস সঠিক নয়।"
    });
  }

  try {
    const r = await run(
      "UPDATE withdrawals SET status=? WHERE id=?",
      [status, Number(req.params.id)]
    );

    if (!r.changes) {
      return res.status(404).json({
        error: "আবেদন পাওয়া যায়নি।"
      });
    }

    res.json({ ok: true });

  } catch {
    res.status(500).json({
      error: "আপডেট করা যায়নি।"
    });
  }
});

// Logout
app.post("/api/admin/logout", admin, csrf, (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

// Frontend
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Start server after database setup
setupDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`HD Future Drim BD running on ${PORT}`);
    });
  })
  .catch(err => {
    console.error("Database setup failed:", err);
    process.exit(1);
  });
