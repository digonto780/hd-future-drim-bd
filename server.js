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
const required = ["ADMIN_USERNAME", "ADMIN_PASSWORD", "SESSION_SECRET"];
for (const key of required) if (!process.env[key]) {
  console.error(`Missing ${key}. Copy .env.example to .env and set it.`);
  process.exit(1);
}
const adminHash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS settings (
    id INTEGER PRIMARY KEY CHECK(id=1), site_title TEXT NOT NULL,
    task_name TEXT NOT NULL, task_url TEXT NOT NULL, tutorial_url TEXT NOT NULL,
    wallet_name TEXT NOT NULL, wallet_address TEXT NOT NULL, minimum_amount REAL NOT NULL,
    currency TEXT NOT NULL
  )`);
  db.run(`INSERT OR IGNORE INTO settings
    (id,site_title,task_name,task_url,tutorial_url,wallet_name,wallet_address,minimum_amount,currency)
    VALUES (1,?,?,?,?,?,?,?,?)`,
    ["🇧🇩 HD FUTURE DRIM BD EARNING","VK Surfing","","","Volet","",100,"RUB"]);
  db.run(`CREATE TABLE IF NOT EXISTS withdrawals (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_name TEXT NOT NULL, task_name TEXT NOT NULL,
    amount REAL NOT NULL, method TEXT NOT NULL, wallet_address TEXT NOT NULL,
    note TEXT, status TEXT NOT NULL DEFAULT 'Pending', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({limit:"30kb"}));
app.use(express.urlencoded({extended:false,limit:"30kb"}));
app.use(session({
  store: new SQLiteStore({db:"sessions.sqlite", dir:process.env.SESSION_DIR || "./"}),
  secret:process.env.SESSION_SECRET,
  resave:false, saveUninitialized:false,
  cookie:{httpOnly:true,sameSite:"strict",secure:process.env.NODE_ENV==="production",maxAge:4*60*60*1000}
}));
app.use(express.static(path.join(__dirname,"public")));
const loginLimiter = rateLimit({windowMs:15*60*1000,limit:8,standardHeaders:true,legacyHeaders:false});
const submitLimiter = rateLimit({windowMs:60*60*1000,limit:5,standardHeaders:true,legacyHeaders:false});

function query(sql, params=[]) {
  return new Promise((resolve,reject)=>db.get(sql,params,(e,row)=>e?reject(e):resolve(row)));
}
function all(sql, params=[]) {
  return new Promise((resolve,reject)=>db.all(sql,params,(e,rows)=>e?reject(e):resolve(rows)));
}
function run(sql, params=[]) {
  return new Promise((resolve,reject)=>db.run(sql,params,function(e){e?reject(e):resolve(this)}));
}
function admin(req,res,next){ if(req.session && req.session.admin) return next(); return res.status(401).json({error:"প্রথমে অ্যাডমিন লগইন করুন।"}); }
function csrf(req,res,next){
  const token=req.get("x-csrf-token");
  if(!req.session.csrf || token!==req.session.csrf) return res.status(403).json({error:"নিরাপত্তা যাচাই ব্যর্থ হয়েছে। পেজ রিফ্রেশ করুন।"});
  next();
}
app.get("/api/public",async(req,res)=>{
  try { const s=await query("SELECT site_title,task_name,task_url,tutorial_url,wallet_name,wallet_address,minimum_amount,currency FROM settings WHERE id=1"); res.json(s); }
  catch(e){res.status(500).json({error:"তথ্য লোড করা যায়নি।"});}
});
app.post("/api/withdrawals",submitLimiter,async(req,res)=>{
  const {userName,taskName,amount,method,walletAddress,note}=req.body||{};
  const n=Number(amount);
  if(!userName || userName.length>70 || !taskName || taskName.length>70 ||
     !Number.isFinite(n) || n<=0 || !method || method.length>40 ||
     !walletAddress || walletAddress.length>160 || (note||"").length>500)
    return res.status(400).json({error:"সব তথ্য সঠিকভাবে পূরণ করুন।"});
  try {
    const s=await query("SELECT minimum_amount,currency FROM settings WHERE id=1");
    if(n<s.minimum_amount) return res.status(400).json({error:`সর্বনিম্ন উত্তোলন ${s.minimum_amount} ${s.currency}।`});
    const r=await run("INSERT INTO withdrawals(user_name,task_name,amount,method,wallet_address,note) VALUES(?,?,?,?,?,?)",
      [userName.trim(),taskName.trim(),n,method.trim(),walletAddress.trim(),(note||"").trim()]);
    res.json({ok:true,id:r.lastID,message:"আপনার আবেদন গ্রহণ করা হয়েছে। অ্যাডমিন যাচাই করে আপডেট করবেন।"});
  } catch(e){res.status(500).json({error:"আবেদন জমা হয়নি। পরে আবার চেষ্টা করুন।"});}
});
app.get("/api/csrf",(req,res)=>{
  req.session.csrf=crypto.randomBytes(24).toString("hex");
  res.json({token:req.session.csrf});
});
app.post("/api/admin/login",loginLimiter,async(req,res)=>{
  const {username,password}=req.body||{};
  if(username!==process.env.ADMIN_USERNAME || typeof password!=="string" || !bcrypt.compareSync(password,adminHash))
    return res.status(401).json({error:"ইউজারনেম বা পাসওয়ার্ড সঠিক নয়।"});
  req.session.regenerate(err=>{
    if(err) return res.status(500).json({error:"লগইন করা যায়নি।"});
    req.session.admin=true; req.session.csrf=crypto.randomBytes(24).toString("hex");
    res.json({ok:true,csrf:req.session.csrf});
  });
});
app.post("/api/admin/logout",admin,csrf,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/admin/me",admin,(req,res)=>res.json({ok:true,csrf:req.session.csrf}));
app.get("/api/admin/withdrawals",admin,async(req,res)=>{
  try {res.json(await all("SELECT * FROM withdrawals ORDER BY id DESC LIMIT 300"));}
  catch(e){res.status(500).json({error:"তালিকা পাওয়া যায়নি।"});}
});
app.patch("/api/admin/withdrawals/:id",admin,csrf,async(req,res)=>{
  const allowed=["Pending","Approved","Paid","Rejected"];
  const status=req.body?.status;
  if(!allowed.includes(status)) return res.status(400).json({error:"স্ট্যাটাস সঠিক নয়।"});
  try {const r=await run("UPDATE withdrawals SET status=? WHERE id=?",[status,Number(req.params.id)]);
    if(!r.changes) return res.status(404).json({error:"আবেদন পাওয়া যায়নি।"});
    res.json({ok:true});
  } catch(e){res.status(500).json({error:"আপডেট করা যায়নি।"});}
});
app.put("/api/admin/settings",admin,csrf,async(req,res)=>{
  const x=req.body||{};
  const min=Number(x.minimum_amount);
  if(!x.site_title || !x.task_name || !x.wallet_name || !Number.isFinite(min) || min<=0 ||
     [x.task_url,x.tutorial_url,x.wallet_address].some(v=>typeof v!=="string" || v.length>500))
    return res.status(400).json({error:"সেটিংসের তথ্য যাচাই করুন।"});
  try {
    await run(`UPDATE settings SET site_title=?,task_name=?,task_url=?,tutorial_url=?,wallet_name=?,wallet_address=?,minimum_amount=?,currency=? WHERE id=1`,
      [x.site_title.slice(0,100),x.task_name.slice(0,70),x.task_url,x.tutorial_url,x.wallet_name.slice(0,50),x.wallet_address,min,(x.currency||"RUB").slice(0,8)]);
    res.json({ok:true});
  } catch(e){res.status(500).json({error:"সেটিংস সেভ হয়নি।"});}
});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`HD Future Drim BD running on ${PORT}`));
