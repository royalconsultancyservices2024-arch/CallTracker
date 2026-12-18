require("dotenv").config();
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 5000;
const pool = new Pool({
  host: process.env.PGHOST,
  port: Number(process.env.PGPORT || 5432),
  database: process.env.PGDATABASE,
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
  ssl: process.env.PGSSL === "true"
    ? { rejectUnauthorized: true }
    : undefined
});
app.use(cors());
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));
pool.on("error", e => console.error("PostgreSQL pool error:", e));

async function query(sql, params = []) {
  const client = await pool.connect();
  try {
    await client.query("SET TIME ZONE 'Asia/Kolkata'");
    return await client.query(sql, params);
  } finally { client.release(); }
}
function authenticateToken(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  if (!token) return res.status(401).json({ success:false, message:"Authentication token required" });
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); next(); }
  catch { return res.status(401).json({ success:false, message:"Invalid or expired token" }); }
}
function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") return res.status(403).json({ success:false, message:"Admin access only" });
  next();
}
function requireEmployee(req, res, next) {
  if (req.user?.role !== "employee") return res.status(403).json({ success:false, message:"Employee access only" });
  next();
}
function indiaParts(date = new Date()) {
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone:"Asia/Kolkata", year:"numeric", month:"2-digit", day:"2-digit",
    hour:"2-digit", minute:"2-digit", hourCycle:"h23"
  }).formatToParts(date);
  const o = {}; for (const p of parts) if (p.type !== "literal") o[p.type] = p.value;
  return o;
}
function indiaDate() { const p=indiaParts(); return `${p.year}-${p.month}-${p.day}`; }
function indiaHalfDay() { const p=indiaParts(); const h=+p.hour, m=+p.minute; return h>10 || (h===10 && m>=30); }

app.get("/api/health", (req,res)=>res.json({ success:true, message:"Call Tracker API is running", time:new Date().toISOString() }));
app.get("/api/test-db", async(req,res)=>{
  try { const r=await query("SELECT NOW() AS current_time"); res.json({success:true,message:"Database connected successfully",data:r.rows[0]}); }
  catch(e) { console.error(e); res.status(500).json({success:false,message:"Database connection failed",error:e.message}); }
});

/* Email OTP helpers: Brevo HTTPS API */
async function sendEmailViaBrevo({ to, subject, text }) {
  const apiKey = process.env.BREVO_API_KEY;
  const from = process.env.BREVO_FROM_EMAIL;
  const fromName = process.env.BREVO_FROM_NAME || "Royal Consultancy Services";

  if (!apiKey || !from) {
    const err = new Error("Brevo email service is not configured.");
    err.status = 503;
    throw err;
  }

  let response;
  try {
    response = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        "accept": "application/json",
        "api-key": apiKey,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        sender: { name: fromName, email: from },
        to: [{ email: to }],
        subject,
        textContent: text
      }),
      signal: AbortSignal.timeout(15000)
    });
  } catch (error) {
    console.error("Brevo network error:", error.message);
    const err = new Error("Could not connect to Brevo email service.");
    err.status = 502;
    throw err;
  }

  const responseText = await response.text();

  if (!response.ok) {
    console.error("Brevo API rejected email:", response.status, responseText);
    const err = new Error("Brevo email delivery failed. Check sender and API configuration.");
    err.status = 502;
    throw err;
  }

  console.log("Brevo email accepted:", responseText);
  return responseText;
}
function otpHash(code) {
  return crypto.createHash("sha256").update(`${code}:${process.env.JWT_SECRET || "calltracker"}`).digest("hex");
}

async function issueEmailOtp({ employeeId, email, purpose, employeeName }) {
  // Limit new codes to one per minute and five per hour per employee/purpose.
  const limits = await query(`SELECT COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 minute')::int AS recent_minute,
    COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 hour')::int AS recent_hour
    FROM employee_email_otps WHERE employee_id=$1 AND purpose=$2`, [employeeId, purpose]);
  if (limits.rows[0].recent_minute >= 1 || limits.rows[0].recent_hour >= 5) {
    const err = new Error("Too many OTP requests. Please wait and try again later."); err.status = 429; throw err;
  }

  const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
  const subject = purpose === "register_email"
    ? "Call Tracker - Verify your email"
    : "Call Tracker - Password reset OTP";
  const message = `Hello ${employeeName || "Employee"},\n\nYour Call Tracker verification code is ${code}. It expires in 10 minutes. Do not share this code with anyone.\n\nIf you did not request this, you can ignore this email.`;

  // Send first so an OTP is not stored as active if the provider rejects the email.
  await sendEmailViaBrevo({ to: email, subject, text: message });
  await query(`UPDATE employee_email_otps SET used_at=NOW() WHERE employee_id=$1 AND purpose=$2 AND used_at IS NULL`, [employeeId, purpose]);
  await query(`INSERT INTO employee_email_otps(employee_id,email,purpose,otp_hash,expires_at,attempts,created_at)
    VALUES($1,$2,$3,$4,NOW()+INTERVAL '10 minutes',0,NOW())`, [employeeId, email, purpose, otpHash(code)]);
}

/* Authentication */
app.post("/api/admin/login", async(req,res)=>{
  const {username,password}=req.body;
  if(!username||!password) return res.status(400).json({success:false,message:"Username and password are required"});
  try {
    const r=await query("SELECT * FROM admins WHERE username=$1",[username]);
    if(!r.rows.length || !(await bcrypt.compare(password,r.rows[0].password_hash))) return res.status(401).json({success:false,message:"Invalid username or password"});
    const a=r.rows[0]; const token=jwt.sign({id:a.id,username:a.username,role:"admin"},process.env.JWT_SECRET,{expiresIn:"12h"});
    res.json({success:true,message:"Admin login successful",token,admin:{id:a.id,username:a.username}});
  } catch(e) { console.error("Admin login:",e); res.status(500).json({success:false,message:"Admin login failed"}); }
});
app.post("/api/employee/login", async(req,res)=>{
  const {employee_code,password}=req.body;
  if(!employee_code||!password) return res.status(400).json({success:false,message:"Employee ID and password are required"});
  try {
    const r=await query("SELECT * FROM employees WHERE employee_code=$1 AND active=TRUE",[employee_code]);
    if(!r.rows.length || !(await bcrypt.compare(password,r.rows[0].password_hash))) return res.status(401).json({success:false,message:"Invalid employee ID or password"});
    const e=r.rows[0];
    await query("UPDATE employee_sessions SET active=FALSE,logout_at=CURRENT_TIMESTAMP WHERE employee_id=$1 AND active=TRUE",[e.id]);
    const s=await query("INSERT INTO employee_sessions(employee_id,login_at,last_seen_at,active) VALUES($1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,TRUE) RETURNING id",[e.id]);
    const token=jwt.sign({id:e.id,employee_code:e.employee_code,employee_name:e.employee_name,role:"employee",session_id:s.rows[0].id},process.env.JWT_SECRET,{expiresIn:"12h"});
    res.json({success:true,message:"Employee login successful",token,employee:{id:e.id,employee_code:e.employee_code,employee_name:e.employee_name,mobile:e.mobile,designation:e.designation}});
  } catch(e) { console.error("Employee login:",e); res.status(500).json({success:false,message:"Employee login failed"}); }
});
app.post("/api/admin/logout",authenticateToken,requireAdmin,(req,res)=>res.json({success:true,message:"Admin logged out successfully"}));

/* Admin session management: list active sessions and safely end a selected session. */
app.get("/api/admin/active-sessions", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const result = await query(`SELECT s.id AS session_id, s.employee_id, e.employee_code, e.employee_name,
      s.login_at, s.last_seen_at, s.last_location_at, s.last_latitude, s.last_longitude,
      CASE WHEN s.active=TRUE AND s.last_seen_at >= NOW() - INTERVAL '2 minutes' THEN TRUE ELSE FALSE END AS online
      FROM employee_sessions s
      JOIN employees e ON e.id=s.employee_id
      WHERE s.active=TRUE
      ORDER BY s.login_at DESC`);
    res.json({ success: true, data: result.rows, count: result.rows.length });
  } catch (e) {
    console.error("Load active sessions error:", e);
    res.status(500).json({ success: false, message: "Failed to load active sessions" });
  }
});

app.post("/api/admin/active-sessions/:sessionId/end", authenticateToken, requireAdmin, async (req, res) => {
  const sessionId = Number(req.params.sessionId);
  if (!Number.isSafeInteger(sessionId) || sessionId <= 0) {
    return res.status(400).json({ success: false, message: "Invalid session ID" });
  }
  try {
    const result = await query(`UPDATE employee_sessions
      SET active=FALSE, logout_at=COALESCE(logout_at, CURRENT_TIMESTAMP), last_seen_at=CURRENT_TIMESTAMP,
          last_latitude=NULL, last_longitude=NULL, last_location_at=NULL
      WHERE id=$1 AND active=TRUE
      RETURNING id, employee_id, login_at, logout_at`, [sessionId]);
    if (!result.rows.length) {
      return res.status(404).json({ success: false, message: "Active session not found. It may already have ended." });
    }
    res.json({ success: true, message: "Employee session ended successfully", data: result.rows[0] });
  } catch (e) {
    console.error("End active session error:", e);
    res.status(500).json({ success: false, message: "Failed to end employee session" });
  }
});

app.post("/api/employee/logout",authenticateToken,requireEmployee,async(req,res)=>{
  try { await query("UPDATE employee_sessions SET active=FALSE,logout_at=CURRENT_TIMESTAMP,last_seen_at=CURRENT_TIMESTAMP WHERE id=$1 AND employee_id=$2",[req.user.session_id,req.user.id]); res.json({success:true,message:"Logged out successfully"}); }
  catch(e) { console.error(e); res.status(500).json({success:false,message:"Logout failed"}); }
});

/* Employee profile */
app.get("/api/employee/me",authenticateToken,requireEmployee,async(req,res)=>{
  try {
    const r=await query(`SELECT id,employee_code,employee_name,mobile,designation,active,created_at,
      basic_salary,allowance,aadhaar_number,pan_number,uan_number,date_of_joining,
      bank_name,bank_account_number,ifsc_code,email,email_verified_at,address,blood_group
      FROM employees WHERE id=$1`,[req.user.id]);
    if(!r.rows.length) return res.status(404).json({success:false,message:"Employee not found"});
    res.json({success:true,employee:r.rows[0]});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load employee profile"}); }
});

app.patch("/api/employee/me", authenticateToken, requireEmployee, async (req,res)=>{
  const {mobile,designation,aadhaar_number,date_of_joining,email,address,blood_group}=req.body;
  try {
    const r=await query(`UPDATE employees SET mobile=COALESCE($1,mobile),designation=COALESCE($2,designation),aadhaar_number=COALESCE($3,aadhaar_number),date_of_joining=COALESCE($4,date_of_joining),email=COALESCE($5,email),address=COALESCE($6,address),blood_group=COALESCE($7,blood_group) WHERE id=$8 RETURNING id,employee_code,employee_name,mobile,designation,active,created_at,basic_salary,allowance,aadhaar_number,pan_number,uan_number,date_of_joining,bank_name,bank_account_number,ifsc_code,email,email_verified_at,address,blood_group`,[mobile??null,designation??null,aadhaar_number??null,date_of_joining||null,email??null,address??null,blood_group??null,req.user.id]);
    res.json({success:true,message:"Profile updated successfully",employee:r.rows[0]});
  } catch(e){console.error("Employee profile update:",e);res.status(500).json({success:false,message:"Failed to update profile",error:e.message});}
});

/* Employee location: only sent by the logged-in app with browser permission */
app.post("/api/employee/location",authenticateToken,requireEmployee,async(req,res)=>{
  const {latitude,longitude}=req.body;
  if(latitude===undefined||longitude===undefined||!Number.isFinite(Number(latitude))||!Number.isFinite(Number(longitude))) return res.status(400).json({success:false,message:"Valid latitude and longitude are required"});
  try {
    const s=await query("SELECT id FROM employee_sessions WHERE employee_id=$1 AND active=TRUE ORDER BY login_at DESC LIMIT 1",[req.user.id]);
    if(!s.rows.length) return res.status(400).json({success:false,message:"No active employee session"});
    const sid=s.rows[0].id;
    await query("UPDATE employee_sessions SET last_latitude=$1,last_longitude=$2,last_location_at=CURRENT_TIMESTAMP,last_seen_at=CURRENT_TIMESTAMP WHERE id=$3",[Number(latitude),Number(longitude),sid]);
    await query("INSERT INTO employee_location_logs(employee_id,session_id,latitude,longitude,recorded_at) VALUES($1,$2,$3,$4,CURRENT_TIMESTAMP)",[req.user.id,sid,Number(latitude),Number(longitude)]);
    res.json({success:true,message:"Location updated"});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to update location"}); }
});

app.post("/api/employee/location/stop", authenticateToken, requireEmployee, async (req, res) => {
  try {
    await query(`UPDATE employee_sessions SET last_latitude=NULL,last_longitude=NULL,last_location_at=NULL,last_seen_at=CURRENT_TIMESTAMP
      WHERE id=$1 AND employee_id=$2 AND active=TRUE`, [req.user.session_id, req.user.id]);
    res.json({success:true,message:"GPS tracking marked stopped"});
  } catch (e) {
    console.error("Stop GPS status error:", e);
    res.status(500).json({success:false,message:"Could not update GPS status"});
  }
});

/* Admin master lists */
app.get("/api/admin/employees",authenticateToken,requireAdmin,async(req,res)=>{
  try { const r=await query(`SELECT id,employee_code,employee_name,mobile,designation,basic_salary,allowance,
      aadhaar_number,pan_number,uan_number,date_of_joining,bank_name,bank_account_number,ifsc_code,active,created_at
      FROM employees ORDER BY employee_code`); res.json({success:true,data:r.rows}); }
  catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load employees"}); }
});

app.post("/api/admin/employees", authenticateToken, requireAdmin, async (req, res) => {
  const employee_code = String(req.body.employee_code || "").trim();
  const employee_name = String(req.body.employee_name || "").trim();
  const password = String(req.body.password || "");
  const mobile = String(req.body.mobile || "").trim() || null;
  const designation = String(req.body.designation || "").trim() || null;
  const basic_salary = Number(req.body.basic_salary || 0);
  const allowance = Number(req.body.allowance || 0);

  if (!employee_code || !employee_name) {
    return res.status(400).json({ success: false, message: "Employee ID and employee name are required" });
  }
  if (password.length < 8) {
    return res.status(400).json({ success: false, message: "Initial password must be at least 8 characters" });
  }
  if (!Number.isFinite(basic_salary) || basic_salary < 0 || !Number.isFinite(allowance) || allowance < 0) {
    return res.status(400).json({ success: false, message: "Salary and allowance must be valid non-negative amounts" });
  }

  try {
    const password_hash = await bcrypt.hash(password, 12);
    const result = await query(`INSERT INTO employees
      (employee_code, employee_name, password_hash, mobile, designation, basic_salary, allowance, active)
      VALUES ($1,$2,$3,$4,$5,$6,$7,TRUE)
      RETURNING id, employee_code, employee_name, mobile, designation, basic_salary, allowance, active, created_at`,
      [employee_code, employee_name, password_hash, mobile, designation, basic_salary, allowance]);
    return res.status(201).json({ success: true, message: "Employee created successfully", data: result.rows[0] });
  } catch (e) {
    console.error("Create employee error:", e);
    if (e.code === "23505") return res.status(409).json({ success: false, message: "This Employee ID already exists" });
    return res.status(500).json({ success: false, message: "Failed to create employee" });
  }
});
app.get("/api/admin/paccs",authenticateToken,requireAdmin,async(req,res)=>{
  try { const r=await query("SELECT id,paccs_code,paccs_name,active,created_at FROM paccs ORDER BY paccs_code"); res.json({success:true,data:r.rows}); }
  catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load PACCS"}); }
});

app.put("/api/admin/employees/:id",authenticateToken,requireAdmin,async(req,res)=>{
  const {employee_code,employee_name,mobile,designation,basic_salary,allowance,active,
    aadhaar_number,pan_number,uan_number,date_of_joining,bank_name,bank_account_number,ifsc_code}=req.body;
  if(!String(employee_code||"").trim() || !String(employee_name||"").trim()) {
    return res.status(400).json({success:false,message:"Employee ID and employee name are required"});
  }
  const basic=Number(basic_salary||0), allow=Number(allowance||0);
  if(!Number.isFinite(basic)||!Number.isFinite(allow)||basic<0||allow<0) {
    return res.status(400).json({success:false,message:"Salary and allowance must be valid non-negative amounts"});
  }
  try {
    const r=await query(`UPDATE employees SET employee_code=$1,employee_name=$2,mobile=$3,designation=$4,basic_salary=$5,allowance=$6,active=$7,
      aadhaar_number=$8,pan_number=$9,uan_number=$10,date_of_joining=$11,bank_name=$12,bank_account_number=$13,ifsc_code=$14
      WHERE id=$15 RETURNING id,employee_code,employee_name,mobile,designation,basic_salary,allowance,
      aadhaar_number,pan_number,uan_number,date_of_joining,bank_name,bank_account_number,ifsc_code,active,created_at`,
      [String(employee_code).trim(),String(employee_name).trim(),String(mobile||"").trim()||null,String(designation||"").trim()||null,basic,allow,active===true||active==="true",
      String(aadhaar_number||"").trim()||null,String(pan_number||"").trim()||null,String(uan_number||"").trim()||null,
      date_of_joining||null,String(bank_name||"").trim()||null,String(bank_account_number||"").trim()||null,String(ifsc_code||"").trim().toUpperCase()||null,req.params.id]);
    if(!r.rows.length) return res.status(404).json({success:false,message:"Employee not found"});
    res.json({success:true,message:"Employee updated successfully",data:r.rows[0]});
  } catch(e) {
    console.error("Employee update error:",e);
    if(e.code==="23505") return res.status(409).json({success:false,message:"This Employee ID already exists"});
    res.status(500).json({success:false,message:"Failed to update employee"});
  }
});

app.put("/api/admin/paccs/:id",authenticateToken,requireAdmin,async(req,res)=>{
  const {paccs_code,paccs_name,active}=req.body;
  if(!String(paccs_code||"").trim() || !String(paccs_name||"").trim()) {
    return res.status(400).json({success:false,message:"PACCS code and PACCS name are required"});
  }
  try {
    const r=await query(`UPDATE paccs SET paccs_code=$1,paccs_name=$2,active=$3 WHERE id=$4
      RETURNING id,paccs_code,paccs_name,active,created_at`,
      [String(paccs_code).trim(),String(paccs_name).trim(),active===true||active==="true",req.params.id]);
    if(!r.rows.length) return res.status(404).json({success:false,message:"PACCS not found"});
    res.json({success:true,message:"PACCS updated successfully",data:r.rows[0]});
  } catch(e) {
    console.error("PACCS update error:",e);
    if(e.code==="23505") return res.status(409).json({success:false,message:"This PACCS code already exists"});
    res.status(500).json({success:false,message:"Failed to update PACCS"});
  }
});

/* Permanent assignments: no minimum or maximum PACCS count */
app.get("/api/admin/assignments",authenticateToken,requireAdmin,async(req,res)=>{
  try {
    const r=await query(`SELECT a.id,a.employee_id,e.employee_code,e.employee_name,a.paccs_id,p.paccs_code,p.paccs_name,a.created_at FROM employee_paccs_assignments a JOIN employees e ON e.id=a.employee_id JOIN paccs p ON p.id=a.paccs_id ORDER BY e.employee_code,p.paccs_code`);
    res.json({success:true,data:r.rows});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load assignments"}); }
});
app.post("/api/admin/assignments",authenticateToken,requireAdmin,async(req,res)=>{
  const {employee_id,paccs_id}=req.body;
  if(!employee_id||!paccs_id) return res.status(400).json({success:false,message:"Employee and PACCS are required"});
  try {
    const e=await query("SELECT id FROM employees WHERE id=$1 AND active=TRUE",[employee_id]);
    if(!e.rows.length) return res.status(404).json({success:false,message:"Employee not found"});
    const p=await query("SELECT id FROM paccs WHERE id=$1 AND active=TRUE",[paccs_id]);
    if(!p.rows.length) return res.status(404).json({success:false,message:"PACCS not found"});
    const dup=await query("SELECT id FROM employee_paccs_assignments WHERE paccs_id=$1 LIMIT 1",[paccs_id]);
    if(dup.rows.length) return res.status(400).json({success:false,message:"This PACCS has already been assigned. Remove the existing assignment before assigning it again."});
    const ins=await query("INSERT INTO employee_paccs_assignments(employee_id,paccs_id) VALUES($1,$2) RETURNING *",[employee_id,paccs_id]);
    res.json({success:true,message:"PACCS assigned successfully",data:ins.rows[0]});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to create assignment",error:e.message}); }
});
app.put("/api/admin/assignments/:id",authenticateToken,requireAdmin,async(req,res)=>{
  const {paccs_id}=req.body;
  if(!paccs_id) return res.status(400).json({success:false,message:"PACCS is required"});
  try {
    const current=await query("SELECT id,employee_id,paccs_id FROM employee_paccs_assignments WHERE id=$1",[req.params.id]);
    if(!current.rows.length) return res.status(404).json({success:false,message:"Assignment not found"});
    const p=await query("SELECT id FROM paccs WHERE id=$1 AND active=TRUE",[paccs_id]);
    if(!p.rows.length) return res.status(404).json({success:false,message:"PACCS not found or inactive"});
    const duplicate=await query("SELECT id FROM employee_paccs_assignments WHERE paccs_id=$1 AND id<>$2 LIMIT 1",[paccs_id,req.params.id]);
    if(duplicate.rows.length) return res.status(409).json({success:false,message:"This PACCS is already assigned to another assignment. Remove that assignment first."});
    const r=await query("UPDATE employee_paccs_assignments SET paccs_id=$1 WHERE id=$2 RETURNING *",[paccs_id,req.params.id]);
    res.json({success:true,message:"Assignment updated successfully",data:r.rows[0]});
  } catch(e) { console.error("Assignment update error:",e); res.status(500).json({success:false,message:"Failed to update assignment"}); }
});
app.delete("/api/admin/assignments/:id",authenticateToken,requireAdmin,async(req,res)=>{
  try {
    const a=await query("SELECT employee_id FROM employee_paccs_assignments WHERE id=$1",[req.params.id]);
    if(!a.rows.length) return res.status(404).json({success:false,message:"Assignment not found"});
    await query("DELETE FROM employee_paccs_assignments WHERE id=$1",[req.params.id]);
    res.json({success:true,message:"PACCS assignment removed successfully"});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to remove assignment"}); }
});
app.get("/api/employee/assignments", authenticateToken, requireEmployee, async (req, res) => {
  try {
const search = String(req.query.search || "").trim();
    const r = await query(
      `SELECT
         a.id,
         a.paccs_id,
         p.paccs_code,
         p.paccs_name,
         (
           SELECT COUNT(*)::int
           FROM cheque_pending cp
           WHERE cp.paccs_id = p.id
             AND cp.status = 'Pending'
         ) AS pending_cheque_count
       FROM employee_paccs_assignments a
       JOIN paccs p ON p.id = a.paccs_id
       WHERE a.employee_id = $1
         AND p.active = TRUE
       ORDER BY p.paccs_code`,
      [req.user.id]
    );

    console.log("EMPLOYEE ID:", req.user.id);
    console.log("EMPLOYEE ASSIGNMENTS:", JSON.stringify(r.rows));
    console.log("ASSIGNMENT COUNT:", r.rows.length);

    res.json({
      success: true,
      assignments: r.rows,
      count: r.rows.length
    });
  } catch (e) {
    console.error("Failed to load assigned PACCS:", e);
    res.status(500).json({
      success: false,
      message: "Failed to load assigned PACCS",
      error: e.message
    });
  }
});
/* Calls */
app.get("/api/employee/calls/today",authenticateToken,requireEmployee,async(req,res)=>{
  try {
    const r=await query(`SELECT cl.id,cl.call_id,cl.call_date,cl.call_time,cl.paccs_id,p.paccs_code,p.paccs_name,cl.reason,cl.remarks,cl.call_status,cl.complaint_status,cl.latitude,cl.longitude FROM call_logs cl JOIN paccs p ON p.id=cl.paccs_id WHERE cl.employee_id=$1 AND cl.call_date=CURRENT_DATE ORDER BY cl.call_time DESC`,[req.user.id]);
    res.json({success:true,calls:r.rows});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load today's calls"}); }
});
app.post("/api/employee/calls",authenticateToken,requireEmployee,async(req,res)=>{
  const {paccs_id,reason,remarks,call_status,latitude,longitude}=req.body;
  if(!paccs_id||!reason) return res.status(400).json({success:false,message:"PACCS and reason are required"});
  let client;
  let transactionOpen=false;
  try {
    client=await pool.connect();
    await client.query("SET TIME ZONE 'Asia/Kolkata'");
    await client.query("BEGIN");
    transactionOpen=true;
    // Serialize same-employee call submissions to make the daily limit race-safe.
    await client.query("SELECT pg_advisory_xact_lock($1::bigint)",[Number(req.user.id)]);
    const daily=await client.query("SELECT COUNT(*)::int AS count FROM call_logs WHERE employee_id=$1 AND call_date=CURRENT_DATE",[req.user.id]);
    if(Number(daily.rows[0].count)>=2){
      await client.query("ROLLBACK");transactionOpen=false;
      return res.status(429).json({success:false,message:"Daily call limit reached. You can log a maximum of 2 calls per day."});
    }
    const as=await client.query("SELECT id FROM employee_paccs_assignments WHERE employee_id=$1 AND paccs_id=$2",[req.user.id,paccs_id]);
    if(!as.rows.length){await client.query("ROLLBACK");transactionOpen=false;return res.status(403).json({success:false,message:"This PACCS is not assigned to you"});}
    const callLatitude=Number(latitude),callLongitude=Number(longitude);
    if(latitude===undefined||longitude===undefined||!Number.isFinite(callLatitude)||!Number.isFinite(callLongitude)||Math.abs(callLatitude)>90||Math.abs(callLongitude)>180){
      await client.query("ROLLBACK");transactionOpen=false;
      return res.status(400).json({success:false,message:"Please capture a valid GPS location at the call site before saving."});
    }
    const dayStatus=indiaHalfDay()?"Half Day":"Full Day";
    const seq=await client.query("SELECT nextval('call_number_seq') AS number");
    const callId=`CALL-${indiaDate().replace(/-/g,"")}-${String(Number(seq.rows[0].number)).padStart(6,"0")}`;
    const r=await client.query(`INSERT INTO call_logs(call_id,employee_id,paccs_id,assignment_id,call_date,call_time,reason,remarks,call_status,complaint_status,latitude,longitude) VALUES($1,$2,$3,NULL,CURRENT_DATE,CURRENT_TIMESTAMP,$4,$5,$6,'Open',$7,$8) RETURNING *`,[callId,req.user.id,paccs_id,reason,remarks||"",call_status||"Open",callLatitude,callLongitude]);
    await client.query(`INSERT INTO attendance_daily(employee_id,work_date,first_call_at,day_status) VALUES($1,CURRENT_DATE,CURRENT_TIMESTAMP,$2) ON CONFLICT(employee_id,work_date) DO UPDATE SET day_status=CASE WHEN attendance_daily.day_status='Half Day' THEN 'Half Day' ELSE EXCLUDED.day_status END`,[req.user.id,dayStatus]);
    await client.query("COMMIT");transactionOpen=false;
    res.json({success:true,message:"Call saved successfully",call_id:callId,day_status:dayStatus,data:r.rows[0],daily_call_count:Number(daily.rows[0].count)+1,daily_call_limit:2});
  } catch(e) {
    if(client&&transactionOpen){try{await client.query("ROLLBACK")}catch(rollbackError){console.error("Call rollback failed:",rollbackError.message)}}
    console.error("Employee call save error:",e);
    res.status(500).json({success:false,message:"Failed to save call"});
  } finally { if(client)client.release(); }
});


app.patch("/api/employee/calls/:id/close", authenticateToken, requireEmployee, async (req, res) => {
  try {
    const closureReason = String(req.body?.closure_reason || "").trim();
    const closureRemarks = String(req.body?.closure_remarks || req.body?.solution || "").trim();

    if (!closureReason || !closureRemarks) {
      return res.status(400).json({
        success: false,
        message: "Close reason and solution are required"
      });
    }

    await query(`
      ALTER TABLE call_logs
      ADD COLUMN IF NOT EXISTS closure_reason TEXT,
      ADD COLUMN IF NOT EXISTS closure_remarks TEXT
    `);

    const result = await query(`
      UPDATE call_logs
      SET complaint_status = 'Closed',
          call_status = 'Closed',
          closure_reason = $1,
          closure_remarks = $2
      WHERE id = $3 AND employee_id = $4
      RETURNING id, call_id, complaint_status, call_status,
                closure_reason, closure_remarks
    `, [closureReason, closureRemarks, req.params.id, req.user.id]);

    if (!result.rows.length) {
      return res.status(404).json({
        success: false,
        message: "Call not found for this employee"
      });
    }

    res.json({
      success: true,
      message: "Call closed successfully",
      data: result.rows[0]
    });

  } catch (e) {
    console.error("Close call error:", e);
    res.status(500).json({
      success: false,
      message: "Unable to close call"
    });
  }
});


/* Reports: admin sees all; employee sees their own calls only */
app.get("/api/admin/call-reports",authenticateToken,requireAdmin,async(req,res)=>{
  const {from_date,to_date,employee_id,paccs_id}=req.query;const where=[`LOWER(COALESCE(NULLIF(TRIM(cl.call_status),''),NULLIF(TRIM(cl.complaint_status),''),'open')) NOT IN ('closed','completed')`],vals=[];let n=1;
  if(from_date){where.push(`cl.call_date >= $${n++}`);vals.push(from_date)}
  if(to_date){where.push(`cl.call_date <= $${n++}`);vals.push(to_date)}
  if(employee_id){where.push(`cl.employee_id = $${n++}`);vals.push(employee_id)}
  if(paccs_id){where.push(`cl.paccs_id = $${n++}`);vals.push(paccs_id)}
  try {
    const r=await query(`SELECT cl.id,cl.call_id,cl.call_date,cl.call_time,e.employee_code,e.employee_name,p.paccs_code,p.paccs_name,cl.reason,cl.remarks,cl.call_status,cl.complaint_status,cl.latitude,cl.longitude FROM call_logs cl JOIN employees e ON e.id=cl.employee_id JOIN paccs p ON p.id=cl.paccs_id ${where.length?'WHERE '+where.join(' AND '):''} ORDER BY cl.call_date DESC,cl.call_time DESC`,vals);
    res.json({success:true,data:r.rows,count:r.rows.length});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load call reports"}); }
});

/* Employee Open Calls */
app.get("/api/employee/calls/open", authenticateToken, requireEmployee, async (req, res) => {
  try {
    const result = await query(`
      SELECT
        cl.id,
        cl.call_id,
        cl.call_date,
        cl.call_time,
        p.paccs_code,
        p.paccs_name,
        cl.reason,
        cl.remarks,
        cl.call_status,
        cl.complaint_status
      FROM call_logs cl
      JOIN paccs p ON p.id = cl.paccs_id
      WHERE cl.employee_id = $1
        AND COALESCE(
          NULLIF(LOWER(TRIM(cl.call_status)), ''),
          NULLIF(LOWER(TRIM(cl.complaint_status)), ''),
          'open'
        ) = 'open'
      ORDER BY cl.call_date DESC, cl.call_time DESC
    `, [req.user.id]);

    res.json({
      success: true,
      data: result.rows,
      count: result.rows.length
    });
  } catch (e) {
    console.error("Employee open calls error:", e);
    res.status(500).json({
      success: false,
      message: "Failed to load open calls"
    });
  }
});

app.get("/api/employee/reports",authenticateToken,requireEmployee,async(req,res)=>{
  const {from_date,to_date,paccs_id}=req.query;const where=["cl.employee_id=$1",`LOWER(COALESCE(NULLIF(TRIM(cl.call_status),''),NULLIF(TRIM(cl.complaint_status),''),'open')) NOT IN ('closed','completed')`],vals=[req.user.id];let n=2;
  if(from_date){where.push(`cl.call_date >= $${n++}`);vals.push(from_date)}
  if(to_date){where.push(`cl.call_date <= $${n++}`);vals.push(to_date)}
  if(paccs_id){where.push(`cl.paccs_id = $${n++}`);vals.push(paccs_id)}
  try {
    const r=await query(`SELECT cl.call_id,cl.call_date,cl.call_time,p.paccs_code,p.paccs_name,cl.reason,cl.remarks,cl.call_status,cl.complaint_status,cl.latitude,cl.longitude FROM call_logs cl JOIN paccs p ON p.id=cl.paccs_id WHERE ${where.join(' AND ')} ORDER BY cl.call_date DESC,cl.call_time DESC`,vals);
    res.json({success:true,data:r.rows,count:r.rows.length});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load employee reports"}); }
});

/* Live employee status / location history */
app.get("/api/admin/live-employees",authenticateToken,requireAdmin,async(req,res)=>{
  try {
    const r=await query(`
      SELECT e.id,e.employee_code,e.employee_name,e.mobile,e.designation,
        s.id AS session_id,s.login_at,s.last_seen_at,
        COALESCE(loc.latitude,s.last_latitude) AS last_latitude,
        COALESCE(loc.longitude,s.last_longitude) AS last_longitude,
        COALESCE(loc.recorded_at,s.last_location_at) AS last_location_at,
        CASE WHEN s.active=TRUE AND s.last_seen_at>=NOW()-INTERVAL '2 minutes' THEN TRUE ELSE FALSE END AS online
      FROM employees e
      LEFT JOIN LATERAL(
        SELECT * FROM employee_sessions es
        WHERE es.employee_id=e.id
        ORDER BY es.login_at DESC LIMIT 1
      )s ON TRUE
      LEFT JOIN LATERAL(
        SELECT latitude,longitude,recorded_at FROM employee_location_logs ell
        WHERE ell.employee_id=e.id
        ORDER BY ell.recorded_at DESC LIMIT 1
      )loc ON TRUE
      WHERE e.active=TRUE
      ORDER BY e.employee_code
    `);
    res.json({success:true,data:r.rows});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load employee locations"}); }
});
app.get("/api/admin/employee-location/:employeeId",authenticateToken,requireAdmin,async(req,res)=>{
  try {
    const r=await query(`SELECT ell.id,ell.employee_id,e.employee_code,e.employee_name,ell.latitude,ell.longitude,ell.recorded_at FROM employee_location_logs ell JOIN employees e ON e.id=ell.employee_id WHERE ell.employee_id=$1 ORDER BY ell.recorded_at DESC LIMIT 500`,[req.params.employeeId]);
    res.json({success:true,data:r.rows});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load location history"}); }
});

/* Cheque Pending: admin manages it; employee can only view assigned PACCS records */
app.post("/api/admin/cheque-pending/generate-quarterly",authenticateToken,requireAdmin,async(req,res)=>{
  try {
    const now=new Date(); const month=now.getMonth()+1; const fyStart=month>=4?now.getFullYear():now.getFullYear()-1; const fy=`${fyStart}-${String((fyStart+1)%100).padStart(2,"0")}`;
    await query("ALTER TABLE cheque_pending ADD COLUMN IF NOT EXISTS fiscal_year TEXT");
    await query("ALTER TABLE cheque_pending ADD COLUMN IF NOT EXISTS quarter TEXT");
    await query("CREATE UNIQUE INDEX IF NOT EXISTS uq_cheque_pending_paccs_fy_quarter ON cheque_pending(paccs_id,fiscal_year,quarter) WHERE fiscal_year IS NOT NULL AND quarter IS NOT NULL");
    const result=await query(`INSERT INTO cheque_pending(paccs_id,customer_name,customer_mobile,cheque_number,cheque_date,amount,remarks,status,created_by,updated_at,fiscal_year,quarter)
      SELECT p.id,p.paccs_name,NULL,NULL,NULL,8496.00,'Quarterly pending - FY '||$1||' '||q.quarter,'Pending',$2,CURRENT_TIMESTAMP,$1,q.quarter
      FROM paccs p CROSS JOIN (VALUES('Q1'),('Q2'),('Q3'),('Q4')) AS q(quarter) WHERE p.active=TRUE
      ON CONFLICT (paccs_id,fiscal_year,quarter) WHERE fiscal_year IS NOT NULL AND quarter IS NOT NULL DO NOTHING RETURNING id`,[fy,req.user.id]);
    res.json({success:true,message:`Quarterly pending records generated for FY ${fy}. Added ${result.rowCount} records; each quarter is ₹8,496.`,created:result.rowCount,fiscal_year:fy});
  } catch(e){console.error("Quarterly cheque generation error:",e);res.status(500).json({success:false,message:"Unable to generate quarterly pending records",error:e.message});}
});
app.get("/api/admin/cheque-pending",authenticateToken,requireAdmin,async(req,res)=>{
  const {status,paccs_id}=req.query;const where=[],vals=[];let n=1;
  if(status){where.push(`cp.status=$${n++}`);vals.push(status)}
  if(paccs_id){where.push(`cp.paccs_id=$${n++}`);vals.push(paccs_id)}
  try {
    const r=await query(`SELECT cp.id,cp.paccs_id,p.paccs_code,p.paccs_name,cp.customer_name,cp.customer_mobile,cp.cheque_number,cp.cheque_date,cp.amount,cp.collected_amount,cp.collection_date,cp.remarks,cp.status,cp.created_at,cp.updated_at FROM cheque_pending cp JOIN paccs p ON p.id=cp.paccs_id ${where.length?'WHERE '+where.join(' AND '):''} ORDER BY CASE WHEN cp.status='Pending' THEN 0 WHEN cp.status='Collected' THEN 1 ELSE 2 END,cp.cheque_date ASC NULLS LAST,cp.created_at DESC`,vals);
    res.json({success:true,data:r.rows,count:r.rows.length});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load pending cheques",error:e.message}); }
});

app.get("/api/admin/reports/cheque-pending", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const result = await query(`
      SELECT
        cp.id,
        cp.paccs_id,
        p.paccs_code,
        p.paccs_name,
        cp.customer_name,
        cp.customer_mobile,
        cp.cheque_number,
        cp.cheque_date,
        cp.amount AS pending_amount,
        cp.remarks,
        cp.status,
        cp.created_at
      FROM cheque_pending cp
      JOIN paccs p ON p.id = cp.paccs_id
      WHERE cp.status = 'Pending'
      ORDER BY cp.cheque_date ASC NULLS LAST, cp.created_at DESC
    `);

    const total = result.rows.reduce(
      (sum, row) => sum + Number(row.pending_amount || 0),
      0
    );

    res.json({
      success: true,
      count: result.rows.length,
      total_pending_amount: Math.round(total * 100) / 100,
      data: result.rows
    });
  } catch (e) {
    console.error("Cheque pending report error:", e);
    res.status(500).json({
      success: false,
      message: "Failed to load cheque pending report"
    });
  }
});


app.get("/api/admin/reports/cheque-collection", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const { from_date, to_date } = req.query;
    const where = ["cp.status = 'Collected'"];
    const values = [];
    let n = 1;

    if (from_date) {
      where.push(`cp.collection_date >= $${n++}::date`);
      values.push(from_date);
    }

    if (to_date) {
      where.push(`cp.collection_date < ($${n++}::date + INTERVAL '1 day')`);
      values.push(to_date);
    }

    const result = await query(`
      SELECT
        cp.id,
        cp.paccs_id,
        p.paccs_code,
        p.paccs_name,
        cp.customer_name,
        cp.customer_mobile,
        cp.cheque_number,
        cp.cheque_date,
        cp.amount AS cheque_amount,
        cp.collected_amount,
        cp.collection_date,
        cp.remarks,
        cp.status
      FROM cheque_pending cp
      JOIN paccs p ON p.id = cp.paccs_id
      WHERE ${where.join(" AND ")}
      ORDER BY cp.collection_date DESC NULLS LAST, cp.id DESC
    `, values);

    const total = result.rows.reduce(
      (sum, row) => sum + Number(row.collected_amount || 0),
      0
    );

    res.json({
      success: true,
      count: result.rows.length,
      total_collected_amount: Math.round(total * 100) / 100,
      data: result.rows
    });
  } catch (e) {
    console.error("Cheque collection report error:", e);
    res.status(500).json({
      success: false,
      message: "Failed to load cheque collection report"
    });
  }
});

app.get("/api/employee/reports/cheque-pending", authenticateToken, requireEmployee, async (req, res) => {
  try {
    const result = await query(`
      SELECT
        cp.id,
        p.paccs_code,
        p.paccs_name,
        cp.customer_name,
        cp.customer_mobile,
        cp.cheque_number,
        cp.cheque_date,
        cp.amount AS pending_amount,
        cp.remarks,
        cp.status,
        cp.created_at
      FROM cheque_pending cp
      JOIN paccs p ON p.id = cp.paccs_id
      WHERE cp.status = 'Pending'
        AND cp.paccs_id IN (
          SELECT paccs_id
          FROM employee_paccs_assignments
          WHERE employee_id = $1
        )
      ORDER BY cp.cheque_date ASC NULLS LAST, cp.created_at DESC
    `, [req.user.id]);

    const total = result.rows.reduce(
      (sum, row) => sum + Number(row.pending_amount || 0),
      0
    );

    res.json({
      success: true,
      count: result.rows.length,
      total_pending_amount: Math.round(total * 100) / 100,
      data: result.rows
    });
  } catch (e) {
    console.error("Employee cheque pending report error:", e);
    res.status(500).json({
      success: false,
      message: "Failed to load cheque pending report"
    });
  }
});


app.get("/api/employee/reports/cheque-collection", authenticateToken, requireEmployee, async (req, res) => {
  try {
    const { from_date, to_date } = req.query;
    const where = [
      "cp.status = 'Collected'",
      `cp.paccs_id IN (
        SELECT paccs_id
        FROM employee_paccs_assignments
        WHERE employee_id = $1
      )`
    ];
    const values = [req.user.id];
    let n = 2;

    if (from_date) {
      where.push(`cp.collection_date >= $${n++}::date`);
      values.push(from_date);
    }

    if (to_date) {
      where.push(`cp.collection_date < ($${n++}::date + INTERVAL '1 day')`);
      values.push(to_date);
    }

    const result = await query(`
      SELECT
        cp.id,
        p.paccs_code,
        p.paccs_name,
        cp.customer_name,
        cp.customer_mobile,
        cp.cheque_number,
        cp.cheque_date,
        cp.amount AS cheque_amount,
        cp.collected_amount,
        cp.collection_date,
        cp.remarks,
        cp.status
      FROM cheque_pending cp
      JOIN paccs p ON p.id = cp.paccs_id
      WHERE ${where.join(" AND ")}
      ORDER BY cp.collection_date DESC NULLS LAST, cp.id DESC
    `, values);

    const total = result.rows.reduce(
      (sum, row) => sum + Number(row.collected_amount || 0),
      0
    );

    res.json({
      success: true,
      count: result.rows.length,
      total_collected_amount: Math.round(total * 100) / 100,
      data: result.rows
    });
  } catch (e) {
    console.error("Employee cheque collection report error:", e);
    res.status(500).json({
      success: false,
      message: "Failed to load cheque collection report"
    });
  }
});

app.post("/api/admin/cheque-pending",authenticateToken,requireAdmin,async(req,res)=>{
  const {paccs_id,customer_name,customer_mobile,cheque_number,cheque_date,amount,remarks}=req.body;
  if(!paccs_id||!String(customer_name||'').trim()) return res.status(400).json({success:false,message:"PACCS and customer name are required"});
  const amountValue=Number(amount||0);if(!Number.isFinite(amountValue)||amountValue<0)return res.status(400).json({success:false,message:"Enter a valid cheque amount"});
  try {
    const p=await query("SELECT id FROM paccs WHERE id=$1 AND active=TRUE",[paccs_id]);if(!p.rows.length)return res.status(404).json({success:false,message:"PACCS not found"});
    const r=await query(`INSERT INTO cheque_pending(paccs_id,customer_name,customer_mobile,cheque_number,cheque_date,amount,remarks,status,created_by,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,'Pending',$8,CURRENT_TIMESTAMP) RETURNING *`,[paccs_id,String(customer_name).trim(),customer_mobile||null,cheque_number||null,cheque_date||null,Math.round(amountValue*100)/100,remarks||"",req.user.id]);
    res.json({success:true,message:"Cheque pending record saved successfully",data:r.rows[0]});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to save cheque record",error:e.message}); }
});

app.put("/api/admin/cheque-pending/:id", authenticateToken, requireAdmin, async (req, res) => {
  const { paccs_id, customer_name, customer_mobile, cheque_number, cheque_date, amount, collected_amount, collection_date, remarks } = req.body;
  if (!paccs_id || !String(customer_name || "").trim()) return res.status(400).json({success:false,message:"PACCS and customer name are required"});
  const amountValue = Number(amount);
  if (!Number.isFinite(amountValue) || amountValue < 0) return res.status(400).json({success:false,message:"Enter a valid amount"});
  const collectedValue = collected_amount === undefined || collected_amount === null || collected_amount === "" ? null : Number(collected_amount);
  if (collectedValue !== null && (!Number.isFinite(collectedValue) || collectedValue < 0)) return res.status(400).json({success:false,message:"Enter a valid collected amount"});
  try {
    const result = await query(`UPDATE cheque_pending SET paccs_id=$1,customer_name=$2,customer_mobile=$3,
      cheque_number=$4,cheque_date=$5,amount=$6,remarks=$7,
      collected_amount=COALESCE($8,collected_amount),collection_date=COALESCE($9,collection_date),updated_at=CURRENT_TIMESTAMP
      WHERE id=$10 RETURNING *`, [paccs_id,String(customer_name).trim(),String(customer_mobile||"").trim()||null,
      String(cheque_number||"").trim()||null,cheque_date||null,Math.round(amountValue*100)/100,String(remarks||""),
      collectedValue,collection_date||null,req.params.id]);
    if (!result.rows.length) return res.status(404).json({success:false,message:"Cheque record not found"});
    res.json({success:true,message:"Cheque record updated successfully",data:result.rows[0]});
  } catch (e) { console.error("Cheque edit error:",e); res.status(500).json({success:false,message:"Failed to edit cheque record"}); }
});

app.patch("/api/admin/cheque-pending/:id", authenticateToken, requireAdmin, async (req, res) => {
  const { status, remarks, collected_amount, collection_date, cheque_number, cheque_date } = req.body;

  if (!["Pending", "Collected", "Cancelled"].includes(status)) {
    return res.status(400).json({
      success: false,
      message: "Invalid cheque status"
    });
  }

  let amount = null;
  let collectedAt = null;

  if (status === "Collected") {
    if (
      collected_amount === undefined ||
      collected_amount === null ||
      String(collected_amount).trim() === "" ||
      !Number.isFinite(Number(collected_amount)) ||
      Number(collected_amount) < 0
    ) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid collected amount"
      });
    }

    amount = Math.round(Number(collected_amount) * 100) / 100;

    if (collection_date) {
      const parsedDate = new Date(collection_date);

      if (Number.isNaN(parsedDate.getTime())) {
        return res.status(400).json({
          success: false,
          message: "Enter a valid collection date"
        });
      }

      collectedAt = parsedDate;
    } else {
      collectedAt = new Date();
    }
  }

  try {
    const result = await query(
      `UPDATE cheque_pending
       SET status = $1,
           remarks = COALESCE($2, remarks),
           cheque_number = COALESCE($7, cheque_number),
           cheque_date = COALESCE($8, cheque_date),
           collected_amount = CASE
             WHEN $1 = 'Collected' THEN $3
             ELSE collected_amount
           END,
           collection_date = CASE
             WHEN $1 = 'Collected' THEN $4
             ELSE collection_date
           END,
           collected_by = CASE
             WHEN $1 = 'Collected' THEN $5
             ELSE collected_by
           END,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = $6
       RETURNING *`,
      [
        status,
        remarks ?? null,
        amount,
        collectedAt,
        req.user.id,
        req.params.id,
        cheque_number ?? null,
        cheque_date ?? null
      ]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        success: false,
        message: "Cheque record not found"
      });
    }

    res.json({
      success: true,
      message: "Cheque status updated successfully",
      data: result.rows[0]
    });
  } catch (e) {
    console.error("Cheque status update error:", e);
    res.status(500).json({
      success: false,
      message: "Failed to update cheque status"
    });
  }
});
app.delete("/api/admin/cheque-pending/:id",authenticateToken,requireAdmin,async(req,res)=>{
  try {const r=await query("DELETE FROM cheque_pending WHERE id=$1 RETURNING id",[req.params.id]);if(!r.rows.length)return res.status(404).json({success:false,message:"Cheque record not found"});res.json({success:true,message:"Cheque record deleted successfully"});}
  catch(e){console.error(e);res.status(500).json({success:false,message:"Failed to delete cheque record"})}
});
app.patch("/api/employee/cheque-pending/:id/collect", authenticateToken, requireEmployee, async (req, res) => {
  const { cheque_number, cheque_date, collected_amount, collection_date, remarks } = req.body;
  const amount = Number(collected_amount);
  if (!String(cheque_number || "").trim() || !cheque_date || !Number.isFinite(amount) || amount < 0 || !collection_date) {
    return res.status(400).json({success:false,message:"Enter cheque number, cheque date, collected amount and collection date"});
  }
  try {
    const owned = await query(`SELECT cp.id FROM cheque_pending cp
      JOIN employee_paccs_assignments a ON a.paccs_id=cp.paccs_id AND a.employee_id=$1
      WHERE cp.id=$2 AND cp.status='Pending'`, [req.user.id, req.params.id]);
    if (!owned.rows.length) return res.status(404).json({success:false,message:"Pending cheque not found in your assigned PACCS"});
    const result = await query(`UPDATE cheque_pending SET status='Collected',cheque_number=$1,cheque_date=$2,
      collected_amount=$3,collection_date=$4,collected_by=$5,remarks=COALESCE($6,remarks),updated_at=CURRENT_TIMESTAMP
      WHERE id=$7 RETURNING id,status,cheque_number,cheque_date,amount,collected_amount,collection_date,remarks`,
      [String(cheque_number).trim(),cheque_date,Math.round(amount*100)/100,collection_date,req.user.id,String(remarks||"").trim()||null,req.params.id]);
    res.json({success:true,message:"Cheque collection saved successfully",data:result.rows[0]});
  } catch(e) { console.error("Employee cheque collection error:",e); res.status(500).json({success:false,message:"Failed to save cheque collection"}); }
});

app.get("/api/employee/cheque-pending",authenticateToken,requireEmployee,async(req,res)=>{
  const {status,paccs_id}=req.query;
  if(!paccs_id) return res.json({success:true,data:[],count:0,requires_paccs_selection:true});
  const where=["cp.paccs_id=$2",`cp.paccs_id IN (SELECT paccs_id FROM employee_paccs_assignments WHERE employee_id=$1)`],vals=[req.user.id,paccs_id];let n=3;
  if(status){where.push(`cp.status=$${n++}`);vals.push(status)}
  try {const r=await query(`SELECT cp.id,cp.paccs_id,p.paccs_code,p.paccs_name,cp.customer_name,cp.customer_mobile,cp.cheque_number,cp.cheque_date,cp.amount,cp.collected_amount,cp.collection_date,cp.remarks,cp.status,cp.created_at FROM cheque_pending cp JOIN paccs p ON p.id=cp.paccs_id WHERE ${where.join(' AND ')} ORDER BY CASE WHEN cp.status='Pending' THEN 0 ELSE 1 END,cp.cheque_date ASC NULLS LAST,cp.created_at DESC`,vals);res.json({success:true,data:r.rows,count:r.rows.length});}
  catch(e){console.error(e);res.status(500).json({success:false,message:"Failed to load cheque pending list",error:e.message})}
});

/* Today's calls for the admin dashboard (includes all statuses; Call Reports remain open-only) */
app.get("/api/admin/today-calls",authenticateToken,requireAdmin,async(req,res)=>{
  try {
    const r=await query(`SELECT cl.id,cl.call_id,cl.call_date,cl.call_time,e.employee_code,e.employee_name,p.paccs_code,p.paccs_name,cl.reason,cl.remarks,cl.call_status,cl.complaint_status FROM call_logs cl JOIN employees e ON e.id=cl.employee_id JOIN paccs p ON p.id=cl.paccs_id WHERE cl.call_date=CURRENT_DATE ORDER BY cl.call_time DESC`);
    res.json({success:true,data:r.rows,count:r.rows.length});
  } catch(e) { console.error("Today's dashboard calls error:",e); res.status(500).json({success:false,message:"Failed to load today's calls"}); }
});

/* Dashboard */
app.get("/api/admin/dashboard",authenticateToken,requireAdmin,async(req,res)=>{
  try {const r=await query(`SELECT (SELECT COUNT(*) FROM paccs WHERE active=TRUE) AS total_paccs,(SELECT COUNT(*) FROM employees WHERE active=TRUE) AS total_employees,(SELECT COUNT(*) FROM call_logs WHERE call_date=CURRENT_DATE) AS today_calls,(SELECT COUNT(*) FROM employee_sessions WHERE active=TRUE AND last_seen_at>=NOW()-INTERVAL '2 minutes') AS online_employees,(SELECT COUNT(*) FROM cheque_pending WHERE status='Pending') AS pending_cheques`);res.json({success:true,dashboard:r.rows[0]});}
  catch(e){console.error(e);res.status(500).json({success:false,message:"Failed to load dashboard"})}
});


/* Salary */
app.get("/api/admin/salary", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const r = await query(`
      SELECT sr.*, e.employee_code, e.employee_name, e.aadhaar_number, e.pan_number, e.uan_number,
             e.bank_name, e.bank_account_number, e.ifsc_code, e.date_of_joining
      FROM salary_records sr
      JOIN employees e ON e.id = sr.employee_id
      ORDER BY sr.salary_month DESC, e.employee_code
    `);
    res.json({ success: true, data: r.rows });
  } catch (e) {
    console.error(e);
    res.status(500).json({
      success: false,
      message: "Failed to load salary records"
    });
  }
});

app.post("/api/admin/salary", authenticateToken, requireAdmin, async (req, res) => {
  const b = req.body;
  const employeeId = Number(b.employee_id);
  const month = b.salary_month;

  if (!Number.isInteger(employeeId) || employeeId <= 0 || !month) {
    return res.status(400).json({
      success: false,
      message: "Employee and salary month are required"
    });
  }

  const fields = [
    "basic_salary", "da", "hra", "special_allowance",
    "conveyance", "medical_allowance", "performance_bonus",
    "epf", "esi", "professional_tax", "tds",
    "health_insurance", "loan_recovery", "other_deductions"
  ];

  const amounts = {};
  for (const field of fields) {
    const value = b[field] === undefined || b[field] === ""
      ? 0
      : Number(b[field]);

    if (!Number.isFinite(value) || value < 0) {
      return res.status(400).json({
        success: false,
        message: "Salary amounts must be valid non-negative numbers"
      });
    }
    amounts[field] = value;
  }

  const working = Number(b.working_days ?? 26);
  const full = Number(b.full_days ?? 0);
  const half = Number(b.half_days ?? 0);
  const absent = Number(b.absent_days ?? 0);

  if (
    !Number.isFinite(working) || working <= 0 ||
    ![full, half, absent].every(x => Number.isFinite(x) && x >= 0) ||
    full + half + absent > working
  ) {
    return res.status(400).json({
      success: false,
      message: "Please check working days and attendance"
    });
  }

  const payable = full + half * 0.5;
  const gross = fields.slice(0, 7)
    .reduce((sum, field) => sum + amounts[field], 0);

  const totalDed = fields.slice(7)
    .reduce((sum, field) => sum + amounts[field], 0);

  const basicPay = amounts.basic_salary * payable / working;
  const grossPayable = Math.round((basicPay +
    amounts.da * payable / working +
    amounts.hra * payable / working +
    amounts.special_allowance * payable / working +
    amounts.conveyance * payable / working +
    amounts.medical_allowance * payable / working +
    amounts.performance_bonus * payable / working) * 100) / 100;

  const net = Math.round((grossPayable - totalDed) * 100) / 100;

  try {
    const values = [
      employeeId, month, working, full, half, absent, payable,
      amounts.basic_salary, gross - amounts.basic_salary,
      totalDed, net, b.payment_date || null,
      amounts.da, amounts.hra, amounts.special_allowance,
      amounts.conveyance, amounts.medical_allowance,
      amounts.performance_bonus, amounts.epf, amounts.esi,
      amounts.professional_tax, amounts.tds,
      amounts.health_insurance, amounts.loan_recovery,
      amounts.other_deductions, grossPayable, totalDed,
      b.amount_in_words || ""
    ];

    const r = await query(`
      INSERT INTO salary_records (
        employee_id, salary_month, working_days, full_days,
        half_days, absent_days, payable_days, basic_salary,
        allowance, deduction, net_salary, payment_date,
        da, hra, special_allowance, conveyance, medical_allowance,
        performance_bonus, epf, esi, professional_tax, tds,
        health_insurance, loan_recovery, other_deductions,
        gross_earnings, total_deductions, amount_in_words
      )
      VALUES (
        $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,
        $13,$14,$15,$16,$17,$18,$19,$20,$21,$22,
        $23,$24,$25,$26,$27,$28
      )
      ON CONFLICT (employee_id, salary_month) DO UPDATE SET
        working_days=EXCLUDED.working_days,
        full_days=EXCLUDED.full_days,
        half_days=EXCLUDED.half_days,
        absent_days=EXCLUDED.absent_days,
        payable_days=EXCLUDED.payable_days,
        basic_salary=EXCLUDED.basic_salary,
        allowance=EXCLUDED.allowance,
        deduction=EXCLUDED.deduction,
        net_salary=EXCLUDED.net_salary,
        payment_date=EXCLUDED.payment_date,
        da=EXCLUDED.da,
        hra=EXCLUDED.hra,
        special_allowance=EXCLUDED.special_allowance,
        conveyance=EXCLUDED.conveyance,
        medical_allowance=EXCLUDED.medical_allowance,
        performance_bonus=EXCLUDED.performance_bonus,
        epf=EXCLUDED.epf,
        esi=EXCLUDED.esi,
        professional_tax=EXCLUDED.professional_tax,
        tds=EXCLUDED.tds,
        health_insurance=EXCLUDED.health_insurance,
        loan_recovery=EXCLUDED.loan_recovery,
        other_deductions=EXCLUDED.other_deductions,
        gross_earnings=EXCLUDED.gross_earnings,
        total_deductions=EXCLUDED.total_deductions,
        amount_in_words=EXCLUDED.amount_in_words
      RETURNING *
    `, values);

    res.json({
      success: true,
      message: "Salary saved successfully",
      data: r.rows[0]
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({
      success: false,
      message: "Failed to save salary"
    });
  }
});
/* Employee can only download their own salary slips */
app.get("/api/employee/salary", authenticateToken, requireEmployee, async (req, res) => {
  try {
    const r = await query(`SELECT sr.*, e.employee_code, e.employee_name, e.aadhaar_number, e.pan_number, e.uan_number,
      e.bank_name, e.bank_account_number, e.ifsc_code, e.date_of_joining
      FROM salary_records sr JOIN employees e ON e.id=sr.employee_id
      WHERE sr.employee_id=$1 ORDER BY sr.salary_month DESC`, [req.user.id]);
    res.json({success:true,data:r.rows});
  } catch(e) { console.error("Employee salary records:",e); res.status(500).json({success:false,message:"Failed to load salary slips"}); }
});

/* Employee email verification and password reset */
app.post("/api/employee/email/request-otp", authenticateToken, requireEmployee, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return res.status(400).json({ success: false, message: "Enter a valid email address" });
  }
  try {
    const duplicate = await query("SELECT id FROM employees WHERE LOWER(email)=$1 AND id<>$2 LIMIT 1", [email, req.user.id]);
    if (duplicate.rows.length) return res.status(409).json({ success: false, message: "This email is already linked to another employee" });
    const employee = await query("SELECT employee_name FROM employees WHERE id=$1 AND active=TRUE", [req.user.id]);
    if (!employee.rows.length) return res.status(404).json({ success: false, message: "Employee not found or inactive" });
    await issueEmailOtp({ employeeId: req.user.id, email, purpose: "register_email", employeeName: employee.rows[0].employee_name });
    res.json({ success: true, message: "Verification code sent to the email address" });
  } catch (e) {
    console.error("Email registration OTP:", e.message);
    res.status(e.status || 500).json({ success: false, message: e.status ? e.message : "Could not send verification email. Check email service configuration." });
  }
});

app.post("/api/employee/email/verify-otp", authenticateToken, requireEmployee, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const code = String(req.body.otp || "").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(code)) return res.status(400).json({ success: false, message: "Valid email and 6-digit OTP are required" });
  try {
    const r = await query(`SELECT id,otp_hash,expires_at,attempts FROM employee_email_otps
      WHERE employee_id=$1 AND email=$2 AND purpose='register_email' AND used_at IS NULL
      ORDER BY created_at DESC LIMIT 1`, [req.user.id, email]);
    if (!r.rows.length || new Date(r.rows[0].expires_at) < new Date() || r.rows[0].attempts >= 5) return res.status(400).json({ success: false, message: "OTP is invalid or expired. Request a new code." });
    const row = r.rows[0];
    if (row.otp_hash !== otpHash(code)) {
      await query("UPDATE employee_email_otps SET attempts=attempts+1 WHERE id=$1", [row.id]);
      return res.status(400).json({ success: false, message: "Incorrect OTP" });
    }
    const duplicate = await query("SELECT id FROM employees WHERE LOWER(email)=$1 AND id<>$2 LIMIT 1", [email, req.user.id]);
    if (duplicate.rows.length) return res.status(409).json({ success: false, message: "This email is already linked to another employee" });
    await query("UPDATE employees SET email=$1,email_verified_at=NOW() WHERE id=$2", [email, req.user.id]);
    await query("UPDATE employee_email_otps SET used_at=NOW() WHERE id=$1", [row.id]);
    res.json({ success: true, message: "Email verified and saved successfully" });
  } catch (e) { console.error("Email OTP verification:", e); res.status(500).json({ success: false, message: "Email verification failed" }); }
});

app.post("/api/employee/password/forgot", async (req, res) => {
  const employeeCode = String(req.body.employee_code || "").trim();
  if (!employeeCode) return res.status(400).json({ success: false, message: "Employee Code is required" });
  // Same public response whether the employee/email exists or not.
  try {
    const r = await query("SELECT id,employee_name,email FROM employees WHERE employee_code=$1 AND active=TRUE AND email IS NOT NULL AND email_verified_at IS NOT NULL", [employeeCode]);
    if (r.rows.length) {
      try { await issueEmailOtp({ employeeId: r.rows[0].id, email: r.rows[0].email, purpose: "reset_password", employeeName: r.rows[0].employee_name }); }
      catch (e) { if (e.status === 429) return res.status(429).json({ success: false, message: e.message }); console.error("Password reset email:", e.message); }
    }
    res.json({ success: true, message: "If the employee account has a verified email, a password reset code will be sent." });
  } catch (e) { console.error("Forgot password:", e); res.status(500).json({ success: false, message: "Could not process password reset request" }); }
});

app.post("/api/employee/password/reset", async (req, res) => {
  const employeeCode = String(req.body.employee_code || "").trim();
  const code = String(req.body.otp || "").trim();
  const newPassword = String(req.body.new_password || "");
  if (!employeeCode || !/^\d{6}$/.test(code) || newPassword.length < 8) return res.status(400).json({ success: false, message: "Employee Code, 6-digit OTP, and a password of at least 8 characters are required" });
  try {
    const e = await query("SELECT id FROM employees WHERE employee_code=$1 AND active=TRUE", [employeeCode]);
    if (!e.rows.length) return res.status(400).json({ success: false, message: "Invalid employee code or OTP" });
    const r = await query(`SELECT id,otp_hash,expires_at,attempts FROM employee_email_otps
      WHERE employee_id=$1 AND purpose='reset_password' AND used_at IS NULL
      ORDER BY created_at DESC LIMIT 1`, [e.rows[0].id]);
    if (!r.rows.length || new Date(r.rows[0].expires_at) < new Date() || r.rows[0].attempts >= 5) return res.status(400).json({ success: false, message: "OTP is invalid or expired. Request a new code." });
    const row = r.rows[0];
    if (row.otp_hash !== otpHash(code)) {
      await query("UPDATE employee_email_otps SET attempts=attempts+1 WHERE id=$1", [row.id]);
      return res.status(400).json({ success: false, message: "Invalid employee code or OTP" });
    }
    const hash = await bcrypt.hash(newPassword, 12);
    await query("UPDATE employees SET password_hash=$1 WHERE id=$2", [hash, e.rows[0].id]);
    await query("UPDATE employee_email_otps SET used_at=NOW() WHERE employee_id=$1 AND purpose='reset_password' AND used_at IS NULL", [e.rows[0].id]);
    await query("UPDATE employee_sessions SET active=FALSE,logout_at=NOW() WHERE employee_id=$1 AND active=TRUE", [e.rows[0].id]);
    res.json({ success: true, message: "Password reset successfully. Please log in with your new password." });
  } catch (e) { console.error("Password reset:", e); res.status(500).json({ success: false, message: "Password reset failed" }); }
});

app.use("/api",(req,res)=>res.status(404).json({success:false,message:"API endpoint not found"}));
app.use(express.static(path.join(__dirname,"..","public")));
app.use((req,res)=>res.sendFile(path.join(__dirname,"..","public","index.html")));
app.listen(PORT, "0.0.0.0", async () => {
  console.log("\n==========================================");
  console.log("      CALL TRACKER SERVER STARTED");
  console.log("==========================================\n");
  console.log(`Server : http://localhost:${PORT}`);
  console.log("Permanent PACCS assignment: no minimum / maximum limit");
  console.log("Employee daily calls: no fixed daily limit");
  console.log("Half Day time: 10:30 AM");
  console.log("Reports Excel/PDF: ENABLED");
  console.log("Employee Profile/Reports: ENABLED");
  console.log("Cheque Pending: ENABLED\n");
  try {
    await query("SELECT 1");
    console.log("DATABASE CONNECTION SUCCESS");
    // Safe additive migration: existing employee records and tables are preserved.
    const employeeColumns = [
      ["aadhaar_number","TEXT"],["pan_number","TEXT"],["uan_number","TEXT"],
      ["date_of_joining","DATE"],["bank_name","TEXT"],["bank_account_number","TEXT"],["ifsc_code","TEXT"],
      ["email","TEXT"],["email_verified_at","TIMESTAMPTZ"],["address","TEXT"],["blood_group","TEXT"]
    ];
    for (const [column, type] of employeeColumns) {
      await query(`ALTER TABLE employees ADD COLUMN IF NOT EXISTS ${column} ${type}`);
    }
    const chequeColumns = [["collected_amount", "NUMERIC(12,2)"], ["collection_date", "DATE"], ["collected_by", "BIGINT"], ["fiscal_year", "TEXT"], ["quarter", "TEXT"]];
    for (const [column, type] of chequeColumns) await query(`ALTER TABLE cheque_pending ADD COLUMN IF NOT EXISTS ${column} ${type}`);
    await query(`CREATE TABLE IF NOT EXISTS employee_email_otps (
      id BIGSERIAL PRIMARY KEY,
      employee_id BIGINT NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
      email TEXT NOT NULL,
      purpose TEXT NOT NULL CHECK (purpose IN ('register_email','reset_password')),
      otp_hash TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
    await query("CREATE INDEX IF NOT EXISTS idx_employee_email_otps_employee_purpose_created ON employee_email_otps(employee_id,purpose,created_at DESC)");
    await query("CREATE UNIQUE INDEX IF NOT EXISTS idx_employees_email_unique ON employees(LOWER(email)) WHERE email IS NOT NULL");
    console.log("Employee HR / bank / email OTP fields checked");
  } catch(e) { console.error("DATABASE CONNECTION / MIGRATION FAILED:",e.message); }
});
