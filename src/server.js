require("dotenv").config();
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const path = require("path");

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
app.post("/api/employee/logout",authenticateToken,requireEmployee,async(req,res)=>{
  try { await query("UPDATE employee_sessions SET active=FALSE,logout_at=CURRENT_TIMESTAMP,last_seen_at=CURRENT_TIMESTAMP WHERE id=$1 AND employee_id=$2",[req.user.session_id,req.user.id]); res.json({success:true,message:"Logged out successfully"}); }
  catch(e) { console.error(e); res.status(500).json({success:false,message:"Logout failed"}); }
});

/* Employee profile */
app.get("/api/employee/me",authenticateToken,requireEmployee,async(req,res)=>{
  try {
    const r=await query("SELECT id,employee_code,employee_name,mobile,designation,active,created_at FROM employees WHERE id=$1",[req.user.id]);
    if(!r.rows.length) return res.status(404).json({success:false,message:"Employee not found"});
    res.json({success:true,employee:r.rows[0]});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load employee profile"}); }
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

/* Admin master lists */
app.get("/api/admin/employees",authenticateToken,requireAdmin,async(req,res)=>{
  try { const r=await query(`SELECT id,employee_code,employee_name,mobile,designation,basic_salary,allowance,
      aadhaar_number,pan_number,uan_number,date_of_joining,bank_name,bank_account_number,ifsc_code,active,created_at
      FROM employees ORDER BY employee_code`); res.json({success:true,data:r.rows}); }
  catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load employees"}); }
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

/* Permanent assignments: min 5, max 25 */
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
    const c=await query("SELECT COUNT(*)::int AS count FROM employee_paccs_assignments WHERE employee_id=$1",[employee_id]);
    if(c.rows[0].count>=25) return res.status(400).json({success:false,message:"Maximum 25 PACCS can be assigned to one employee"});
    const dup=await query("SELECT id FROM employee_paccs_assignments WHERE employee_id=$1 AND paccs_id=$2",[employee_id,paccs_id]);
    if(dup.rows.length) return res.status(400).json({success:false,message:"This PACCS is already assigned to this employee"});
    const ins=await query("INSERT INTO employee_paccs_assignments(employee_id,paccs_id) VALUES($1,$2) RETURNING *",[employee_id,paccs_id]);
    res.json({success:true,message:"PACCS assigned successfully",data:ins.rows[0],assignment_count:c.rows[0].count+1});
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
    const duplicate=await query("SELECT id FROM employee_paccs_assignments WHERE employee_id=$1 AND paccs_id=$2 AND id<>$3",[current.rows[0].employee_id,paccs_id,req.params.id]);
    if(duplicate.rows.length) return res.status(409).json({success:false,message:"This PACCS is already assigned to this employee"});
    const r=await query("UPDATE employee_paccs_assignments SET paccs_id=$1 WHERE id=$2 RETURNING *",[paccs_id,req.params.id]);
    res.json({success:true,message:"Assignment updated successfully",data:r.rows[0]});
  } catch(e) { console.error("Assignment update error:",e); res.status(500).json({success:false,message:"Failed to update assignment"}); }
});
app.delete("/api/admin/assignments/:id",authenticateToken,requireAdmin,async(req,res)=>{
  try {
    const a=await query("SELECT employee_id FROM employee_paccs_assignments WHERE id=$1",[req.params.id]);
    if(!a.rows.length) return res.status(404).json({success:false,message:"Assignment not found"});
    const c=await query("SELECT COUNT(*)::int AS count FROM employee_paccs_assignments WHERE employee_id=$1",[a.rows[0].employee_id]);
    if(c.rows[0].count<=5) return res.status(400).json({success:false,message:"Minimum 5 PACCS must be assigned to one employee"});
    await query("DELETE FROM employee_paccs_assignments WHERE id=$1",[req.params.id]);
    res.json({success:true,message:"Assignment removed successfully",assignment_count:c.rows[0].count-1});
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

/* Employee PACCS search: employees may search all active PACCS.
   Admin permanent assignments remain unchanged. */
app.get("/api/employee/paccs", authenticateToken, requireEmployee, async (req, res) => {
  try {
    const search = String(req.query.search || "").trim();
    const r = await query(
      `SELECT id, paccs_code, paccs_name, 0::int AS pending_cheque_count
       FROM paccs
       WHERE active = TRUE
         AND (
           $1 = ''
           OR paccs_code ILIKE '%' || $1 || '%'
           OR paccs_name ILIKE '%' || $1 || '%'
         )
       ORDER BY paccs_code
       LIMIT 200`,
      [search]
    );
    res.json({ success: true, data: r.rows, count: r.rows.length });
  } catch (e) {
    console.error("Employee PACCS search failed:", e);
    res.status(500).json({ success: false, message: "Failed to search PACCS" });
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
console.log("CALL REQUEST BODY:", JSON.stringify(req.body));
  if(!paccs_id||!reason) return res.status(400).json({success:false,message:"PACCS and reason are required"});
  try {
    const paccs = await query(
      "SELECT id FROM paccs WHERE id=$1 AND active=TRUE",
      [paccs_id]
    );
    if (!paccs.rows.length) {
      return res.status(400).json({ success: false, message: "Invalid or inactive PACCS" });
    }
    const ct=await query("SELECT COUNT(*)::int AS count FROM call_logs WHERE employee_id=$1 AND call_date=CURRENT_DATE",[req.user.id]);
    if(ct.rows[0].count>=2) return res.status(400).json({success:false,message:"Maximum 2 PACCS calls allowed per day"});
    const dayStatus=indiaHalfDay()?"Half Day":"Full Day";
    const seq=await query("SELECT nextval('call_number_seq') AS number");
    const callId=`CALL-${indiaDate().replace(/-/g,"")}-${String(Number(seq.rows[0].number)).padStart(6,"0")}`;
    const r=await query(`INSERT INTO call_logs(call_id,employee_id,paccs_id,assignment_id,call_date,call_time,reason,remarks,call_status,complaint_status,latitude,longitude) VALUES($1,$2,$3,NULL,CURRENT_DATE,CURRENT_TIMESTAMP,$4,$5,$6,'Open',$7,$8) RETURNING *`,[callId,req.user.id,paccs_id,reason,remarks||"",call_status||"Completed",latitude??null,longitude??null]);
    await query(`INSERT INTO attendance_daily(employee_id,work_date,first_call_at,day_status) VALUES($1,CURRENT_DATE,CURRENT_TIMESTAMP,$2) ON CONFLICT(employee_id,work_date) DO UPDATE SET day_status=CASE WHEN attendance_daily.day_status='Half Day' THEN 'Half Day' ELSE EXCLUDED.day_status END`,[req.user.id,dayStatus]);
    res.json({success:true,message:"Call saved successfully",call_id:callId,day_status:dayStatus,data:r.rows[0]});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to save call",error:e.message}); }
});

/* Reports: admin sees all; employee sees their own calls only */
app.get("/api/admin/call-reports",authenticateToken,requireAdmin,async(req,res)=>{
  const {from_date,to_date,employee_id,paccs_id}=req.query;const where=[],vals=[];let n=1;
  if(from_date){where.push(`cl.call_date >= $${n++}`);vals.push(from_date)}
  if(to_date){where.push(`cl.call_date <= $${n++}`);vals.push(to_date)}
  if(employee_id){where.push(`cl.employee_id = $${n++}`);vals.push(employee_id)}
  if(paccs_id){where.push(`cl.paccs_id = $${n++}`);vals.push(paccs_id)}
  try {
    const r=await query(`SELECT cl.id,cl.call_id,cl.call_date,cl.call_time,e.employee_code,e.employee_name,p.paccs_code,p.paccs_name,cl.reason,cl.remarks,cl.call_status,cl.complaint_status,cl.latitude,cl.longitude FROM call_logs cl JOIN employees e ON e.id=cl.employee_id JOIN paccs p ON p.id=cl.paccs_id ${where.length?'WHERE '+where.join(' AND '):''} ORDER BY cl.call_date DESC,cl.call_time DESC`,vals);
    res.json({success:true,data:r.rows,count:r.rows.length});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load call reports"}); }
});
app.get("/api/employee/reports",authenticateToken,requireEmployee,async(req,res)=>{
  const {from_date,to_date,paccs_id}=req.query;const where=["cl.employee_id=$1"],vals=[req.user.id];let n=2;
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
    const r=await query(`SELECT e.id,e.employee_code,e.employee_name,e.mobile,e.designation,s.id AS session_id,s.login_at,s.last_seen_at,s.last_latitude,s.last_longitude,s.last_location_at,CASE WHEN s.active=TRUE AND s.last_seen_at>=NOW()-INTERVAL '2 minutes' THEN TRUE ELSE FALSE END AS online FROM employees e LEFT JOIN LATERAL(SELECT * FROM employee_sessions es WHERE es.employee_id=e.id ORDER BY es.login_at DESC LIMIT 1)s ON TRUE WHERE e.active=TRUE ORDER BY e.employee_code`);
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
app.get("/api/admin/cheque-pending",authenticateToken,requireAdmin,async(req,res)=>{
  const {status,paccs_id}=req.query;const where=[],vals=[];let n=1;
  if(status){where.push(`cp.status=$${n++}`);vals.push(status)}
  if(paccs_id){where.push(`cp.paccs_id=$${n++}`);vals.push(paccs_id)}
  try {
    const r=await query(`SELECT cp.id,cp.paccs_id,p.paccs_code,p.paccs_name,cp.customer_name,cp.customer_mobile,cp.cheque_number,cp.cheque_date,cp.amount,cp.remarks,cp.status,cp.created_at,cp.updated_at FROM cheque_pending cp JOIN paccs p ON p.id=cp.paccs_id ${where.length?'WHERE '+where.join(' AND '):''} ORDER BY CASE WHEN cp.status='Pending' THEN 0 WHEN cp.status='Collected' THEN 1 ELSE 2 END,cp.cheque_date ASC NULLS LAST,cp.created_at DESC`,vals);
    res.json({success:true,data:r.rows,count:r.rows.length});
  } catch(e) { console.error(e); res.status(500).json({success:false,message:"Failed to load pending cheques",error:e.message}); }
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
app.patch("/api/admin/cheque-pending/:id",authenticateToken,requireAdmin,async(req,res)=>{
  const {status,remarks}=req.body;if(!["Pending","Collected","Cancelled"].includes(status))return res.status(400).json({success:false,message:"Invalid cheque status"});
  try {const r=await query("UPDATE cheque_pending SET status=$1,remarks=COALESCE($2,remarks),updated_at=CURRENT_TIMESTAMP WHERE id=$3 RETURNING *",[status,remarks??null,req.params.id]);if(!r.rows.length)return res.status(404).json({success:false,message:"Cheque record not found"});res.json({success:true,message:"Cheque status updated successfully",data:r.rows[0]});}
  catch(e){console.error(e);res.status(500).json({success:false,message:"Failed to update cheque status"})}
});
app.delete("/api/admin/cheque-pending/:id",authenticateToken,requireAdmin,async(req,res)=>{
  try {const r=await query("DELETE FROM cheque_pending WHERE id=$1 RETURNING id",[req.params.id]);if(!r.rows.length)return res.status(404).json({success:false,message:"Cheque record not found"});res.json({success:true,message:"Cheque record deleted successfully"});}
  catch(e){console.error(e);res.status(500).json({success:false,message:"Failed to delete cheque record"})}
});
app.get("/api/employee/cheque-pending",authenticateToken,requireEmployee,async(req,res)=>{
  const {status,paccs_id}=req.query;const where=[`cp.paccs_id IN (SELECT paccs_id FROM employee_paccs_assignments WHERE employee_id=$1)`],vals=[req.user.id];let n=2;
  if(paccs_id){where.push(`cp.paccs_id=$${n++}`);vals.push(paccs_id)}
  if(status){where.push(`cp.status=$${n++}`);vals.push(status)}
  try {const r=await query(`SELECT cp.id,cp.paccs_id,p.paccs_code,p.paccs_name,cp.customer_name,cp.customer_mobile,cp.cheque_number,cp.cheque_date,cp.amount,cp.remarks,cp.status,cp.created_at FROM cheque_pending cp JOIN paccs p ON p.id=cp.paccs_id WHERE ${where.join(' AND ')} ORDER BY CASE WHEN cp.status='Pending' THEN 0 ELSE 1 END,cp.cheque_date ASC NULLS LAST,cp.created_at DESC`,vals);res.json({success:true,data:r.rows,count:r.rows.length});}
  catch(e){console.error(e);res.status(500).json({success:false,message:"Failed to load cheque pending list",error:e.message})}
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
app.use("/api",(req,res)=>res.status(404).json({success:false,message:"API endpoint not found"}));
app.use(express.static(path.join(__dirname,"..","public")));
app.use((req,res)=>res.sendFile(path.join(__dirname,"..","public","index.html")));
app.listen(PORT, "0.0.0.0", async () => {
  console.log("\n==========================================");
  console.log("      CALL TRACKER SERVER STARTED");
  console.log("==========================================\n");
  console.log(`Server : http://localhost:${PORT}`);
  console.log("Permanent PACCS assignment: 5 to 25");
  console.log("Employee daily calls: Maximum 2");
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
      ["date_of_joining","DATE"],["bank_name","TEXT"],["bank_account_number","TEXT"],["ifsc_code","TEXT"]
    ];
    for (const [column, type] of employeeColumns) {
      await query(`ALTER TABLE employees ADD COLUMN IF NOT EXISTS ${column} ${type}`);
    }
    console.log("Employee HR / bank fields checked");
  } catch(e) { console.error("DATABASE CONNECTION / MIGRATION FAILED:",e.message); }
});
