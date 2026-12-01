import { PAGE } from "./page.js";
import { connect } from "cloudflare:sockets";

const COOKIE = "ormor_session";
const ORDER_STATUSES = ["pending_payment","awaiting_review","payment_failed","paid","processing","waiting_info","completed","cancelled","refunded"];
const RESOURCE_KINDS = new Set(["product","order","coupon","ticket","ticket_message","refund","agent_application","agent_level","banner","faq","delivery","announcement","email_template"]);
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store",...headers}});
const fail = (status=400) => json({ok:false,message:"เกิดข้อผิดพลาด ไม่สามารถทำรายการได้"},status);
const now = () => new Date().toISOString();
const id = () => crypto.randomUUID();
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64u = (value) => Uint8Array.from(atob(value.replace(/-/g,"+").replace(/_/g,"/")), c=>c.charCodeAt(0));
const enc = new TextEncoder();
const dec = new TextDecoder();
const parse = (s, fallback={}) => { try { return JSON.parse(s || ""); } catch { return fallback; } };
const cookie = (req,name) => (req.headers.get("Cookie") || "").split(";").map(v=>v.trim()).find(v=>v.startsWith(name+"="))?.slice(name.length+1) || "";
const setCookie = (name,value,maxAge=60*60*24*7) => name+"="+value+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age="+maxAge;
const clearCookie = (name) => name+"=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
async function sign(payload,secret) {
  const key=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const body=b64u(enc.encode(JSON.stringify(payload)));
  const sig=b64u(await crypto.subtle.sign("HMAC",key,enc.encode(body)));
  return body+"."+sig;
}
async function verify(token,secret) {
  if(!token || !secret || !token.includes(".")) return null;
  const [body,sig]=token.split(".");
  const key=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["verify"]);
  const valid=await crypto.subtle.verify("HMAC",key,unb64u(sig),enc.encode(body));
  if(!valid) return null;
  const data=parse(dec.decode(unb64u(body)),null);
  return data && data.exp>Date.now() ? data : null;
}
async function currentUser(req,env) {
  const p=await verify(cookie(req,COOKIE),env.SESSION_SECRET);
  if(!p?.sub) return null;
  const u=await env.DB.prepare("SELECT id,google_sub,email,name,avatar_url,role,status,permissions,total_spend,created_at FROM users WHERE id=?").bind(p.sub).first();
  if(!u || u.status!=="active") return null;
  u.permissions=parse(u.permissions,{});
  return u;
}
function isAdmin(u) { return !!u && ["owner","admin","manager","staff"].includes(u.role); }
function can(u,area) {
  if(!isAdmin(u)) return false;
  if(["owner","admin","manager"].includes(u.role)) return true;
  return u.permissions?.["*"]===true || u.permissions?.[area]===true;
}
async function requireUser(req,env) { const u=await currentUser(req,env); if(!u) throw new Error("AUTH"); return u; }
async function requireAdmin(req,env,area="dashboard") { const u=await requireUser(req,env); if(!can(u,area)) throw new Error("FORBIDDEN"); return u; }
async function audit(env,actor,action,kind=null,recordId=null,detail={}) {
  await env.DB.prepare("INSERT INTO activity_logs(id,actor_id,action,kind,record_id,detail,created_at) VALUES(?,?,?,?,?,?,?)")
    .bind(id(),actor?.id||null,action,kind,recordId,JSON.stringify(detail),now()).run();
}
async function notify(env,userId,title,body,link=null) {
  if(!userId) return;
  await env.DB.prepare("INSERT INTO notifications(id,user_id,title,body,link,created_at) VALUES(?,?,?,?,?,?)")
    .bind(id(),userId,title,body,link,now()).run();
}
async function notifyAdmins(env,title,body,link=null) {
  const r=await env.DB.prepare("SELECT id FROM users WHERE role IN ('owner','admin','manager','staff') AND status='active'").all();
  for(const u of (r.results||[])) await notify(env,u.id,title,body,link);
}
async function setting(env,key,fallback={}) {
  const row=await env.DB.prepare("SELECT value FROM settings WHERE key=?").bind(key).first();
  return row?parse(row.value,fallback):fallback;
}
async function saveSetting(env,key,value) {
  await env.DB.prepare("INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at")
   .bind(key,JSON.stringify(value),now()).run();
}
function sanitizeHtml(input) {
  let s=String(input||"");
  s=s.replace(/<(script|style|iframe|object|embed|form|svg|math|video|audio)[^>]*>[\s\S]*?<\/\1\s*>/gi,"");
  s=s.replace(/<(script|style|iframe|object|embed|form|svg|math|video|audio)\b[^>]*\/?>/gi,"");
  s=s.replace(/\s(on[a-z]+)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi,"");
  s=s.replace(/(href|src)\s*=\s*(['"])\s*(javascript:|data:text\/html)[\s\S]*?\2/gi,"$1=\"#\"");
  s=s.replace(/style\s*=\s*(['"])([\s\S]*?)\1/gi,(m,q,v)=>{
    const safe=v.split(";").filter(x=>/^\s*(color|background-color|font-size|font-weight|font-style|text-align|text-decoration|margin|padding|border|width|height)\s*:\s*[-#(),.%\w\s]+$/i.test(x)).join(";");
    return safe?"style=\""+safe+"\"":"";
  });
  return s;
}
function tlv(tag,value) { const v=String(value); return tag+String(v.length).padStart(2,"0")+v; }
function crc16(text) {
  let crc=0xFFFF;
  for(let i=0;i<text.length;i++){ crc^=text.charCodeAt(i)<<8; for(let j=0;j<8;j++) crc=(crc&0x8000)?((crc<<1)^0x1021):(crc<<1); }
  return (crc&0xFFFF).toString(16).toUpperCase().padStart(4,"0");
}
function promptpayPayload(number,type,amount) {
  let target=String(number||"").replace(/[^\d]/g,"");
  if(type==="phone" && target.startsWith("0")) target="0066"+target.slice(1);
  const idType=type==="phone"?"01":(target.length===13?"02":"03");
  const merchant=tlv("00","A000000677010111")+tlv(idType,target);
  let payload=tlv("00","01")+tlv("01","12")+tlv("29",merchant)+tlv("53","764")+tlv("54",Number(amount).toFixed(2))+tlv("58","TH")+tlv("59","ORMORSTORE")+tlv("60","THAILAND")+tlv("62",tlv("05","ORM"+Date.now().toString().slice(-8)))+"6304";
  return payload+crc16(payload);
}
async function readRecord(env,kind,recordId) {
  const row=await env.DB.prepare("SELECT id,kind,owner_id,status,sort_order,data,created_at,updated_at FROM records WHERE id=? AND kind=?").bind(recordId,kind).first();
  return row?{...row,data:parse(row.data,{})}:null;
}
function recordView(row) { return {...row,data:parse(row.data,{})}; }
async function createRecord(env,kind,data,owner=null,status="active",sortOrder=0) {
  const rid=id(),ts=now();
  await env.DB.prepare("INSERT INTO records(id,kind,owner_id,status,sort_order,data,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)")
    .bind(rid,kind,owner,status,sortOrder,JSON.stringify(data),ts,ts).run();
  return await readRecord(env,kind,rid);
}
async function listRecords(env,kind,limit=250) {
  const r=await env.DB.prepare("SELECT id,kind,owner_id,status,sort_order,data,created_at,updated_at FROM records WHERE kind=? ORDER BY sort_order ASC,created_at DESC LIMIT ?").bind(kind,limit).all();
  return (r.results||[]).map(recordView);
}
async function updateRecord(env,kind,rid,patch) {
  const old=await readRecord(env,kind,rid);
  if(!old) return null;
  const data={...old.data,...(patch.data||{})};
  const status=patch.status===undefined?old.status:String(patch.status);
  const sortOrder=patch.sort_order===undefined?old.sort_order:Number(patch.sort_order);
  await env.DB.prepare("UPDATE records SET data=?,status=?,sort_order=?,updated_at=? WHERE id=? AND kind=?")
    .bind(JSON.stringify(data),status,sortOrder,now(),rid,kind).run();
  return await readRecord(env,kind,rid);
}
function base64Utf8(value) { return btoa(unescape(encodeURIComponent(String(value??"")))); }
function wrapBase64(value,width=76) { return String(value).match(new RegExp(".{1,"+width+"}","g"))?.join("\r\n")||""; }
async function sendGmailSmtp(env,to,subject,bodyHtml) {
  const sender=String(env.GMAIL_SENDER||"").trim();
  const password=String(env.GMAIL_APP_PASSWORD||"").replace(/\s+/g,"");
  const recipient=String(to||"").trim();
  if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(sender) || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(recipient) || !password) throw new Error("mail");
  const socket=connect({hostname:"smtp.gmail.com",port:465},{secureTransport:"on"});
  const reader=socket.readable.getReader();
  const writer=socket.writable.getWriter();
  let buffer="";
  async function response() {
    const lines=[];
    while(true) {
      const split=buffer.indexOf("\r\n");
      if(split>=0) {
        const line=buffer.slice(0,split);
        buffer=buffer.slice(split+2);
        lines.push(line);
        if(/^\d{3} /.test(line)) return lines.join("\n");
      } else {
        const chunk=await reader.read();
        if(chunk.done) throw new Error("mail");
        buffer+=dec.decode(chunk.value,{stream:true});
      }
    }
  }
  async function command(value,expected) {
    await writer.write(enc.encode(value+"\r\n"));
    const reply=await response();
    if(!reply.startsWith(expected)) throw new Error("mail");
    return reply;
  }
  try {
    const greeting=await response();
    if(!greeting.startsWith("220")) throw new Error("mail");
    await command("EHLO ormorstore","250");
    await command("AUTH LOGIN","334");
    await command(btoa(sender),"334");
    await command(btoa(password),"235");
    await command("MAIL FROM:<"+sender+">","250");
    const rcpt=await command("RCPT TO:<"+recipient+">","250");
    if(!rcpt.startsWith("250")&&!rcpt.startsWith("251")) throw new Error("mail");
    await command("DATA","354");
    const safeSubject=String(subject||"ormorstore").replace(/[\r\n]/g," ").slice(0,180);
    const html=String(bodyHtml||"");
    const mime=[
      "From: ormorstore <"+sender+">",
      "To: <"+recipient+">",
      "Subject: =?UTF-8?B?"+base64Utf8(safeSubject)+"?=",
      "MIME-Version: 1.0",
      "Content-Type: text/html; charset=UTF-8",
      "Content-Transfer-Encoding: base64",
      "",
      wrapBase64(base64Utf8(html))
    ].join("\r\n").split("\r\n").map(line=>line.startsWith(".")?"."+line:line).join("\r\n");
    await writer.write(enc.encode(mime+"\r\n.\r\n"));
    const sent=await response();
    if(!sent.startsWith("250")) throw new Error("mail");
    await writer.write(enc.encode("QUIT\r\n"));
    try { await response(); } catch {}
    return true;
  } finally {
    try { await writer.close(); } catch {}
    try { await reader.cancel(); } catch {}
    try { await socket.close(); } catch {}
  }
}
async function sendMail(env,to,subject,bodyHtml,recordId=null,template="system") {
  try {
    let sent=false;
    if(env.GMAIL_APP_PASSWORD && env.GMAIL_SENDER) {
      sent=await sendGmailSmtp(env,to,subject,bodyHtml);
    } else if(env.GMAIL_REFRESH_TOKEN && env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET && env.GMAIL_SENDER) {
      const tokenRes=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({client_id:env.GOOGLE_CLIENT_ID,client_secret:env.GOOGLE_CLIENT_SECRET,refresh_token:env.GMAIL_REFRESH_TOKEN,grant_type:"refresh_token"})});
      const token=await tokenRes.json();
      if(!token.access_token) throw new Error("mail");
      const mime=["To: "+to,"From: ormorstore <"+env.GMAIL_SENDER+">","Subject: =?UTF-8?B?"+base64Utf8(subject)+"?=","MIME-Version: 1.0","Content-Type: text/html; charset=UTF-8","","<!doctype html><html><body style=\"font-family:Arial,sans-serif;color:#334155;line-height:1.7\">"+bodyHtml+"</body></html>"].join("\r\n");
      const raw=btoa(unescape(encodeURIComponent(mime))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
      const response=await fetch("https://gmail.googleapis.com/gmail/v1/users/me/messages/send",{method:"POST",headers:{Authorization:"Bearer "+token.access_token,"content-type":"application/json"},body:JSON.stringify({raw})});
      if(!response.ok) throw new Error("mail");
      sent=true;
    } else {
      await env.DB.prepare("INSERT INTO email_logs(id,recipient,subject,template,status,message,record_id,created_at) VALUES(?,?,?,?,?,?,?,?)")
        .bind(id(),to,subject,template,"not_configured","ยังไม่ได้ตั้งค่าการส่งอีเมล",recordId,now()).run();
      return false;
    }
    await env.DB.prepare("INSERT INTO email_logs(id,recipient,subject,template,status,message,record_id,created_at) VALUES(?,?,?,?,?,?,?,?)")
      .bind(id(),to,subject,template,sent?"sent":"failed",sent?"ส่งอีเมลแล้ว":"ส่งอีเมลไม่สำเร็จ",recordId,now()).run();
    return sent;
  } catch(e) {
    console.error("mail delivery failed",e);
    await env.DB.prepare("INSERT INTO email_logs(id,recipient,subject,template,status,message,record_id,created_at) VALUES(?,?,?,?,?,?,?,?)")
      .bind(id(),to,subject,template,"failed","ส่งอีเมลไม่สำเร็จ",recordId,now()).run();
    return false;
  }
}
async function orderEmail(env,user,order,status) {
  const labels={awaiting_review:"ได้รับหลักฐานการชำระเงินแล้วและกำลังรอตรวจสอบ",paid:"ยืนยันการชำระเงินเรียบร้อยแล้ว",processing:"กำลังดำเนินการตามคำสั่งซื้อ",waiting_info:"กรุณาตรวจสอบข้อมูลเพิ่มเติมในบัญชีสมาชิก",completed:"ดำเนินการตามคำสั่งซื้อเรียบร้อยแล้ว",payment_failed:"หลักฐานการชำระเงินไม่ผ่านการตรวจสอบ",cancelled:"คำสั่งซื้อถูกยกเลิก",refunded:"ดำเนินการคืนเงินแล้ว"};
  const title="ormorstore แจ้งสถานะคำสั่งซื้อ";
  const body="<h2>"+title+"</h2><p>เรียนคุณ "+escapeHtml(user.name)+"</p><p>"+(labels[status]||"มีการอัปเดตคำสั่งซื้อของคุณ")+"</p><p><b>เลขคำสั่งซื้อ:</b> "+escapeHtml(order.data.orderNo||order.id)+"</p><p><b>สถานะ:</b> "+escapeHtml(labels[status]||status)+"</p><p>เข้าสู่ระบบ ormorstore เพื่อตรวจสอบรายละเอียดเพิ่มเติม</p><p>ขอบคุณที่ไว้วางใจใช้บริการ<br>ทีมงาน ormorstore</p>";
  await sendMail(env,user.email,title,body,order.id,"order_status");
}
function escapeHtml(s) { return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function parseOrder(order) { return {...order,data:parse(order.data,{})}; }
function publicOrderView(order) {
 const data=typeof order.data==="string"?parse(order.data,{}):{...(order.data||{})};
 delete data.totalCost;
 data.items=(data.items||[]).map(item=>{const copy={...item};delete copy.unitCost;delete copy.costSubtotal;return copy;});
 return {...order,data};
}
async function getOwnerOrder(env,user,oid) {
  const row=await env.DB.prepare("SELECT id,kind,owner_id,status,sort_order,data,created_at,updated_at FROM records WHERE id=? AND kind='order'").bind(oid).first();
  if(!row) return null;
  const order=parseOrder(row);
  if(!isAdmin(user) && order.owner_id!==user.id) return null;
  return order;
}
async function googleStart(url,env) {
  if(!env.GOOGLE_CLIENT_ID || !env.GOOGLE_REDIRECT_URI) return new Response("ระบบยังไม่พร้อมให้เข้าสู่ระบบ กรุณาติดต่อร้านค้า",{status:503,headers:{"content-type":"text/plain; charset=utf-8"}});
  const state=b64u(crypto.getRandomValues(new Uint8Array(24)));
  const u=new URL("https://accounts.google.com/o/oauth2/v2/auth");
  u.searchParams.set("client_id",env.GOOGLE_CLIENT_ID);
  u.searchParams.set("redirect_uri",env.GOOGLE_REDIRECT_URI);
  u.searchParams.set("response_type","code");
  u.searchParams.set("scope","openid email profile");
  u.searchParams.set("state",state);
  u.searchParams.set("prompt","select_account");
  return Response.redirect(u.toString(),302);
}
async function googleCallback(req,url,env) {
  const state=url.searchParams.get("state"),expected=cookie(req,"ormor_oauth");
  if(!state || state!==expected || !url.searchParams.get("code")) return Response.redirect(url.origin+"/?login=failed",302);
  try {
    const tokenRes=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({code:url.searchParams.get("code"),client_id:env.GOOGLE_CLIENT_ID,client_secret:env.GOOGLE_CLIENT_SECRET,redirect_uri:env.GOOGLE_REDIRECT_URI,grant_type:"authorization_code"})});
    const token=await tokenRes.json();
    if(!token.id_token) throw new Error("login");
    const infoRes=await fetch("https://oauth2.googleapis.com/tokeninfo?id_token="+encodeURIComponent(token.id_token));
    const info=await infoRes.json();
    if(info.aud!==env.GOOGLE_CLIENT_ID || info.email_verified!=="true" || !info.sub || !info.email) throw new Error("login");
    const email=info.email.toLowerCase();
    const ownerEmail=String(env.OWNER_EMAIL||"").toLowerCase().trim();
    const existing=await env.DB.prepare("SELECT * FROM users WHERE google_sub=? OR email=?").bind(info.sub,email).first();
    let uid=existing?.id||id();
    let role=existing?.role||"member";
    if(ownerEmail && email===ownerEmail) role="owner";
    const name=String(info.name||info.given_name||email.split("@")[0]).slice(0,90);
    await env.DB.prepare("INSERT INTO users(id,google_sub,email,name,avatar_url,role,status,permissions,created_at,updated_at) VALUES(?,?,?,?,?,?, 'active','{}',?,?) ON CONFLICT(google_sub) DO UPDATE SET email=excluded.email,name=excluded.name,avatar_url=excluded.avatar_url,role=CASE WHEN excluded.role='owner' THEN 'owner' ELSE users.role END,updated_at=excluded.updated_at")
      .bind(uid,info.sub,email,name,info.picture||null,role,now(),now()).run();
    const user=await env.DB.prepare("SELECT id,email,name,role FROM users WHERE google_sub=?").bind(info.sub).first();
    const tokenValue=await sign({sub:user.id,exp:Date.now()+7*24*60*60*1000},env.SESSION_SECRET);
    if(!tokenValue) throw new Error("session");
    const headers=new Headers({Location:url.origin+"/"});
    headers.append("Set-Cookie",setCookie("ormor_oauth","",0));
    headers.append("Set-Cookie",setCookie(COOKIE,tokenValue));
    await audit(env,user,"login","user",user.id,{provider:"google"});
    return new Response(null,{status:302,headers});
  } catch(e) {
    console.error("google sign in failed",e);
    return Response.redirect(url.origin+"/?login=failed",302);
  }
}
async function fileAccess(env,user,file) {
  if(file.visibility==="public") return true;
  if(!user) return false;
  if(isAdmin(user)) return true;
  if(file.owner_id===user.id) return true;
  if(file.record_id) {
    const row=await env.DB.prepare("SELECT owner_id,kind,data,status FROM records WHERE id=?").bind(file.record_id).first();
    if(row && row.owner_id===user.id) return true;
    if(row && row.kind==="announcement" && row.status==="published") return true;
  }
  return false;
}
async function handleApi(req,url,env,user) {
  const path=url.pathname;
  if(path==="/api/bootstrap" && req.method==="GET") {
    const products=(await listRecords(env,"product",300)).filter(x=>x.status==="active" && x.data.visible!==false).map(x=>{const copy={...x,data:{...x.data}};delete copy.data.cost;return copy;});
    const coupons=(await listRecords(env,"coupon",300)).filter(x=>x.status==="active" && (!x.data.startsAt || new Date(x.data.startsAt)<=new Date()) && (!x.data.expiresAt || new Date(x.data.expiresAt)>new Date())).map(x=>({id:x.id,code:x.data.code,type:x.data.type,value:x.data.value,minSpend:x.data.minSpend,expiresAt:x.data.expiresAt,description:x.data.description}));
    const faqs=(await listRecords(env,"faq",200)).filter(x=>x.status==="active");
    const anns=(await listRecords(env,"announcement",100)).filter(x=>x.status==="published");
    const sorted=anns.sort((a,b)=>(Number(!!b.data.isImportant)-Number(!!a.data.isImportant))||Number(a.data.homePosition||99)-Number(b.data.homePosition||99));
    const store=await setting(env,"store",{name:"ormorstore"});
    const payment=await setting(env,"payment",{});
    const contact=await setting(env,"contact",{});
    const policies=await setting(env,"policies",{terms:"",privacy:"",refund:""});
    return json({ok:true,user,products,announcements:sorted,coupons,faqs,store,payment:{configured:!!(payment.promptpayId&&payment.qrEnabled),promptpayId:payment.promptpayId||"",promptpayType:payment.promptpayType||"phone",recipientName:payment.recipientName||""},contact,policies});
  }
  if(path==="/api/auth/logout" && req.method==="POST") return new Response(JSON.stringify({ok:true}),{status:200,headers:{"content-type":"application/json; charset=utf-8","set-cookie":clearCookie(COOKIE)}});
  if(path==="/api/profile" && req.method==="PATCH") {
    const u=await requireUser(req,env),b=await req.json();
    const name=String(b.name||"").trim().slice(0,90);
    if(!name) return fail(400);
    await env.DB.prepare("UPDATE users SET name=?,updated_at=? WHERE id=?").bind(name,now(),u.id).run();
    await audit(env,u,"profile.update","user",u.id,{name});
    return json({ok:true});
  }
  if(path==="/api/me/orders" && req.method==="GET") {
    const u=await requireUser(req,env);
    const r=await env.DB.prepare("SELECT id,status,data,created_at,updated_at FROM records WHERE kind='order' AND owner_id=? ORDER BY created_at DESC LIMIT 100").bind(u.id).all();
    return json({ok:true,items:(r.results||[]).map(publicOrderView)});
  }

  if(path==="/api/me/coupons" && req.method==="GET") {
    await requireUser(req,env);
    const items=(await listRecords(env,"coupon",500)).filter(x=>x.status==="active" && (!x.data.startsAt || new Date(x.data.startsAt)<=new Date()) && (!x.data.expiresAt || new Date(x.data.expiresAt)>new Date()));
    return json({ok:true,items:items.map(x=>({id:x.id,code:x.data.code,type:x.data.type,value:x.data.value,minSpend:x.data.minSpend,expiresAt:x.data.expiresAt,description:x.data.description}))});
  }
  if(path==="/api/me/refunds" && req.method==="GET") {
    const u=await requireUser(req,env);
    const r=await env.DB.prepare("SELECT id,status,data,created_at,updated_at FROM records WHERE kind='refund' AND owner_id=? ORDER BY created_at DESC LIMIT 100").bind(u.id).all();
    return json({ok:true,items:(r.results||[]).map(x=>({...x,data:parse(x.data,{})}))});
  }
  if(path==="/api/refunds" && req.method==="POST") {
    const u=await requireUser(req,env),b=await req.json();
    const order=await getOwnerOrder(env,u,String(b.orderId||""));
    if(!order || order.status!=="completed") return fail(400);
    const prior=await env.DB.prepare("SELECT id FROM records WHERE kind='refund' AND owner_id=? AND json_extract(data,'$.orderId')=? AND status IN ('pending','approved','refunded') LIMIT 1").bind(u.id,order.id).first();
    if(prior) return fail(409);
    const refund=await createRecord(env,"refund",{orderId:order.id,orderNo:order.data.orderNo,amount:Number(order.data.total||0),reason:String(b.reason||"").slice(0,1500),bankName:String(b.bankName||"").slice(0,100),accountName:String(b.accountName||"").slice(0,120),accountNumber:String(b.accountNumber||"").slice(0,60)},u.id,"pending");
    await notifyAdmins(env,"มีคำร้องขอคืนเงิน",order.data.orderNo+" รอตรวจสอบ","/admin/refunds");
    await notify(env,u.id,"ได้รับคำร้องขอคืนเงินแล้ว","ร้านได้รับคำร้องและกำลังตรวจสอบ","/account");
    await audit(env,u,"refund.create","refund",refund.id,{orderId:order.id});
    return json({ok:true,id:refund.id},201);
  }
  if(path==="/api/me/notifications" && req.method==="GET") {
    const u=await requireUser(req,env);
    const r=await env.DB.prepare("SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 100").bind(u.id).all();
    return json({ok:true,items:r.results||[]});
  }
  const nmatch=path.match(/^\/api\/me\/notifications\/([^/]+)\/read$/);
  if(nmatch && req.method==="POST") {
    const u=await requireUser(req,env);
    await env.DB.prepare("UPDATE notifications SET read_at=? WHERE id=? AND user_id=?").bind(now(),nmatch[1],u.id).run();
    return json({ok:true});
  }
  if(path==="/api/orders" && req.method==="POST") {
    const u=await requireUser(req,env),b=await req.json();
    if(!Array.isArray(b.items)||!b.items.length) return fail(400);
    const items=[],nowIso=now(); let subtotal=0,totalCost=0;
    for(const line of b.items.slice(0,30)) {
      const p=await readRecord(env,"product",String(line.productId||""));
      const qty=Math.max(1,Math.min(99,Number(line.qty)||1));
      if(!p||p.status!=="active") return fail(400);
      const price=Number(u.role==="agent"||u.role==="reseller" ? (p.data.agentPrice||p.data.price) : p.data.price);
      if(!Number.isFinite(price)||price<0) return fail(400);
      const unitCost=Math.max(0,Number(p.data.cost||0));
      items.push({productId:p.id,title:p.data.title||"สินค้า",category:p.data.category||"app",qty,unitPrice:price,subtotal:price*qty,unitCost,costSubtotal:unitCost*qty,details:line.details||{}});
      subtotal+=price*qty;
      totalCost+=unitCost*qty;
    }
    let discount=0,coupon=null,appliedCoupon=null;
    if(b.couponCode) {
      const list=await listRecords(env,"coupon",1000);
      const c=list.find(x=>x.status==="active" && String(x.data.code||"").trim().toLowerCase()===String(b.couponCode).trim().toLowerCase());
      if(!c || (c.data.startsAt && new Date(c.data.startsAt)>new Date()) || (c.data.expiresAt && new Date(c.data.expiresAt)<=new Date()) || subtotal<Number(c.data.minSpend||0)) return fail(400);
      if(Number(c.data.usageLimit||0)>0 && Number(c.data.usageCount||0)>=Number(c.data.usageLimit)) return fail(400);
      if(Number(c.data.perUserLimit||0)>0) {
        const prior=await env.DB.prepare("SELECT data FROM records WHERE kind='order' AND owner_id=?").bind(u.id).all();
        const used=(prior.results||[]).filter(x=>parse(x.data,{}).coupon===c.id).length;
        if(used>=Number(c.data.perUserLimit)) return fail(400);
      }
      if(Array.isArray(c.data.categories) && c.data.categories.length && items.some(i=>!c.data.categories.includes(i.category))) return fail(400);
      if(Array.isArray(c.data.productIds) && c.data.productIds.length && items.some(i=>!c.data.productIds.includes(i.productId))) return fail(400);
      discount=c.data.type==="percent"?subtotal*Math.min(100,Number(c.data.value||0))/100:Math.min(subtotal,Number(c.data.value||0));
      coupon=c.id;appliedCoupon=c;
    }
    const total=Math.max(0,Math.round((subtotal-discount)*100)/100);
    const orderNo="OM"+new Date().toISOString().slice(2,10).replace(/-/g,"")+Math.random().toString(36).slice(2,7).toUpperCase();
    const data={orderNo,items,subtotal,discount,total,coupon,totalCost,customer:{name:u.name,email:u.email},details:b.details||{},history:[{status:"pending_payment",at:nowIso,by:u.id}],slipId:null};
    const created=await createRecord(env,"order",data,u.id,"pending_payment",0);
    if(appliedCoupon) await updateRecord(env,"coupon",appliedCoupon.id,{data:{usageCount:Number(appliedCoupon.data.usageCount||0)+1}});
    await notifyAdmins(env,"มีคำสั่งซื้อใหม่",orderNo+" ยอด "+total.toFixed(2)+" บาท","/admin/orders");
    await audit(env,u,"order.create","order",created.id,{orderNo,total});
    const payment=await setting(env,"payment",{});
    const qrPayload=payment.promptpayId && payment.qrEnabled ? promptpayPayload(payment.promptpayId,payment.promptpayType||"phone",total) : null;
    return json({ok:true,order:{...publicOrderView(created),id:created.id,status:created.status},payment:{configured:!!qrPayload,qrPayload,recipientName:payment.recipientName||"",amount:total,expiryMinutes:Number(payment.paymentExpiryMinutes||30)}},201);
  }

  const cancelMatch=path.match(/^\/api\/orders\/([^/]+)\/cancel$/);
  if(cancelMatch && req.method==="POST") {
    const u=await requireUser(req,env),order=await getOwnerOrder(env,u,cancelMatch[1]);
    if(!order || !["pending_payment","payment_failed"].includes(order.status)) return fail(400);
    order.data.history=(order.data.history||[]).concat([{status:"cancelled",at:now(),by:u.id}]);
    await env.DB.prepare("UPDATE records SET status='cancelled',data=?,updated_at=? WHERE id=?").bind(JSON.stringify(order.data),now(),order.id).run();
    await notifyAdmins(env,"ลูกค้ายกเลิกคำสั่งซื้อ",order.data.orderNo||order.id,"/admin/orders");
    await audit(env,u,"order.cancel","order",order.id,{});
    return json({ok:true});
  }
  const omatch=path.match(/^\/api\/orders\/([^/]+)$/);
  if(omatch && req.method==="GET") {
    const u=await requireUser(req,env),o=await getOwnerOrder(env,u,omatch[1]);
    return o?json({ok:true,order:publicOrderView(o)}):fail(404);
  }
  if(path==="/api/agent/apply" && req.method==="POST") {
    const u=await requireUser(req,env);
    if(["agent","reseller","owner","admin"].includes(u.role)) return fail(409);
    const b=await req.json();
    const item=await createRecord(env,"agent_application",{name:u.name,email:u.email,phone:String(b.phone||""),social:String(b.social||""),reason:String(b.reason||""),userId:u.id},u.id,"pending");
    await notifyAdmins(env,"มีใบสมัครตัวแทนใหม่",u.name+" ส่งใบสมัครตัวแทน","/admin/agents");
    return json({ok:true,id:item.id},201);
  }

  if(path==="/api/me/tickets" && req.method==="GET") {
    const u=await requireUser(req,env);
    const r=await env.DB.prepare("SELECT id,status,data,created_at,updated_at FROM records WHERE kind='ticket' AND owner_id=? ORDER BY created_at DESC LIMIT 100").bind(u.id).all();
    return json({ok:true,items:(r.results||[]).map(x=>({...x,data:parse(x.data,{})}))});
  }
  const memberTicketReply=path.match(/^\/api\/tickets\/([^/]+)\/reply$/);
  if(memberTicketReply && req.method==="POST") {
    const u=await requireUser(req,env),ticket=await readRecord(env,"ticket",memberTicketReply[1]),b=await req.json();
    if(!ticket || ticket.owner_id!==u.id) return fail(404);
    const message=String(b.message||"").trim().slice(0,5000);
    if(!message) return fail(400);
    ticket.data.messages=(ticket.data.messages||[]).concat([{by:"customer",userId:u.id,name:u.name,message,at:now()}]);
    await env.DB.prepare("UPDATE records SET data=?,status='open',updated_at=? WHERE id=?").bind(JSON.stringify(ticket.data),now(),ticket.id).run();
    await notifyAdmins(env,"ลูกค้าตอบกลับข้อความ",u.name+" ส่งข้อความเพิ่มเติม","/admin/support");
    await audit(env,u,"ticket.reply","ticket",ticket.id,{});
    return json({ok:true});
  }
  const adminTicketReply=path.match(/^\/api\/admin\/tickets\/([^/]+)\/reply$/);
  if(adminTicketReply && req.method==="POST") {
    const a=await requireAdmin(req,env,"support"),ticket=await readRecord(env,"ticket",adminTicketReply[1]),b=await req.json();
    if(!ticket) return fail(404);
    const message=String(b.message||"").trim().slice(0,5000);
    if(!message) return fail(400);
    ticket.data.messages=(ticket.data.messages||[]).concat([{by:"admin",userId:a.id,name:a.name,message,at:now()}]);
    await env.DB.prepare("UPDATE records SET data=?,status='answered',updated_at=? WHERE id=?").bind(JSON.stringify(ticket.data),now(),ticket.id).run();
    const customer=await env.DB.prepare("SELECT id,email,name FROM users WHERE id=?").bind(ticket.owner_id).first();
    if(customer) {
      await notify(env,customer.id,"แอดมินตอบกลับแล้ว",ticket.data.subject||"มีข้อความตอบกลับ","/account");
      await sendMail(env,customer.email,"ormorstore ตอบกลับคำถามของคุณ","<h2>แอดมินตอบกลับแล้ว</h2><p>เรียนคุณ "+escapeHtml(customer.name)+"</p><p>"+escapeHtml(message)+"</p><p>เข้าสู่ระบบเพื่อดูรายละเอียดเพิ่มเติม</p>",ticket.id,"support_reply");
    }
    await audit(env,a,"ticket.reply","ticket",ticket.id,{});
    return json({ok:true});
  }
  if(path==="/api/tickets" && req.method==="POST") {
    const u=await requireUser(req,env),b=await req.json();
    const item=await createRecord(env,"ticket",{subject:String(b.subject||"").slice(0,150),message:String(b.message||"").slice(0,5000),orderId:b.orderId||null,priority:"normal",messages:[],customerName:u.name,customerEmail:u.email},u.id,"open");
    await notifyAdmins(env,"มีข้อความติดต่อใหม่",u.name+" ส่งคำถามถึงร้าน","/admin/support");
    return json({ok:true,id:item.id},201);
  }
  if(path==="/api/files" && req.method==="GET") {
    const u=await requireUser(req,env);
    const r=await env.DB.prepare("SELECT DISTINCT f.id,f.record_id,f.category,f.filename,f.content_type,f.size,f.created_at FROM files f LEFT JOIN records r ON r.id=f.record_id WHERE f.owner_id=? OR (r.owner_id=? AND r.kind='order') ORDER BY f.created_at DESC LIMIT 100").bind(u.id,u.id).all();
    return json({ok:true,items:r.results||[]});
  }
  const fileMatch=path.match(/^\/api\/files\/([^/]+)$/);
  if(fileMatch && req.method==="GET") {
    const file=await env.DB.prepare("SELECT * FROM files WHERE id=?").bind(fileMatch[1]).first();
    if(!file || !(await fileAccess(env,user,file))) return fail(404);
    const obj=await env.FILES.get(file.object_key);
    if(!obj) return fail(404);
    const preview=url.searchParams.get("preview")==="1" && file.content_type==="application/pdf";
    const safeName=String(file.filename).replace(/["\r\n]/g,"_");
    return new Response(obj.body,{headers:{"content-type":file.content_type||"application/octet-stream","content-length":String(file.size),"content-disposition":(preview?"inline":"attachment")+"; filename*=UTF-8''"+encodeURIComponent(safeName),"cache-control":file.visibility==="public"?"public, max-age=300":"private, no-store","x-content-type-options":"nosniff"}});
  }
  if(path==="/api/uploads" && req.method==="POST") {
    const u=await requireUser(req,env),form=await req.formData(),category=String(form.get("category")||"general"),recordId=String(form.get("recordId")||"");
    const valid=["slip","announcement","product","delivery","ticket","avatar","general"];
    if(!valid.includes(category)) return fail(400);
    if(["announcement","product","delivery"].includes(category) && !isAdmin(u)) return fail(403);
    let parent=null;
    if(recordId) {
      const row=await env.DB.prepare("SELECT id,kind,owner_id,status,data FROM records WHERE id=?").bind(recordId).first();
      if(!row) return fail(404);
      if(!isAdmin(u)&&row.owner_id!==u.id) return fail(403);
      parent=row;
    }
    const files=form.getAll("files").filter(f=>typeof f==="object" && f.size>0);
    if(!files.length || files.length>15) return fail(400);
    if(category==="slip" && (files.length!==1 || parent?.kind!=="order" || !["pending_payment","payment_failed"].includes(parent.status))) return fail(409);
    if(category==="delivery" && parent?.kind!=="order") return fail(400);
    if(category==="announcement" && parent?.kind!=="announcement") return fail(400);
    if(category==="product" && parent?.kind!=="product") return fail(400);
    const out=[];
    for(const file of files) {
      if(file.size>75*1024*1024) return fail(413);
      let sha256=null;
      if(category==="slip") {
        const digest=await crypto.subtle.digest("SHA-256",await file.arrayBuffer());
        sha256=Array.from(new Uint8Array(digest)).map(b=>b.toString(16).padStart(2,"0")).join("");
        const duplicate=await env.DB.prepare("SELECT id,record_id FROM files WHERE category='slip' AND sha256=? LIMIT 1").bind(sha256).first();
        if(duplicate) {
          await audit(env,u,"slip.duplicate","file",duplicate.id,{attemptedOrderId:recordId});
          await notifyAdmins(env,"ตรวจพบสลิปซ้ำ","มีการส่งหลักฐานชำระเงินที่ซ้ำกับรายการเดิม","/admin/payments");
          return fail(409);
        }
      }
      const fileId=id(),filename=String(file.name||"file").replace(/[\\/\r\n]/g,"_").slice(0,180);
      const objectKey="uploads/"+new Date().toISOString().slice(0,10)+"/"+fileId;
      await env.FILES.put(objectKey,file.stream(),{httpMetadata:{contentType:file.type||"application/octet-stream"}});
      const visibility=category==="product"?"public":"private";
      await env.DB.prepare("INSERT INTO files(id,owner_id,record_id,category,object_key,filename,content_type,size,visibility,created_at,sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
        .bind(fileId,u.id,recordId||null,category,objectKey,filename,file.type||"application/octet-stream",file.size,visibility,now(),sha256).run();
      out.push({id:fileId,filename,contentType:file.type||"application/octet-stream",size:file.size,url:"/api/files/"+fileId});
      if(category==="slip" && parent?.kind==="order") {
        const order=parseOrder(parent);
        order.data.slipId=fileId;
        order.data.slipFilename=filename;
        order.data.history=(order.data.history||[]).concat([{status:"awaiting_review",at:now(),by:u.id}]);
        await env.DB.prepare("UPDATE records SET status='awaiting_review',data=?,updated_at=? WHERE id=?").bind(JSON.stringify(order.data),now(),recordId).run();
        await notifyAdmins(env,"ลูกค้าอัปโหลดสลิปแล้ว",(order.data.orderNo||recordId)+" รอตรวจสอบ","/admin/payments");
        await notify(env,u.id,"ได้รับสลิปแล้ว","ร้านได้รับหลักฐานการชำระเงินแล้วและกำลังตรวจสอบ","/orders");
        await orderEmail(env,u,{...order,status:"awaiting_review"},"awaiting_review");
      }
    }

      if(category==="delivery" && parent?.kind==="order") {
        const order=await readRecord(env,"order",recordId);
        order.data.deliveryFiles=(order.data.deliveryFiles||[]).concat(out);
        await env.DB.prepare("UPDATE records SET data=?,updated_at=? WHERE id=?").bind(JSON.stringify(order.data),now(),recordId).run();
        await notify(env,parent.owner_id,"มีไฟล์ส่งมอบในคำสั่งซื้อ","ร้านเพิ่มไฟล์สำหรับคำสั่งซื้อของคุณแล้ว","/orders");
      }
    await audit(env,u,"files.upload",category,recordId||null,{count:out.length});
    return json({ok:true,files:out},201);
  }

  if(path==="/api/admin/orders" && req.method==="GET") {
    await requireAdmin(req,env,"orders");
    const r=await env.DB.prepare("SELECT id,kind,owner_id,status,sort_order,data,created_at,updated_at FROM records WHERE kind='order' ORDER BY created_at DESC LIMIT 500").all();
    return json({ok:true,items:(r.results||[]).map(parseOrder)});
  }
  const workMatch=path.match(/^\/api\/admin\/orders\/([^/]+)\/work$/);
  if(workMatch && req.method==="POST") {
    const a=await requireAdmin(req,env,"orders"),b=await req.json(),order=await readRecord(env,"order",workMatch[1]);
    if(!order) return fail(404);
    const allowed=["start","game_done","delivery_done","request_info"];
    if(!allowed.includes(b.action)) return fail(400);
    if(!["paid","processing","waiting_info"].includes(order.status)) return fail(409);
    if(b.action==="start" && order.status!=="paid") return fail(409);
    if(b.action==="game_done" && !(order.data.items||[]).some(i=>i.category==="game")) return fail(400);
    order.data.operations=order.data.operations||{};
    if(order.data.operations[b.action]) return fail(409);
    const stamp=now();
    order.data.operations[b.action]={at:stamp,by:a.id,note:String(b.note||"").slice(0,500)};
    if(b.action==="start") order.status="processing";
    if(b.action==="request_info") order.status="waiting_info";
    if(b.action==="delivery_done") order.status="completed";
    order.data.history=(order.data.history||[]).concat([{status:order.status,at:stamp,by:a.id,action:b.action,note:String(b.note||"").slice(0,400)}]);
    await env.DB.prepare("UPDATE records SET status=?,data=?,updated_at=? WHERE id=?").bind(order.status,JSON.stringify(order.data),stamp,order.id).run();
    const customer=await env.DB.prepare("SELECT id,email,name,total_spend FROM users WHERE id=?").bind(order.owner_id).first();
    if(customer) {
      const title=b.action==="game_done"?"เติมเกมเรียบร้อยแล้ว":b.action==="delivery_done"?"ส่งมอบสินค้าเรียบร้อยแล้ว":b.action==="request_info"?"ต้องการข้อมูลเพิ่มเติม":"กำลังดำเนินการตามคำสั่งซื้อ";
      await notify(env,customer.id,title,(order.data.orderNo||order.id)+" · "+title,"/orders");
      if(["game_done","delivery_done"].includes(b.action)) {
        const subject="ormorstore แจ้งสถานะคำสั่งซื้อ";
        const html="<h2>"+escapeHtml(title)+"</h2><p>เรียนคุณ "+escapeHtml(customer.name)+"</p><p>"+escapeHtml(title)+" ตามคำสั่งซื้อของคุณเรียบร้อยแล้ว</p><p>เลขคำสั่งซื้อ: "+escapeHtml(order.data.orderNo||order.id)+"</p><p>เข้าสู่ระบบ ormorstore เพื่อตรวจสอบรายละเอียดเพิ่มเติม</p><p>ทีมงาน ormorstore</p>";
        await sendMail(env,customer.email,subject,html,order.id,"order_work");
      }
      if(b.action==="delivery_done") await env.DB.prepare("UPDATE users SET total_spend=total_spend+?,updated_at=? WHERE id=?").bind(Number(order.data.total||0),stamp,customer.id).run();
    }
    await audit(env,a,"order.work."+b.action,"order",order.id,{note:b.note||""});
    return json({ok:true,status:order.status});
  }
  if(path==="/api/admin/overview" && req.method==="GET") {
    const a=await requireAdmin(req,env,"dashboard");
    const all=await env.DB.prepare("SELECT kind,status,owner_id,data,created_at FROM records").all();
    const rows=all.results||[],orders=rows.filter(x=>x.kind==="order"),users=await env.DB.prepare("SELECT COUNT(*) total FROM users").first();
    const today=new Date().toISOString().slice(0,10);
    const sum=(list)=>list.reduce((n,x)=>n+Number(parse(x.data,{}).total||0),0);
    const paid=orders.filter(x=>["paid","processing","waiting_info","completed","refunded"].includes(x.status));
    const recent=orders.sort((a,b)=>b.created_at.localeCompare(a.created_at)).slice(0,8).map(parseOrder);
    return json({ok:true,stats:{salesToday:sum(paid.filter(x=>x.created_at.startsWith(today))),salesMonth:sum(paid.filter(x=>x.created_at.slice(0,7)===today.slice(0,7))),salesAll:sum(paid),ordersToday:orders.filter(x=>x.created_at.startsWith(today)).length,orderCount:orders.length,pendingSlips:orders.filter(x=>x.status==="awaiting_review").length,waitingWork:orders.filter(x=>["paid","processing","waiting_info"].includes(x.status)).length,completed:orders.filter(x=>x.status==="completed").length,members:Number(users?.total||0),agents:await env.DB.prepare("SELECT COUNT(*) total FROM users WHERE role IN ('agent','reseller')").then(x=>Number(x.total||0)),pendingAgents:rows.filter(x=>x.kind==="agent_application"&&x.status==="pending").length},recent});
  }
  if(path==="/api/admin/settings" && req.method==="GET") {
    await requireAdmin(req,env,"settings");
    const r=await env.DB.prepare("SELECT key,value FROM settings").all();
    return json({ok:true,settings:Object.fromEntries((r.results||[]).map(x=>[x.key,parse(x.value,{} )]))});
  }
  const settingMatch=path.match(/^\/api\/admin\/settings\/([a-zA-Z0-9_-]+)$/);
  if(settingMatch && req.method==="PUT") {
    const a=await requireAdmin(req,env,"settings"),body=await req.json();
    const key=settingMatch[1],allowed=["store","payment","contact","policies","homepage","notifications"];
    if(!allowed.includes(key)) return fail(400);
    await saveSetting(env,key,body);
    await audit(env,a,"setting.update",key,null,{});
    return json({ok:true});
  }
  if(path==="/api/admin/users" && req.method==="GET") {
    await requireAdmin(req,env,"members");
    const r=await env.DB.prepare("SELECT id,email,name,avatar_url,role,status,permissions,total_spend,created_at FROM users ORDER BY created_at DESC LIMIT 500").all();
    return json({ok:true,items:(r.results||[]).map(x=>({...x,permissions:parse(x.permissions,{})}))});
  }
  const userMatch=path.match(/^\/api\/admin\/users\/([^/]+)$/);
  if(userMatch && req.method==="PATCH") {
    const a=await requireAdmin(req,env,"members"),b=await req.json(),target=await env.DB.prepare("SELECT id,role FROM users WHERE id=?").bind(userMatch[1]).first();
    if(!target || (target.role==="owner" && a.role!=="owner")) return fail(403);
    if(b.role!==undefined && ["owner","admin","manager"].includes(String(b.role)) && a.role!=="owner") return fail(403);
    if(a.role!=="owner" && ["admin","manager"].includes(target.role) && b.role!==undefined && b.role!==target.role) return fail(403);
    const fields=[],values=[];
    for(const k of ["name","role","status"]) if(b[k]!==undefined){fields.push(k+"=?");values.push(String(b[k]));}
    if(b.permissions!==undefined){fields.push("permissions=?");values.push(JSON.stringify(b.permissions));}
    if(!fields.length) return fail(400);
    fields.push("updated_at=?");values.push(now(),target.id);
    await env.DB.prepare("UPDATE users SET "+fields.join(",")+" WHERE id=?").bind(...values).run();
    await audit(env,a,"user.update","user",target.id,b);
    return json({ok:true});
  }

  if(path==="/api/admin/notifications" && req.method==="GET") {
    await requireAdmin(req,env,"notifications");
    const r=await env.DB.prepare("SELECT n.*,u.name AS recipient_name,u.email AS recipient_email FROM notifications n LEFT JOIN users u ON u.id=n.user_id ORDER BY n.created_at DESC LIMIT 300").all();
    return json({ok:true,items:r.results||[]});
  }
  const adminNotifRead=path.match(/^\/api\/admin\/notifications\/([^/]+)\/read$/);
  if(adminNotifRead && req.method==="POST") {
    await requireAdmin(req,env,"notifications");
    await env.DB.prepare("UPDATE notifications SET read_at=? WHERE id=?").bind(now(),adminNotifRead[1]).run();
    return json({ok:true});
  }
  if(path==="/api/admin/email-logs" && req.method==="GET") {
    await requireAdmin(req,env,"email");
    const r=await env.DB.prepare("SELECT * FROM email_logs ORDER BY created_at DESC LIMIT 200").all();
    return json({ok:true,items:r.results||[]});
  }
  if(path==="/api/admin/email/test" && req.method==="POST") {
    const a=await requireAdmin(req,env,"email"),b=await req.json();
    const to=String(b.to||a.email);
    if(!to.includes("@")) return fail(400);
    const ok=await sendMail(env,to,"ทดสอบการแจ้งเตือนจาก ormorstore","<h2>ทดสอบการส่งอีเมล</h2><p>ระบบแจ้งเตือนของ ormorstore ส่งอีเมลทดสอบได้แล้ว</p>",null,"test");
    return json({ok,configured:!!((env.GMAIL_APP_PASSWORD&&env.GMAIL_SENDER)||(env.GMAIL_REFRESH_TOKEN&&env.GOOGLE_CLIENT_ID&&env.GOOGLE_CLIENT_SECRET))});
  }
  const fetchedMatch=path.match(/^\/api\/admin\/orders\/([^/]+)\/mark-email-fetched$/);
  if(fetchedMatch && req.method==="POST") {
    const a=await requireAdmin(req,env,"apps"),order=await readRecord(env,"order",fetchedMatch[1]);
    if(!order || !(order.data.items||[]).some(i=>i.category==="app") || !["paid","processing","waiting_info"].includes(order.status)) return fail(400);
    if(order.data.emailFetched) return fail(409);
    order.data.emailFetched=true;
    order.data.emailFetchedAt=now();
    order.data.history=(order.data.history||[]).concat([{action:"email_fetched",at:now(),by:a.id}]);
    await env.DB.prepare("UPDATE records SET status='completed',data=?,updated_at=? WHERE id=?").bind(JSON.stringify(order.data),now(),order.id).run();
    const customer=await env.DB.prepare("SELECT id,email,name,total_spend FROM users WHERE id=?").bind(order.owner_id).first();
    if(customer) {
      await env.DB.prepare("UPDATE users SET total_spend=total_spend+?,updated_at=? WHERE id=?").bind(Number(order.data.total||0),now(),customer.id).run();
      await notify(env,customer.id,"ดึงอีเมลเรียบร้อยแล้ว","ร้านดำเนินการตามคำสั่งซื้อและดึงอีเมลเรียบร้อยแล้ว","/orders");
      const subject="ormorstore แจ้งว่าดึงอีเมลเรียบร้อยแล้ว";
      const body="<h2>ดำเนินการเรียบร้อยแล้ว</h2><p>เรียนคุณ "+escapeHtml(customer.name)+"</p><p>ทางร้าน ormorstore ขอแจ้งว่าได้ดำเนินการตามคำสั่งซื้อและดึงอีเมลเรียบร้อยแล้ว</p><p><b>เลขคำสั่งซื้อ:</b> "+escapeHtml(order.data.orderNo||order.id)+"</p><p><b>สินค้า:</b> "+escapeHtml((order.data.items||[]).map(i=>i.title).join(", "))+"</p><p>เข้าสู่ระบบเพื่อดูรายละเอียดคำสั่งซื้อของคุณ</p><p>ขอบคุณที่ใช้บริการ ormorstore</p>";
      await sendMail(env,customer.email,subject,body,order.id,"email_fetched");
    }
    await audit(env,a,"order.email_fetched","order",order.id,{});
    return json({ok:true});
  }
  const statusMatch=path.match(/^\/api\/admin\/orders\/([^/]+)\/status$/);
  if(statusMatch && req.method==="POST") {
    const a=await requireAdmin(req,env,"orders"),b=await req.json(),order=await readRecord(env,"order",statusMatch[1]);
    if(!order || !ORDER_STATUSES.includes(b.status)) return fail(400);
    if(b.status==="paid" && order.status!=="awaiting_review" && order.status!=="pending_payment") return fail(409);
    if(b.status==="completed" && !["processing","waiting_info","paid"].includes(order.status)) return fail(409);
    order.data.history=(order.data.history||[]).concat([{status:b.status,at:now(),by:a.id,note:String(b.note||"").slice(0,400)}]);
    if(b.note) order.data.adminNote=String(b.note).slice(0,1000);
    const previousStatus=order.status;
    await env.DB.prepare("UPDATE records SET status=?,data=?,updated_at=? WHERE id=?").bind(b.status,JSON.stringify(order.data),now(),order.id).run();
    const customer=await env.DB.prepare("SELECT id,email,name,total_spend FROM users WHERE id=?").bind(order.owner_id).first();
    if(customer && b.status==="completed" && previousStatus!=="completed") await env.DB.prepare("UPDATE users SET total_spend=total_spend+?,updated_at=? WHERE id=?").bind(Number(order.data.total||0),now(),customer.id).run();
    const label={paid:"ยืนยันการชำระเงินแล้ว",processing:"กำลังดำเนินการ",waiting_info:"ต้องการข้อมูลเพิ่มเติม",completed:"ดำเนินการสำเร็จ",payment_failed:"สลิปไม่ผ่านการตรวจสอบ",cancelled:"ยกเลิกคำสั่งซื้อ",refunded:"คืนเงินแล้ว",awaiting_review:"รอตรวจสอบสลิป"};
    if(customer){await notify(env,customer.id,"อัปเดตคำสั่งซื้อ",label[b.status]||b.status,"/orders");await orderEmail(env,{...customer},order,b.status);}
    await audit(env,a,"order.status","order",order.id,{from:order.status,to:b.status,note:b.note||""});
    return json({ok:true});
  }
  const agentMatch=path.match(/^\/api\/admin\/agents\/([^/]+)\/(approve|reject)$/);
  if(agentMatch && req.method==="POST") {
    const a=await requireAdmin(req,env,"agents"),app=await readRecord(env,"agent_application",agentMatch[1]);
    if(!app) return fail(404);
    const next=agentMatch[2]==="approve"?"approved":"rejected";
    await updateRecord(env,"agent_application",app.id,{status:next});
    if(next==="approved") await env.DB.prepare("UPDATE users SET role='agent',updated_at=? WHERE id=?").bind(now(),app.data.userId).run();
    await notify(env,app.data.userId,"ผลการสมัครตัวแทน",next==="approved"?"ร้านอนุมัติการสมัครตัวแทนแล้ว":"ร้านไม่อนุมัติการสมัครตัวแทนในครั้งนี้","/account");
    await audit(env,a,"agent."+next,"agent_application",app.id,{});
    return json({ok:true});
  }
  const listMatch=path.match(/^\/api\/admin\/records\/([a-z_]+)$/);
  const itemMatch=path.match(/^\/api\/admin\/records\/([a-z_]+)\/([^/]+)$/);
  if(listMatch || itemMatch) {
    const kind=(listMatch||itemMatch)[1];
    if(!RESOURCE_KINDS.has(kind)) return fail(404);
    const area=kind==="order"?"orders":kind==="announcement"?"announcements":kind==="product"?"products":kind==="coupon"?"coupons":kind==="agent_application"?"agents":kind==="ticket"?"support":kind==="refund"?"finance":kind==="faq"?"content":"settings";
    const a=await requireAdmin(req,env,area);
    if(listMatch && req.method==="GET") return json({ok:true,items:await listRecords(env,kind,500)});
    if(listMatch && req.method==="POST") {
      const b=await req.json(),data=b.data||{};
      if(kind==="announcement"){data.html=sanitizeHtml(data.html||"");data.plainText=String(data.plainText||"").slice(0,25000);}
      const created=await createRecord(env,kind,data,a.id,String(b.status||"active"),Number(b.sort_order||0));
      await audit(env,a,"record.create",kind,created.id,{});
      return json({ok:true,item:created},201);
    }
    if(itemMatch && req.method==="PATCH") {
      const b=await req.json();
      if(kind==="announcement" && b.data?.html!==undefined) b.data.html=sanitizeHtml(b.data.html);
      const updated=await updateRecord(env,kind,itemMatch[2],b);
      if(!updated) return fail(404);
      await audit(env,a,"record.update",kind,updated.id,{status:updated.status});
      return json({ok:true,item:updated});
    }
    if(itemMatch && req.method==="DELETE") {
      const old=await readRecord(env,kind,itemMatch[2]);
      if(!old) return fail(404);
      const fr=await env.DB.prepare("SELECT object_key FROM files WHERE record_id=?").bind(old.id).all();
      for(const f of (fr.results||[])) await env.FILES.delete(f.object_key);
      await env.DB.prepare("DELETE FROM files WHERE record_id=?").bind(old.id).run();
      await env.DB.prepare("DELETE FROM records WHERE id=? AND kind=?").bind(old.id,kind).run();
      await audit(env,a,"record.delete",kind,old.id,{});
      return json({ok:true});
    }
  }

  const refundStatus=path.match(/^\/api\/admin\/refunds\/([^/]+)\/status$/);
  if(refundStatus && req.method==="POST") {
    const a=await requireAdmin(req,env,"finance"),b=await req.json(),refund=await readRecord(env,"refund",refundStatus[1]);
    if(!refund || !["approved","rejected","refunded"].includes(b.status)) return fail(400);
    await updateRecord(env,"refund",refund.id,{status:b.status,data:{reviewNote:String(b.note||"").slice(0,800),reviewedBy:a.id,reviewedAt:now()}});
    const customer=await env.DB.prepare("SELECT id,email,name FROM users WHERE id=?").bind(refund.owner_id).first();
    if(b.status==="refunded") await env.DB.prepare("UPDATE records SET status='refunded',updated_at=? WHERE id=? AND kind='order'").bind(now(),refund.data.orderId).run();
    if(customer) {
      const title=b.status==="rejected"?"คำร้องขอคืนเงินไม่ผ่าน":"อัปเดตคำร้องขอคืนเงิน";
      await notify(env,customer.id,title,b.status==="refunded"?"ร้านคืนเงินเรียบร้อยแล้ว":b.status==="approved"?"ร้านอนุมัติคำร้องขอคืนเงินแล้ว":"ร้านไม่อนุมัติคำร้องขอคืนเงิน","/account");
      await sendMail(env,customer.email,"ormorstore แจ้งผลคำร้องขอคืนเงิน","<h2>"+escapeHtml(title)+"</h2><p>เลขคำสั่งซื้อ: "+escapeHtml(refund.data.orderNo||"")+"</p><p>"+escapeHtml(b.status==="refunded"?"ร้านคืนเงินเรียบร้อยแล้ว":b.status==="approved"?"ร้านอนุมัติคำร้องขอคืนเงินแล้ว":"ร้านไม่อนุมัติคำร้องขอคืนเงิน")+"</p>",refund.id,"refund_status");
    }
    await audit(env,a,"refund."+b.status,"refund",refund.id,{orderId:refund.data.orderId});
    return json({ok:true});
  }
  if(path==="/api/admin/activities" && req.method==="GET") {
    await requireAdmin(req,env,"activity");
    const r=await env.DB.prepare("SELECT * FROM activity_logs ORDER BY created_at DESC LIMIT 300").all();
    return json({ok:true,items:(r.results||[]).map(x=>({...x,detail:parse(x.detail,{})}))});
  }
  if(path==="/api/admin/finance" && req.method==="GET") {
    await requireAdmin(req,env,"finance");
    const r=await env.DB.prepare("SELECT status,data,created_at FROM records WHERE kind='order' ORDER BY created_at DESC LIMIT 2000").all();
    const rows=(r.results||[]).map(x=>({...x,data:parse(x.data,{})}));
    const paid=rows.filter(x=>["paid","processing","waiting_info","completed"].includes(x.status));
    const total=arr=>arr.reduce((s,x)=>s+Number(x.data.total||0),0);
    const cost=arr=>arr.reduce((s,x)=>s+Number(x.data.totalCost||0),0);
    const today=now().slice(0,10),month=now().slice(0,7),year=now().slice(0,4);
    const byCategory={};
    for(const order of paid) for(const item of (order.data.items||[])) byCategory[item.category]=(byCategory[item.category]||0)+Number(item.subtotal||0);
    return json({ok:true,summary:{orders:rows.length,paid:paid.length,gross:total(paid),cost:cost(paid),profit:total(paid)-cost(paid),today:total(paid.filter(x=>x.created_at.startsWith(today))),month:total(paid.filter(x=>x.created_at.slice(0,7)===month)),year:total(paid.filter(x=>x.created_at.slice(0,4)===year)),byCategory},items:rows.slice(0,100)});
  }
  return fail(404);
}
export default {
 async fetch(req,env) {
  const url=new URL(req.url);
  if(req.method==="OPTIONS") return new Response(null,{status:204,headers:{"access-control-allow-origin":url.origin,"access-control-allow-methods":"GET,POST,PATCH,PUT,DELETE,OPTIONS","access-control-allow-headers":"content-type","access-control-allow-credentials":"true"}});
  try {
   if(url.pathname==="/auth/google") {
    if(!env.GOOGLE_CLIENT_ID||!env.GOOGLE_CLIENT_SECRET||!env.GOOGLE_REDIRECT_URI||!env.SESSION_SECRET) return Response.redirect(url.origin+"/?login=failed",302);
    const state=b64u(crypto.getRandomValues(new Uint8Array(24)));
    const u=new URL("https://accounts.google.com/o/oauth2/v2/auth");
    u.searchParams.set("client_id",env.GOOGLE_CLIENT_ID);u.searchParams.set("redirect_uri",env.GOOGLE_REDIRECT_URI);
    u.searchParams.set("response_type","code");u.searchParams.set("scope","openid email profile");u.searchParams.set("state",state);u.searchParams.set("prompt","select_account");
    return new Response(null,{status:302,headers:{Location:u.toString(),"Set-Cookie":setCookie("ormor_oauth",state,600)}});
   }
   if(url.pathname==="/auth/callback") return await googleCallback(req,url,env);
   if(url.pathname==="/auth/logout") return new Response(null,{status:302,headers:{Location:"/","Set-Cookie":clearCookie(COOKIE)}});
   if(url.pathname.startsWith("/api/")) {
    const user=await currentUser(req,env);
    return await handleApi(req,url,env,user);
   }
   if(url.pathname==="/" || url.pathname==="/index.html") return new Response(PAGE,{headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store","content-security-policy":"default-src 'self' https: data: blob:; script-src 'self' 'unsafe-inline' https://unpkg.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' https: data: blob:; frame-src 'self' blob: https:; connect-src 'self' https://accounts.google.com https://oauth2.googleapis.com https://gmail.googleapis.com"}});
   return fail(404);
  } catch(e) {
   if(e?.message==="AUTH") return fail(401);
   if(e?.message==="FORBIDDEN") return fail(403);
   console.error("request failed",e);
   return fail(500);
  }
 }
};