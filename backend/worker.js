const ORIGIN='https://phoedsaucer.github.io', ITERATIONS=600000;
const MEALS=['Завтрак','Обед','Ужин','Перекус','Напиток','Другое'];
const enc=new TextEncoder();
const now=()=>Math.floor(Date.now()/1000);
const bytes=n=>crypto.getRandomValues(new Uint8Array(n));
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const hash=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const random=n=>hex(bytes(n));
const fail=(msg,status=400)=>{throw Object.assign(new Error(msg),{status})};
const constantEq=(a,b)=>{if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let x=0;for(let i=0;i<a.length;i++)x|=a.charCodeAt(i)^b.charCodeAt(i);return x===0};
const str=(v,max,required=false)=>{if(typeof v!=='string'||v.length>max||required&&!v.trim())fail('Некорректное текстовое поле.');return v.trim()};
const uid=v=>{if(typeof v!=='string'||!/^[A-Za-z0-9_-]{1,100}$/.test(v))fail('Некорректный ID.');return v};
function username(v){let s=str(v,80,true).toLowerCase();if(!/^[a-z0-9._@+-]{3,80}$/.test(s))fail('Логин: от 3 символов латиницей, цифры и . _ @ + -');return s}
function day(v){if(typeof v!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(v)||isNaN(Date.parse(v))||new Date(v+'T00:00:00Z').toISOString().slice(0,10)!==v)fail('Некорректная дата.');return v}
function number(v,max=20000){if(typeof v!=='number'||!Number.isFinite(v)||v<0||v>max)fail('Некорректное число.');return Math.round(v*10)/10}
const nullable=(v,max)=>v==null||v===''?null:number(v,max);
function entry(b){return {id:uid(b.id),day:day(b.day),name:str(b.name,200,true),meal:MEALS.includes(b.meal)?b.meal:'Другое',kcal:number(b.kcal),grams:nullable(b.grams,10000),protein:nullable(b.protein,5000),fat:nullable(b.fat,5000),carbs:nullable(b.carbs,5000),estimated:b.estimated?1:0,note:str(b.note??'',1000),photoId:b.photoId?uid(b.photoId):'',created:new Date().toISOString()}}
const cors={'Access-Control-Allow-Origin':ORIGIN,'Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS','Access-Control-Allow-Headers':'Content-Type, Authorization, X-Journal-Client','Access-Control-Allow-Credentials':'true','Access-Control-Max-Age':'600','Vary':'Origin','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const json=(val,status=200,cookie)=>new Response(JSON.stringify(val),{status,headers:{...cors,'Content-Type':'application/json; charset=utf-8',...(cookie?{'Set-Cookie':cookie}:{})}});
const COOKIE='__Host-nutrition_session';
const cookie=(token,maxAge=1209600)=>`${COOKIE}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=None; Partitioned`;
const browserClient=r=>r.headers.get('Origin')===ORIGIN&&r.headers.get('X-Journal-Client')==='journal-v1';
const cookieToken=r=>browserClient(r)?(r.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(COOKIE+'='))?.slice(COOKIE.length+1)||'':'';
const bind=(db,sql,...params)=>db.prepare(sql).bind(...params);
async function body(r,max=1200000){const t=await r.text();if(t.length>max)fail('Запрос слишком большой.',413);try{return JSON.parse(t)}catch{fail('Некорректный запрос.')}}
const cred=(p)=>{if(typeof p!=='string'||!/^[0-9a-f]{64}$/.test(p))fail('Некорректные данные входа.');return p};
const saltValue=s=>{if(typeof s!=='string'||!/^[0-9a-f]{32}$/.test(s))fail('Некорректная соль.');return s};
// The browser derives a 256-bit verifier using salted PBKDF2-SHA256 at 600k iterations.
// The server stores SHA-256 of that verifier, never the password or its reusable derived value.
async function throttle(db,key,max,windowSecs){const k=await hash('ratelimit:'+key);const w=Math.floor(now()/windowSecs);const row=await bind(db,'INSERT INTO login_attempts(key,window,count) VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN window=excluded.window THEN count+1 ELSE 1 END,window=excluded.window RETURNING count',k,w).first();if(!row||row.count>max)fail('Слишком много попыток. Попробуй позже.',429)}
const reqIP=r=>r.headers.get('CF-Connecting-IP')||'unknown';
async function session(db,owner){const token=random(32);await bind(db,'INSERT INTO sessions(hash,owner,expires) VALUES(?,?,?)',await hash(token),owner,now()+86400*14).run();return token}
async function auth(r,db){const bearer=(r.headers.get('Authorization')||'').replace(/^Bearer /,'');const token=bearer||cookieToken(r);if(!/^[0-9a-f]{64}$/.test(token))fail('Требуется вход.',401);const h=await hash(token),s=await bind(db,'SELECT a.id,a.username,a.role,a.target FROM sessions s JOIN accounts a ON a.id=s.owner WHERE s.hash=? AND s.expires>?',h,now()).first();if(s)return {...s,sessionHash:h,assistant:false};const a=await bind(db,'SELECT a.id,a.username,a.role,a.target FROM assistant_keys k JOIN accounts a ON a.id=k.owner WHERE k.hash=? AND k.enabled=1 AND a.role=?',h,'owner').first();if(a&&bearer)return {...a,assistant:true};fail('Вход истёк. Войди снова.',401)}
async function signUp(r,db){const b=await body(r,6000);await throttle(db,'signup-ip:'+reqIP(r),8,3600);const u=username(b.username),p=cred(b.derived),salt=saltValue(b.salt),invite=await hash(str(b.invite,100,true));const i=await bind(db,'SELECT role FROM invites WHERE hash=? AND used=0 AND expires>?',invite,now()).first();if(!i)fail('Приглашение неверно, истекло или уже использовано.',403);const id=i.role==='owner'?'owner':crypto.randomUUID();const exists=await bind(db,'SELECT id FROM accounts WHERE username=? OR id=?',u,id).first();if(exists)fail('Логин занят.',409);
 // Invite claim and account creation are one transactional batch. INSERT SELECT checks unused invitation.
 const verifier=await hash(p);const results=await db.batch([bind(db,'INSERT INTO accounts(id,username,salt,verifier,role) SELECT ?,?,?,?,role FROM invites WHERE hash=? AND used=0 AND expires>?',id,u,salt,verifier,invite,now()),bind(db,'UPDATE invites SET used=1 WHERE hash=? AND used=0',invite)]);if(!results[0]?.meta?.changes)fail('Приглашение уже использовано.',403);return {token:await session(db,id),username:u,role:i.role}}
async function signIn(r,db){const b=await body(r,6000),u=username(b.username),p=cred(b.derived);await throttle(db,'login-ip:'+reqIP(r),30,600);await throttle(db,'login-user:'+u,6,600);const a=await bind(db,'SELECT id,username,role,verifier FROM accounts WHERE username=?',u).first();const v=await hash(p);if(!a||!constantEq(a.verifier,v))fail('Неверный логин или пароль.',401);return {token:await session(db,a.id),username:a.username,role:a.role}}
async function salt(r,db){const b=await body(r,1000),u=username(b.username);await throttle(db,'salt-ip:'+reqIP(r),60,600);const a=await bind(db,'SELECT salt FROM accounts WHERE username=?',u).first();return {salt:a?.salt??(await hash('unknown-salt:'+u)).slice(0,32),iterations:ITERATIONS}}
async function read(db,u,from,to){let vals;if(from!==undefined||to!==undefined){from=day(from);to=day(to);if(to<from)fail('Некорректный период.');vals=await bind(db,'SELECT id,day,name,meal,kcal,grams,protein,fat,carbs,estimated,note,photo_id AS photoId,created FROM diary_entries WHERE owner=? AND day BETWEEN ? AND ? ORDER BY day DESC,created,id',u.id,from,to).all()}else vals=await bind(db,'SELECT id,day,name,meal,kcal,grams,protein,fat,carbs,estimated,note,photo_id AS photoId,created FROM diary_entries WHERE owner=? ORDER BY day DESC,created,id',u.id).all();return {entries:vals.results||[],target:u.target,username:u.username,role:u.role}}
async function checkPhoto(db,owner,id){if(id&&!await bind(db,'SELECT id FROM diary_photos WHERE owner=? AND id=?',owner,id).first())fail('Фото не найдено.',404)}
async function add(db,u,b){const values=Array.isArray(b.entries)?b.entries:[b];if(!values.length||values.length>50)fail('Передай 1–50 записей.');const es=values.map(entry);for(const e of es)await checkPhoto(db,u.id,e.photoId);await db.batch(es.map(e=>bind(db,'INSERT INTO diary_entries(owner,id,day,name,meal,kcal,grams,protein,fat,carbs,estimated,note,photo_id,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(owner,id) DO NOTHING',u.id,e.id,e.day,e.name,e.meal,e.kcal,e.grams,e.protein,e.fat,e.carbs,e.estimated,e.note,e.photoId,e.created)));return {added:es.length}}
async function edit(db,u,id,b){const e=entry({...b,id});await checkPhoto(db,u.id,e.photoId);const r=await bind(db,'UPDATE diary_entries SET day=?,name=?,meal=?,kcal=?,grams=?,protein=?,fat=?,carbs=?,estimated=?,note=?,photo_id=? WHERE owner=? AND id=?',e.day,e.name,e.meal,e.kcal,e.grams,e.protein,e.fat,e.carbs,e.estimated,e.note,e.photoId,u.id,id).run();if(!r.meta?.changes)fail('Запись не найдена.',404);return {updated:id}}
async function remove(db,u,id){const r=await bind(db,'DELETE FROM diary_entries WHERE owner=? AND id=?',u.id,id).run();if(!r.meta?.changes)fail('Запись не найдена.',404);return {deleted:id}}
async function setTarget(db,u,b){const v=b.target;if(!Number.isInteger(v)||v<1||v>20000)fail('Укажи цель от 1 до 20 000 ккал.');await bind(db,'UPDATE accounts SET target=? WHERE id=?',v,u.id).run();return {target:v}}
async function photoUpload(db,u,b){if(u.assistant)fail('Доступ ассистента к фотографиям отключён.',403);const data=b.base64;if(typeof data!=='string'||data.length>800000||!/^\/9j\/[A-Za-z0-9+/=]+$/.test(data))fail('Нужно JPEG-фото до 600 КБ.',400);const quota=await bind(db,'SELECT COALESCE(SUM(length(base64)),0) AS size FROM diary_photos WHERE owner=?',u.id).first();if(quota.size+data.length>75000000)fail('Достигнут лимит хранения фотографий.',413);const id=crypto.randomUUID();await bind(db,'INSERT INTO diary_photos(owner,id,base64,created) VALUES(?,?,?,?)',u.id,id,data,now()).run();return {id}}
async function attachPhoto(db,u,id,b){
 if(!u.assistant||u.role!=='owner')fail('Только закрытый доступ владельца.',403);
 const data=b.base64;if(typeof data!=='string'||data.length>800000||!/^\/9j\/[A-Za-z0-9+/=]+$/.test(data))fail('Нужно JPEG-фото до 600 КБ.',400);
 const e=await bind(db,'SELECT photo_id FROM diary_entries WHERE owner=? AND id=?',u.id,id).first();if(!e)fail('Запись не найдена.',404);
 const photoId='chat-'+(await hash(id+':'+data)).slice(0,40);if(e.photo_id===photoId)return {attached:id};if(e.photo_id)fail('У записи уже есть фото. Не заменяю его автоматически.',409);
 const quota=await bind(db,'SELECT COALESCE(SUM(length(base64)),0) AS size FROM diary_photos WHERE owner=?',u.id).first();if(quota.size+data.length>75000000)fail('Достигнут лимит хранения фотографий.',413);
 const batch=await db.batch([bind(db,'INSERT INTO diary_photos(owner,id,base64,created) SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM diary_entries WHERE owner=? AND id=? AND photo_id=\'\') ON CONFLICT(owner,id) DO NOTHING',u.id,photoId,data,now(),u.id,id),bind(db,'UPDATE diary_entries SET photo_id=? WHERE owner=? AND id=? AND photo_id=\'\'',photoId,u.id,id)]);if(!batch[1]?.meta?.changes)fail('Фото уже добавлено к записи.',409);return {attached:id}
}
async function photoRead(db,u,id){if(u.assistant)fail('Доступ ассистента к фотографиям отключён.',403);const p=await bind(db,'SELECT base64 FROM diary_photos WHERE owner=? AND id=?',u.id,id).first();if(!p)fail('Фото не найдено.',404);return {base64:p.base64}}
async function invite(db,u){if(u.assistant||u.role!=='owner')fail('Только владелец может приглашать.',403);const token=random(16);await bind(db,'INSERT INTO invites(hash,role,expires) VALUES(?,?,?)',await hash(token),'member',now()+86400*7).run();return {invite:token,expiresInDays:7}}
export default {async fetch(r,env){const {pathname:path,searchParams:q}=new URL(r.url),db=env.DB;try{
 const origin=r.headers.get('Origin');if(origin&&origin!==ORIGIN)return json({error:'Недопустимый источник.'},403);
 if(r.method==='OPTIONS')return new Response(null,{status:204,headers:cors});
 if(path==='/health'&&r.method==='GET')return json({status:'ok'});
 if(path==='/auth/salt'&&r.method==='POST')return json(await salt(r,db));
 if(path==='/auth/register'&&r.method==='POST'){const v=await signUp(r,db);return json(v,200,browserClient(r)?cookie(v.token):undefined)}
 if(path==='/auth/login'&&r.method==='POST'){const v=await signIn(r,db);return json(v,200,browserClient(r)?cookie(v.token):undefined)}
 const u=await auth(r,db);
 if(path==='/auth/logout'&&r.method==='POST'){if(u.assistant)fail('Недопустимая операция.',403);await bind(db,'DELETE FROM sessions WHERE hash=?',u.sessionHash).run();return json({ok:true},200,browserClient(r)?cookie('',0):undefined)}
 if(path==='/api/journal'&&r.method==='GET')return json(await read(db,u,q.get('from')??undefined,q.get('to')??undefined));
 if(path==='/api/entries'&&r.method==='POST')return json(await add(db,u,await body(r)));
 if(path.startsWith('/api/entries/')&&path.endsWith('/photo')&&r.method==='POST')return json(await attachPhoto(db,u,uid(decodeURIComponent(path.slice(13,-6))),await body(r)));
 if(path.startsWith('/api/entries/')){const id=uid(decodeURIComponent(path.slice(13)));if(r.method==='PUT')return json(await edit(db,u,id,await body(r)));if(r.method==='DELETE')return json(await remove(db,u,id))}
 if(path==='/api/target'&&r.method==='PUT')return json(await setTarget(db,u,await body(r,2000)));
 if(path==='/api/photo'&&r.method==='POST')return json(await photoUpload(db,u,await body(r)));
 if(path.startsWith('/api/photo/')&&r.method==='GET')return json(await photoRead(db,u,uid(path.slice(11))));
 if(path==='/api/invite'&&r.method==='POST')return json(await invite(db,u));
 return json({error:'Не найдено.'},404)
 }catch(e){return json({error:e.status?e.message:'Сервис временно недоступен.'},e.status||500)}}};
