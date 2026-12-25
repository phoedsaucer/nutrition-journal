export const SHEET_NAME='Дневник питания — Nutrition Journal';
export const MARKER='nutrition-journal-v1';
export const HEADERS=['ID','Дата','Блюдо','Приём пищи','ккал','Вес (г)','Белки (г)','Жиры (г)','Углеводы (г)','Приблизительно','Заметка','Фото Drive ID','Создано','Удалено'];
export const CATEGORIES=['Завтрак','Обед','Ужин','Перекус','Напиток','Другое'];
const num=x=>x===''||x===undefined||x===null?null:Number(x);
export function rowToEntry(row,index){return {row:index+2,id:String(row[0]??''),day:String(row[1]??''),name:String(row[2]??''),meal:String(row[3]??'Другое'),kcal:num(row[4])??0,grams:num(row[5]),protein:num(row[6]),fat:num(row[7]),carbs:num(row[8]),estimated:row[9]===true||String(row[9]).toUpperCase()==='TRUE',note:String(row[10]??''),photoId:String(row[11]??''),created:String(row[12]??''),deleted:row[13]===true||String(row[13]).toUpperCase()==='TRUE'}}
export function entryToRow(e){return [e.id,e.day,e.name,e.meal,e.kcal,e.grams??'',e.protein??'',e.fat??'',e.carbs??'',!!e.estimated,e.note??'',e.photoId??'',e.created??new Date().toISOString(),!!e.deleted]}
export const isoDate=d=>[d.getFullYear(),String(d.getMonth()+1).padStart(2,'0'),String(d.getDate()).padStart(2,'0')].join('-');
export const parseDate=s=>new Date(s+'T12:00:00');
export function shift(s,n){const d=parseDate(s);d.setDate(d.getDate()+n);return isoDate(d)}
export function period(s,mode){const d=parseDate(s);let a,b;if(mode==='week'){a=new Date(d);a.setDate(d.getDate()-(d.getDay()+6)%7);b=new Date(a);b.setDate(a.getDate()+6)}else if(mode==='month'){a=new Date(d.getFullYear(),d.getMonth(),1,12);b=new Date(d.getFullYear(),d.getMonth()+1,0,12)}else{a=new Date(d.getFullYear(),0,1,12);b=new Date(d.getFullYear(),11,31,12)}return[isoDate(a),isoDate(b)]}
export function summarize(entries,from,to){let days={},total=0;const rows=entries.filter(e=>!e.deleted&&e.day>=from&&e.day<=to);for(const e of rows){days[e.day]=(days[e.day]??0)+e.kcal;total+=e.kcal}const logged=Object.keys(days).length;return {rows,days,total,logged,average:logged?total/logged:null}}
export async function derivePassword(password,salt,iterations=600000){
 const hexToBytes=s=>Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
 const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveBits']);
 const value=await crypto.subtle.deriveBits({name:'PBKDF2',salt:hexToBytes(salt),iterations,hash:'SHA-256'},key,256);
 return Array.from(new Uint8Array(value),x=>x.toString(16).padStart(2,'0')).join('');
}
export const createSalt=()=>Array.from(crypto.getRandomValues(new Uint8Array(16)),x=>x.toString(16).padStart(2,'0')).join('');
export class JournalStore{
 constructor(url,fetcher=(...args)=>globalThis.fetch(...args)){this.url=url.replace(/\/$/,'');this.fetcher=fetcher;this.token=null;this.role=null;this.username=null;this.sheetId=null}
 async request(path,method='GET',body){let h={'X-Journal-Client':'journal-v1'};if(this.token)h.Authorization='Bearer '+this.token;if(body!==undefined)h['Content-Type']='application/json';const r=await this.fetcher(this.url+path,{method,headers:h,body:body===undefined?undefined:JSON.stringify(body),cache:'no-store',credentials:'include'});let j;try{j=await r.json()}catch{throw Error('Не удалось получить ответ сервера.')}if(!r.ok)throw Error(j.error||'Ошибка сервера');return j}
 async login(username,password){let salt=await this.request('/auth/salt','POST',{username});if(salt.iterations!==600000)throw Error('Неизвестный формат проверки пароля.');let derived=await derivePassword(password,salt.salt,salt.iterations);let r=await this.request('/auth/login','POST',{username,derived});this.token=r.token;this.role=r.role;this.username=r.username;return this.read()}
 async register(username,password,invite){if(password.length<15)throw Error('Пароль должен содержать минимум 15 символов.');let salt=createSalt(),derived=await derivePassword(password,salt);let r=await this.request('/auth/register','POST',{username,salt,derived,invite});this.token=r.token;this.role=r.role;this.username=r.username;return this.read()}
 async logout(){try{await this.request('/auth/logout','POST',{})}finally{this.token=null}}
 async read(){const r=await this.request('/api/journal');this.role=r.role??this.role;this.username=r.username??this.username;return r}
 async add(e){await this.request('/api/entries','POST',{entries:[e]});return this.read()}
 async edit(e){await this.request('/api/entries/'+encodeURIComponent(e.id),'PUT',e);return this.read()}
 async remove(id){await this.request('/api/entries/'+encodeURIComponent(id),'DELETE');return this.read()}
 async setTarget(target){await this.request('/api/target','PUT',{target});return this.read()}
 async uploadPhoto(blob,id){if(!blob||blob.type!=='image/jpeg'||blob.size>600000)throw Error('Фото должно быть JPEG до 600 КБ.');let arr=new Uint8Array(await blob.arrayBuffer()),raw='';for(let i=0;i<arr.length;i+=8192)raw+=String.fromCharCode(...arr.slice(i,i+8192));return (await this.request('/api/photo','POST',{base64:btoa(raw)})).id}
 async getPhoto(id){const r=await this.request('/api/photo/'+encodeURIComponent(id));return new Blob([Uint8Array.from(atob(r.base64),c=>c.charCodeAt(0))],{type:'image/jpeg'})}
 async createInvite(){return this.request('/api/invite','POST',{})}
}
export class DemoStore{
 constructor(today){this.sheetId=null;this.target=1800;this.entries=[{id:'demo1',day:today,name:'Омлет и тост',meal:'Завтрак',kcal:420,grams:240,protein:24,fat:22,carbs:32,note:'Пример записи',estimated:true},{id:'demo2',day:today,name:'Курица с рисом',meal:'Ужин',kcal:650,grams:350,protein:42,fat:18,carbs:80},{id:'demo3',day:today,name:'Кофе с молоком',meal:'Напиток',kcal:70,grams:200,protein:3,fat:3,carbs:8},{id:'demo4',day:shift(today,-1),name:'Пример дня',meal:'Другое',kcal:1650},{id:'demo5',day:shift(today,-2),name:'Пример дня',meal:'Другое',kcal:1920}];this.photos=new Map()}
 async init(){return this.read()}async read(){return{entries:this.entries.filter(e=>!e.deleted),target:this.target}}
 async add(e){if(!this.entries.some(x=>x.id===e.id))this.entries.push(e);return this.read()}
 async edit(e){this.entries=this.entries.map(x=>x.id===e.id?{...x,...e}:x);return this.read()}
 async remove(id){this.entries=this.entries.filter(x=>x.id!==id);return this.read()}
 async setTarget(v){if(!Number.isInteger(v)||v<1||v>20000)throw Error('Некорректная цель');this.target=v;return this.read()}
 async uploadPhoto(blob,id){let key='demo-'+id;this.photos.set(key,blob);return key}async getPhoto(id){return this.photos.get(id)||null}
}
