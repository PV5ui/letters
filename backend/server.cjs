'use strict';
const http=require('node:http'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const {DatabaseSync}=require('node:sqlite');
function containsBlockedWord(value){
 const normalized=String(value??'').normalize('NFKC').replace(/[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640\u200B-\u200F\u202A-\u202E\u2060-\u206F]/g,'').replace(/[\u115F\u1160\u2800\u3164\uFFA0\p{Cf}\s\p{P}\p{S}]/gu,'').replace(/ة/g,'ه');
 return ['عنكبوت','منحوسه','سمبوسه','برمباع','قرمبع','قرباع','بلمبلم','تيتي','يشخجهفدسجط','رمخفحسلمكضفضطبقس'].some(word=>normalized.includes(word));
}
function isSpamText(value){
 const original=String(value??'');
 const invisible=/[\u115F\u1160\u2800\u3164\uFFA0\p{Cf}]/gu;
 const raw=original.replace(/[\u115F\u1160\u2800\u3164\uFFA0]/g,' ');
 if(/[\u115F\u1160\u2800\u3164\uFFA0]/u.test(original))return true;
 if((original.match(invisible)||[]).length>=3)return true;
 const text=raw.normalize('NFKC').replace(/[\u115F\u1160\u2800\u3164\uFFA0\p{Cf}]/gu,' ').replace(/[\u064B-\u065F\u0670\u0640]/g,'').toLowerCase();
 const words=text.match(/\p{L}+/gu)||[];
 const normalized=words.map(w=>w.replace(/[أإآ]/g,'ا').replace(/ة/g,'ه'));
 const numeric=/\p{N}/u.test(text);
 if(words.length>0&&words.length<=2&&numeric)return true;
 if(words.length>=2&&new Set(normalized).size===1)return true;
 if(words.length===1&&/^(.+)\1{2,}$/u.test(words[0]))return true;
 if(/\s{12,}/u.test(text))return true;
 return false;
}
function looksRandomArabic(value){
 const words=String(value??'').normalize('NFKC').replace(/\p{M}/gu,'').match(/[\u0621-\u063A\u0641-\u064A]{2,}/g)||[];
 if(words.length<3)return false;
 const letters=words.join('');
 const rare=(letters.match(/[ظذضثخ]/g)||[]).length/letters.length;
 const long=words.filter(w=>w.length>=8).length/words.length;
 const vowels=(letters.match(/[اويى]/g)||[]).length/letters.length;
 return (letters.length>=25 && long>=0.5 && rare>=0.13 && vowels<0.23) || (letters.length>=35 && rare>=0.19 && (long>=0.3 || vowels<0.13)) || (letters.length>=60 && long>=0.5 && rare>=0.12 && vowels<0.2);
}
function spamSignature(value){return String(value??'').normalize('NFKC').toLowerCase().replace(/[أإآٱ]/g,'ا').replace(/ى/g,'ي').replace(/ة/g,'ه').replace(/[\p{M}\p{Cf}\p{P}\p{S}\sـ]/gu,'');}
function matchesReportedSpam(value){
 const raw=String(value??'');
 const patterns=['سرير نفرين يجمعنا والشيطان يارب الرحيم أبو','بالله مايعرفون اللي احاول الغلط كلامكم الاملاء افهم تعبت لاتكتبون من يكتبون','سرير نفرين يجمعنا والشيطان','مايعرفون اللي احاول الغلط كلامكم الاملاء افهم تعبت','الاملاء افهم تعبت لاتكتبون من يكتبون'];
 const reverse=s=>Array.from(s).reverse().join('');
 const sigs=[spamSignature(raw),spamSignature(reverse(raw)),spamSignature(raw.split(/\s+/).reverse().join(' ')),spamSignature(raw.split(/\s+/).map(reverse).join(' '))];
 return patterns.some(p=>sigs.some(s=>s.includes(spamSignature(p))));
}
function malformedMessage(value){
 const raw=String(value??'').normalize('NFKC');
 if(/[\u202A-\u202E\u2066-\u2069]/u.test(raw))return true;
 const words=raw.replace(/[\p{M}ـ]/gu,'').match(/[\u0621-\u063A\u0641-\u064A]{2,}/g)||[];
 const norm=s=>s.replace(/[أإآ]/g,'ا').replace(/ى/g,'ي').replace(/ة/g,'ه');
 const reverse=s=>Array.from(s).reverse().join('');
 const common=new Set('انا انت انتي انتم احبك اشتقت اشتقتلك وحشتني والله الله يارب قلبي حبيبي حبيبتي عمري حياتي روحي اليوم امس بكرا معك معاك عليك عنك فيك لك منك عندك عندي ابي ابغى ودي اتمنى ليش كيف متى وين هنا هناك كلام رسالة رساله كلامك احب احببت اشتياق غياب حضور وجود عيونك صوتك اسمك انتظر ربي الحمدلله مساء صباح الخير تصبح تصبحين بخير سلام عليكم السلام شكرا مره كثير جدا خلاص يعني يمكن اكيد ليت لو كان كانت كنت تكون تكونين مو ماني ما كنتي بس عشان عشانك بعد قبل بين كل هذا هذي الذي التي اللي على الى من في عن مع ولا ولم لن ان اذا حتى شيء شي احد شخص الناس الدنيا الوقت الحب القلب العمر جميل جميلة حلو حلوه تعبت سامحني forgive'.split(' ').map(norm));
 if(words.length>=2){
  const w=words.map(norm);
  let forward=0,backward=0;
  for(const x of w){if(common.has(x))forward++;if(x.length>=3&&!common.has(x)&&common.has(reverse(x)))backward++;}
  if(backward>=2&&backward>forward&&backward/w.length>=0.45)return true;
 }
 if(words.some(w=>w.length>=5&&/^(.)\1{4,}$/u.test(w)))return true;
 if(words.some(w=>w.length>=8&&/^(.{2,4})\1{2,}$/u.test(w)))return true;
 const letters=words.join('');
 if(letters.length>=12&&new Set(letters).size<=3)return true;
 if(words.length>=3){
  const odd=words.filter(w=>w.length>=5&&!/[اويى]/.test(w)&&/[ظذضثخ]/.test(w)).length;
  if(odd>=3&&odd/words.length>=0.6)return true;
 }
 return false;
}
function shuffledReportedSpam(value){
 const tokens=s=>(String(s??'').normalize('NFKC').match(/[\p{L}\p{M}\p{Cf}]+/gu)||[]).map(spamSignature).filter(Boolean);
 const w=tokens(value), rev=s=>Array.from(s).reverse().join('');
 const sets=['سرير نفرين يجمعنا والشيطان يارب الرحيم أبو','بالله مايعرفون اللي احاول الغلط كلامكم الاملاء افهم تعبت لاتكتبون من يكتبون'].map(tokens);
 for(const variant of [w,w.map(rev)]){
  const unique=new Set(variant);
  for(const p of sets){const hits=p.filter(x=>unique.has(x)).length;if(hits>=Math.ceil(p.length*.75)&&hits/Math.max(1,unique.size)>=.65)return true;}
  if(['سرير','نفرين','يجمعنا','والشيطان'].every(x=>unique.has(x)))return true;
 }
 return false;
}
function scrambledCampaign(value){
 const raw=String(value??'').normalize('NFKC');
 const words=(raw.match(/[\p{L}\p{M}\p{Cf}]+/gu)||[]).map(spamSignature).filter(Boolean);
 if(words.length<6)return false;
 const unique=new Set(words);
 const groups=['نوم توادعنا الي بالله والله فيه ماتوقعت صدقني شهر حياتي ماتكلمن قس لا ذاك نفس اليوم اني لنا اول لكن','ان ما من اين كان حدث لكنني ابدا ثمه بعد يقال كلام بين اعود واخر اجدني كل اعرف يمكن حين فهم سوء ولا'];
 for(const group of groups){
  const vocabulary=new Set(group.split(' ').map(spamSignature));
  const hits=[...unique].filter(w=>vocabulary.has(w)).length;
  if(hits>=9&&hits/unique.size>=0.65)return true;
 }
 const broken=(raw.match(/\.{2,}|…+/gu)||[]).length;
 if(words.length>=12&&broken>=4&&broken/words.length>=0.22)return true;
 return false;
}
function duplicateTextKey(value){return spamSignature(value);}
function newlyReportedSpam(value){
 const s=duplicateTextKey(value);
 const variants=['السيسبان تاميه حي بام','اي والله نامي','اي نامي والله'];
 if(variants.some(v=>s===duplicateTextKey(v)))return true;
 const tokens=(String(value??'').match(/[\p{L}\p{M}\p{Cf}]+/gu)||[]).map(spamSignature);
 const set=new Set(tokens);
 return ['السيسبان','تاميه','حي','بام'].every(w=>set.has(spamSignature(w)))|| (tokens.length===3&&['اي','والله','نامي'].every(w=>set.has(spamSignature(w))));
}
function scrambledEnglishSpam(value){
 const raw=String(value??'').normalize('NFKC').toLowerCase();
 const words=raw.match(/[a-z]+(?:['’][a-z]+)?/g)||[];
 if(words.length<8)return false;
 const unique=new Set(words.map(w=>w.replace(/[’']/g,'')));
 const campaign=new Set('of somone someone i my ever favorite met and life loved because you youre that never one glad like write writer this in on'.split(' '));
 const hits=[...unique].filter(w=>campaign.has(w)).length;
 const anchors=['favorite','met','life','loved','glad','ever'].filter(w=>unique.has(w)).length;
 if(hits>=9&&hits/unique.size>=.72&&anchors>=4&&(unique.has('somone')||(/\.{2,}|…/u.test(raw)&&anchors>=5)))return true;
 const breaks=(raw.match(/\.{2,}|…+/gu)||[]).length;
 if(hits>=10&&anchors>=5&&breaks>=2)return true;
 return false;
}
function latestShuffledSpam(value){
 const raw=String(value??'').normalize('NFKC');
 const tokens=(raw.match(/[\p{L}\p{M}\p{Cf}]+/gu)||[]).map(spamSignature).filter(Boolean);
 const sample='أو وأنا أكون رسالتي السناب عاد بس ما لك أتمنى تعرفني بتعرفني يوم بتوصل وما أدري عليك عرفت من تقفل غريبة ما كيف إذا';
 const vocabulary=new Set(sample.split(' ').map(spamSignature));
 const reverse=w=>Array.from(w).reverse().join('');
 for(const variant of [tokens,tokens.map(reverse)]){
 const unique=new Set(variant),hits=[...unique].filter(w=>vocabulary.has(w)).length;
 const anchors=['رسالتي','السناب','بتعرفني','بتوصل','تقفل','غريبة','تعرفني'].map(spamSignature).filter(w=>unique.has(w)).length;
 if(hits>=10&&hits/unique.size>=.65&&anchors>=3)return true;
 if(anchors>=5&&hits>=7)return true;
 }
 return false;
}
function wordBag(value){
 return (String(value??'').normalize('NFKC').match(/[\p{L}\p{M}\p{Cf}\p{N}]+/gu)||[]).map(spamSignature).filter(Boolean);
}
function shuffledKey(value){const words=wordBag(value);return words.length>=5?words.sort().join('|'):'';}
function currentSpamBatch(value){
 const w=wordBag(value),u=new Set(w);
 const samples=[
 'يا تقتنع واااضح كل بطل شي خبثك مراهقة وع تبيه الشايب ان بتاخذه مو الاربعينيين انضج واتمنى',
 'لسعاده كل يانجووود أتمنى انتي لك يارب واشتقت سعاده اشوفك يوميا نجوووود خير ومسره وصديقاتك وياعساني اشوفك من',
 'كافي سويتيه بنفسك بطلي اللي',
 'cute u i You’re like',
 'ايلايبو شيداااا ديدا',
 'طيب عليك شخص اقدر ليت الله كنت لكن مع اسفة ي تحسين معقد اشوفك اني وجميل يفرج اساعدك باكتئاب انا كل شيء يا انك ب',
 'يحرمني منك ولا يخليك الله لي'];
 for(const sample of samples){
 const p=wordBag(sample),s=new Set(p),hits=[...u].filter(x=>s.has(x)).length;
 if(p.length<=7){if(shuffledKey(value)&&shuffledKey(value)===shuffledKey(sample))return true;if(w.length===p.length&&[...w].sort().join('|')===[...p].sort().join('|'))return true;}
 else if(hits>=Math.ceil(s.size*.72)&&hits/Math.max(1,u.size)>=.7)return true;
 }
 return false;
}
function rejectedText(value){return currentSpamBatch(value)||latestShuffledSpam(value)||scrambledEnglishSpam(value)||newlyReportedSpam(value)||scrambledCampaign(value)||shuffledReportedSpam(value)||malformedMessage(value)||matchesReportedSpam(value)||containsBlockedWord(value)||isSpamText(value)||looksRandomArabic(value)||Array.from(String(value??'')).length>1500;}
function rejectedName(value){const name=String(value??'').trim();return Array.from(name).length>60||name.split(/\s+/).length>6||rejectedText(name);}

const dir=process.env.DATA_DIR||'./data';fs.mkdirSync(dir,{recursive:true});
const db=new DatabaseSync(path.join(dir,'letters.sqlite'));
db.exec("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY,sig TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,ts INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS limits(actor TEXT PRIMARY KEY,window INTEGER,count INTEGER,strikes INTEGER,banned INTEGER);");
const secret=process.env.ACTOR_SECRET;if(!secret||secret.length<32)throw Error('ACTOR_SECRET required');
const get=db.prepare('SELECT * FROM limits WHERE actor=?'),put=db.prepare('INSERT OR REPLACE INTO limits VALUES(?,?,?,?,?)');
function actor(req){const ip=process.env.TRUST_PROXY==='1'?String(req.headers['x-real-ip']||req.socket.remoteAddress):String(req.socket.remoteAddress);return crypto.createHmac('sha256',secret).update(ip).digest('hex');}
function limit(key,bad=false){const now=Date.now(),r=get.get(key)||{window:now,count:0,strikes:0,banned:0};if(r.banned>now)return true;if(now-r.window>=60000){r.window=now;r.count=0;}if(bad)r.strikes++;else r.count++;if(r.count>5||r.strikes>=3){r.banned=now+3600000;r.strikes=0;}put.run(key,r.window,r.count,r.strikes,r.banned);return r.banned>now;}
function send(res,status,data){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(data));}
http.createServer(async(req,res)=>{
res.setHeader('Access-Control-Allow-Origin','https://pv5ui.github.io');res.setHeader('Access-Control-Allow-Methods','GET, POST, OPTIONS');res.setHeader('Access-Control-Allow-Headers','Content-Type');res.setHeader('Vary','Origin');
if(req.method==='OPTIONS'){res.writeHead(204);return res.end();}
const u=new URL(req.url,'http://localhost');
if(req.method==='GET'&&u.pathname==='/health')return send(res,200,{ok:true});
if(req.method==='GET'&&u.pathname==='/events'){const after=Math.max(0,Number(u.searchParams.get('after'))||0);return send(res,200,{events:db.prepare('SELECT rowid AS cursor,payload,ts FROM messages WHERE rowid>? ORDER BY rowid LIMIT 500').all(after).map(r=>({...r,payload:JSON.parse(r.payload)}))});}
if(req.method!=='POST'||u.pathname!=='/publish')return send(res,404,{error:'not_found'});
const key=actor(req);if(limit(key))return send(res,429,{error:'temporarily_blocked'});
try{let size=0;const chunks=[];for await(const chunk of req){size+=chunk.length;if(size>12000)return send(res,413,{error:'too_large'});chunks.push(chunk);}
const p=JSON.parse(Buffer.concat(chunks).toString()),kind=p.type,item=kind==='letter'?p.item:kind==='reply'?p.msg:null,chat=kind==='reply'?String(p.chatId||''):'';
if(!item||typeof item.text!=='string'||!item.text.trim()||!duplicateTextKey(item.text)||rejectedText(item.text)||(kind==='letter'&&(typeof item.to!=='string'||!item.to.trim()||rejectedName(item.to)))||(kind==='reply'&&!/^[\w-]{1,100}$/.test(chat))){limit(key,true);return send(res,422,{error:'invalid_message'});}
const id=String(item.id||'');if(!/^[lr]_[\w-]{3,100}$/.test(id))return send(res,422,{error:'invalid_id'});
const now=Date.now(),clean={id,text:item.text.trim(),ts:now};if(kind==='letter')clean.to=item.to.trim();
const payload=kind==='letter'?{type:kind,item:clean}:{type:kind,chatId:chat,msg:clean};
const sig=kind+':'+chat+':'+duplicateTextKey(item.text);
const prior=db.prepare('SELECT payload FROM messages WHERE id=?').get(id);
if(prior){const old=JSON.parse(prior.payload),v=old.item||old.msg;if(old.type===kind&&(old.chatId||'')===chat&&v.text===clean.text&&v.to===clean.to)return send(res,200,{ok:true});return send(res,409,{error:'conflict'});}
if(db.prepare('SELECT id FROM messages WHERE sig=?').get(sig)){limit(key,true);return send(res,409,{error:'duplicate'});}
db.prepare('INSERT INTO messages VALUES(?,?,?,?)').run(id,sig,JSON.stringify(payload),now);return send(res,200,{ok:true});
}catch(e){return send(res,400,{error:'invalid_request'});}
}).listen(Number(process.env.PORT)||8080,'0.0.0.0');
