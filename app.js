{
'use strict';
const $=i=>document.getElementById(i);
const SUBD=['EDSD MAHMUDABAD','EDSD RAUSA','EDSD RAMPUR MATHURA'];
const SUBS='MAHMUDABAD RURAL,KANCHANPUR,SANDA,REUSA,RAMPUR MATHURA,MAHDUMMY,SARAIYA KADIPUR,DEWARIYA,PAINTEPUR,POKHRAKALAN,KEDARPUR'.split(',').map(x=>x+'_332324');
const FEED=`BILAULI NANKARI_33232410810BNK
SEMARI_33232410810SMI
DEBIYAPUR_33232410810DYR
BEHMA_33232230356BAI
PAHARAPUR (ARSENA)_33232230356PAR
JANAKPUR_33232230356JPR
UNCHGAON_33232230356UGN
PAITEPUR_33232240360PTR
MADHIYA_33232240360MDA
TOWN2_33232330358TW2
SIDHOLI_33232230358SUD
TOWN5_33232230358TW5
BISWAN ROAD_33232230358BSW
TOWN1_33232230358TW1
BABAKUTI_33232230357BBK
RAMNAGRA_33232230357RAM
KHANTA_33232230357KAA
WORLD BANK_33232230357WLK
PAITEPUR_33232230357PTR
PANI TANKI_33232230717PTI
ACHAKAPUR MAAH NAGAR_33232230717AKR
SUHELA_33232430359SLA
HAZIPUR_33232420359HZR
OG-1_33232240947OG1
CHANDPUR_33232230355CNR
RAMPUR MATHURA_33232230355RRA
BAHADURGANJ_33232240947BDG
BHITAULI_33232240361BTI
RASULPUR_33232240361RSR
THANGAWN_33232240361TNN
KISHORGANJ_33232240361KSJ
DHENUWA_33232240361DNA
TEDWADEEH_33232240362TWH
SANDA_33232240362SNA
JAHAGBAD_33232240362JGD
MOHARI_33232240362MHI
SARAIYA_33232240363SRA
BABUPUR_33232240363BBU
BILAULI BAJAR_33232240363BLR`.split('\n');
const F=['acc','mob','subd','subs','ed','rd'],KEEP=['subd','subs','feed','ed'],WEEK=6048e5,IDLE=3e5;
const el=(t,o={},...k)=>{const e=Object.assign(document.createElement(t),o);e.append(...k);return e};
const uuid=()=>crypto.randomUUID();
let me=null,rows=[],shown=50,feed='',pics=[],editId=null,busy=false,loadingPics=0,asking=null,syncing=false,problem='',hiddenAt=0;

/* Phone storage */
const open=new Promise((r,j)=>{const q=indexedDB.open('kyc',1);q.onupgradeneeded=()=>{for(const [n,k] of [['entries','id'],['photos','id'],['users','login'],['kv','k']])q.result.createObjectStore(n,{keyPath:k})};q.onsuccess=()=>r(q.result);q.onerror=()=>j(q.error)});
const tx=async(names,mode,fn)=>{const d=await open;return new Promise((r,j)=>{const t=d.transaction(names,mode);let out;t.oncomplete=()=>r(out);t.onerror=t.onabort=()=>j(t.error);fn(t,v=>out=v)})};
const get=(s,k)=>tx([s],'readonly',(t,o)=>{t.objectStore(s).get(k).onsuccess=e=>o(e.target.result)});
const all=s=>tx([s],'readonly',(t,o)=>{t.objectStore(s).getAll().onsuccess=e=>o(e.target.result)});
const put=(s,v)=>tx([s],'readwrite',t=>{t.objectStore(s).put(v)});
const patch=(s,k,fn)=>tx([s],'readwrite',(t,o)=>{const S=t.objectStore(s);S.get(k).onsuccess=e=>{const v=e.target.result;if(v&&fn(v)!==false){S.put(v);o(v)}}});

/* Connection */
const okUrl=u=>/^https:\/\/script\.google\.com\/.*\/exec$/.test(u)||(location.hostname==='localhost'&&u.startsWith(location.origin+'/'));
const url=()=>{let u=(window.KYC_URL||'').trim();if(!u)try{u=localStorage.getItem('kyc-url')||''}catch{}return okUrl(u)?u:''};
async function post(body){const c=new AbortController(),t=setTimeout(()=>c.abort(),60000);
 try{const r=await fetch(url(),{method:'POST',headers:{'Content-Type':'text/plain;charset=utf-8'},body:JSON.stringify(body),signal:c.signal,credentials:'omit'});return await r.json()}
 catch{return{ok:false,code:'net'}}finally{clearTimeout(t)}}

/* PIN login. Only a salted hash of the PIN is kept on the phone. */
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
async function hash(pin,salt){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(pin),'PBKDF2',false,['deriveBits']);return b64(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:Uint8Array.from(atob(salt),c=>c.charCodeAt(0)),iterations:310000},k,256))}
async function online(login,pin){const r=await post({action:'login',login,pin});if(!r.ok)return r;
 const salt=b64(crypto.getRandomValues(new Uint8Array(16)));const u={login,name:r.name,token:r.token,exp:r.exp,salt,hash:await hash(pin,salt),fails:0,until:0,again:false};await put('users',u);return{ok:true,u}}
async function tryLogin(login,pin){
 const u=await get('users',login),now=Date.now();
 if(u?.until>now)return'Too many wrong PINs. Try again in '+Math.ceil((u.until-now)/60000)+' min.';
 const match=u&&await hash(pin,u.salt)===u.hash;
 if(match&&!u.again&&u.exp-now>WEEK){u.fails=0;await put('users',u);await enter(u);return''}
 const r=await online(login,pin);
 if(r.ok){await enter(r.u);return''}
 if(match&&(r.code==='net'||r.code==='server')){u.fails=0;await put('users',u);await enter(u);return''}
 if(match)return'Your PIN was changed or your login was turned off. Use the new PIN, or ask your admin.';
 if(r.code==='locked')return'Too many wrong PINs. Try again in 15 minutes.';
 if(r.code==='server')return'The Google Sheet did not answer. Try again in a minute.';
 if(!u)return r.code==='net'?'Could not connect. The first login on this phone needs internet.':'Login ID or PIN is wrong.';
 await patch('users',login,x=>{x.fails++;if(x.fails>=5)x.until=Date.now()+60000*2**Math.min(x.fails-5,8)});
 return r.code==='net'?'Wrong PIN. If your PIN was changed recently, connect to the internet first.':'Login ID or PIN is wrong.'}
async function enter(u){me=u;try{localStorage.setItem('kyc-last',u.login)}catch{}
 $('login').hidden=true;$('work').hidden=$('nav').hidden=false;$('pin').value='';problem='';note('');$('q').value='';shown=50;tab(false);
 await load();const d=await get('kv','draft:'+u.login);
 if(d&&(!d.editId||rows.some(r=>r.id===d.editId))){fill(d.v);pics=d.pics||[];editId=d.editId||null;mode();await drawPics();dup()}else await fresh();
 navigator.storage?.persist?.().catch(()=>{});sync()}
async function out(msg){me=null;rows=[];pics=[];editId=null;$('dlg').close();$('list').replaceChildren();fill({});$('work').hidden=$('nav').hidden=true;$('login').hidden=false;await gate();$('logE').textContent=msg||''}
async function gate(){const has=!!url();$('setF').hidden=has;$('logF').hidden=!has;if(!has)return;
 try{$('lid').value=localStorage.getItem('kyc-last')||''}catch{}
 const w={};for(const e of await all('entries'))if(e.state!=='done')w[e.by]=(w[e.by]||0)+1;
 $('logN').textContent=Object.keys(w).length?'Waiting to upload: '+Object.entries(w).map(([k,n])=>k+' ('+n+')').join(', ')+'. That person must log in with internet to upload.':'The first login on a phone needs internet. After that it works offline.'}
$('setF').onsubmit=async e=>{e.preventDefault();const u=$('url').value.trim();if(!okUrl(u))return $('urlE').textContent='Paste the full link. It starts with https://script.google.com and ends in /exec.';try{localStorage.setItem('kyc-url',u)}catch{}gate()};
$('logF').onsubmit=async e=>{e.preventDefault();const id=$('lid').value.trim().toLowerCase(),pin=$('pin').value;
 if(!id||!/^\d{6}$/.test(pin))return $('logE').textContent='Enter your login ID and 6-digit PIN.';
 $('logB').disabled=true;$('logB').textContent='Checking…';$('logE').textContent='';
 try{$('logE').textContent=await tryLogin(id,pin)}catch{$('logE').textContent='This phone could not open its storage. Free some space and reopen the app.'}
 $('pin').value='';$('logB').disabled=false;$('logB').textContent='Log in'};
$('lock').onclick=()=>busy||loadingPics?note('Wait for the save to finish.'):out();
document.addEventListener('visibilitychange',()=>{if(document.hidden)hiddenAt=Date.now();else if(me){if(hiddenAt&&Date.now()-hiddenAt>IDLE&&!loadingPics)out('Locked after 5 minutes away. Your draft is kept.');else sync()}});

/* Form */
for(const [id,a] of [['subd',SUBD],['subs',SUBS]])$(id).append(el('option',{value:'',textContent:'Choose'}),...a.map(v=>el('option',{value:v,textContent:v})));
const vals=()=>({...Object.fromEntries(F.map(i=>[i,$(i).value])),feed});
const keepDraft=()=>me&&put('kv',{k:'draft:'+me.login,v:vals(),pics,editId}).catch(()=>{});
const setFeed=v=>{feed=v||'';$('feed').textContent=feed||'Choose'};
function fill(v){for(const i of F)$(i).value=v[i]||'';setFeed(v.feed)}
function mode(){$('formT').textContent=editId?'Edit entry':'New entry';$('clr').textContent=editId?'Cancel edit':'Clear';btn()}
function btn(){$('save').disabled=busy||loadingPics>0;$('save').textContent=busy?'Saving…':loadingPics?'Adding photo…':editId?'Save changes':'Save entry';$('addP').disabled=busy||pics.length+loadingPics>=5}
let urls=[];
async function pic(p,i,bag){const r=await get('photos',p.id);if(!r)return el('span',{className:'mut',textContent:'Photo '+(i+1)+' uploaded'});const u=URL.createObjectURL(r.blob);bag.push(u);return el('img',{src:u,alt:'Meter photo '+(i+1)})}
async function drawPics(){const mine=pics,old=urls,bag=[];const n=await Promise.all(pics.map(async(p,i)=>el('div',{},await pic(p,i,bag),el('button',{type:'button',textContent:'Remove',async onclick(){pics=pics.filter(x=>x!==p);await keepDraft();drawPics()}}))));
 if(mine!==pics||mine.length!==n.length)return bag.forEach(URL.revokeObjectURL);urls=bag;$('pics').replaceChildren(...n);old.forEach(u=>URL.revokeObjectURL(u));$('picN').textContent=pics.length+' of 5 added';btn()}
async function fresh(){editId=null;pics=[];fill((await get('kv','keep:'+me.login))?.v||{ed:me.name});for(const i of ['acc','mob'])bad(i,'');$('saveE').textContent=$('picE').textContent='';dup();mode();await drawPics();await keepDraft()}
function tab(rec){$('secNew').toggleAttribute('data-off',rec);$('secRec').toggleAttribute('data-off',!rec);$('tabNew').setAttribute('aria-pressed',!rec);$('tabRec').setAttribute('aria-pressed',rec)}
function bad(i,m){$(i).setAttribute('aria-invalid',!!m);$(i+'E').textContent=m}
let noteT;function note(m){clearTimeout(noteT);$('note').textContent=m;$('note').hidden=!m;if(m)noteT=setTimeout(()=>$('note').hidden=true,5000)}
const when=t=>new Date(t).toLocaleString('en-IN',{day:'numeric',month:'short',year:'numeric',hour:'numeric',minute:'2-digit'});
const mobile=s=>{let d=s.replace(/\D/g,'');if(d.length===12&&d.startsWith('91'))d=d.slice(2);if(d.length===11&&d[0]==='0')d=d.slice(1);return d};
let dupRow=null;
function dup(){const a=$('acc').value.trim();dupRow=a?rows.find(r=>r.acc===a&&r.id!==editId):null;$('dup').hidden=!dupRow;if(dupRow)$('dup').firstChild.textContent='You already saved this account on '+when(dupRow.at)+'.'}
async function edit(r){if(busy||loadingPics)return note('Wait for the save to finish.');
 const c=vals();if(!editId&&(c.acc||c.mob||c.rd||pics.length)&&r!==dupRow){tab(false);return note('Save or clear the entry you have started first.')}
 editId=r.id;pics=r.pics.map(p=>({...p}));fill(r);for(const i of ['acc','mob'])bad(i,'');dup();mode();await drawPics();await keepDraft();tab(false);$('formT').scrollIntoView({block:'start'})}
$('tabNew').onclick=()=>tab(false);$('tabRec').onclick=()=>tab(true);
$('dupB').onclick=()=>dupRow&&edit(dupRow);
$('f').addEventListener('input',e=>{if(e.target.id==='acc'){dup();bad('acc','')}if(e.target.id==='mob')bad('mob','');if(e.target.id!=='file')keepDraft()});
$('clr').onclick=()=>{if(!busy&&!loadingPics)fresh()};
function opts(){const q=$('fq').value.trim().toLowerCase(),m=FEED.filter(x=>x.toLowerCase().includes(q));$('opts').replaceChildren(...(feed&&!q?[el('button',{textContent:'Clear choice',onclick:()=>pick('')})]:[]),...m.map(x=>{const k=x.lastIndexOf('_'),b=el('button',{onclick:()=>pick(x)},x.slice(0,k),el('small',{textContent:x.slice(k+1)}));if(x===feed)b.setAttribute('aria-current','true');return b}));if(!m.length)$('opts').append(el('p',{className:'mut',textContent:'No feeder matches that.'}))}
function pick(x){setFeed(x);$('dlg').close();keepDraft()}
$('feed').onclick=()=>{$('fq').value='';opts();$('dlg').showModal()};$('fq').oninput=opts;$('dlgX').onclick=()=>$('dlg').close();

async function shrink(f){const b=await createImageBitmap(f),s=Math.min(1,1600/Math.max(b.width,b.height)),c=el('canvas',{width:Math.round(b.width*s),height:Math.round(b.height*s)});c.getContext('2d').drawImage(b,0,0,c.width,c.height);const o=await new Promise(r=>c.toBlob(r,'image/jpeg',.82));if(!o)throw 0;return o}
$('addP').onclick=()=>$('file').click();
$('file').onchange=async()=>{const a=[...$('file').files];$('file').value='';$('picE').textContent='';const fs=a.slice(0,5-pics.length);if(a.length>fs.length)$('picE').textContent='Only 5 photos fit, so the extra ones were left out.';
 loadingPics+=fs.length;btn();
 for(const f of fs){let b;try{b=await shrink(f)}catch{$('picE').textContent='“'+f.name+'” could not be read as a photo.'}
  if(b)try{const id=uuid();await put('photos',{id,blob:b});pics=[...pics,{id}]}catch{$('picE').textContent='The phone is out of space. Upload waiting entries, then try again.'}
  loadingPics--;await keepDraft();await drawPics();btn()}};

$('f').onsubmit=async e=>{e.preventDefault();if(busy||loadingPics||!me)return;
 const v=vals();for(const k in v)v[k]=v[k].trim();v.mob=mobile(v.mob);
 bad('acc',v.acc?'':'Enter the account ID.');bad('mob',!v.mob?'Enter the mobile number.':/^[6-9]\d{9}$/.test(v.mob)?'':'Enter a 10-digit mobile number starting with 6, 7, 8 or 9.');
 const b=['acc','mob'].find(i=>$(i+'E').textContent);if(b)return $(b).focus();
 busy=true;btn();$('saveE').textContent='';const was=editId;
 try{if(was)await patch('entries',was,x=>{Object.assign(x,v,{pics,rev:x.rev+1,state:'wait',err:''})});else await put('entries',{id:uuid(),...v,pics,by:me.login,at:Date.now(),rev:1,state:'wait',err:'',sent:false});
  await put('kv',{k:'keep:'+me.login,v:Object.fromEntries(KEEP.map(k=>[k,v[k]]))});busy=false;await load();await fresh();note('Account '+v.acc+' saved on this phone.');if(!was)$('acc').focus();sync()}
 catch{busy=false;btn();$('saveE').textContent='Not saved. The phone may be out of space. What you typed is still here.'}};

/* Records on this phone */
async function load(){if(!me)return;const who=me.login,a=(await all('entries')).filter(r=>r.by===who).sort((x,y)=>y.at-x.at);if(me?.login!==who)return;rows=a;dup();list();status()}
let lurls=[],turn=0;
async function list(){const my=++turn,q=$('q').value.trim().toLowerCase(),m=q?rows.filter(r=>[r.acc,r.mob,r.subd,r.subs,r.feed,r.ed,r.rd].join(' ').toLowerCase().includes(q)):rows,bag=[];
 const today=new Date().toDateString(),n=rows.filter(r=>new Date(r.at).toDateString()===today).length;
 const li=await Promise.all(m.slice(0,shown).map(async r=>{
  const x=el('li',{},el('div',{className:'top'},el('b',{textContent:r.acc}),el('span',{className:'tag '+(r.state==='done'?'mut':'wait'),textContent:r.state==='done'?'Uploaded':r.state==='bad'?'Needs fixing':'Waiting'})),el('p',{className:'mut',textContent:when(r.at)}),el('p',{textContent:'Mobile '+r.mob+(r.rd?', reading '+r.rd:'')}));
  const pl=[r.subd,r.subs,r.feed].filter(Boolean).join(', ');if(pl)x.append(el('p',{className:'mut',textContent:pl}));if(r.err)x.append(el('p',{className:'red',textContent:r.err}));
  if(r.pics.length)x.append(el('div',{className:'pics',style:'gap:6px'},...await Promise.all(r.pics.map((p,i)=>pic(p,i,bag)))));
  x.append(el('div',{className:'acts'},...(asking===r.id?[el('button',{className:'red',textContent:'Delete from phone',onclick:()=>del(r)}),el('button',{textContent:'Keep',onclick(){asking=null;list()}})]:[el('button',{textContent:'Edit',onclick:()=>edit(r)}),...(r.sent?[]:[el('button',{textContent:'Delete',onclick(){asking=r.id;list()}})])])));return x}));
 if(my!==turn)return bag.forEach(u=>URL.revokeObjectURL(u));
 $('list').replaceChildren(...li);lurls.forEach(u=>URL.revokeObjectURL(u));lurls=bag;
 $('tabN').textContent=rows.length;$('sum').textContent=q?m.length+' of '+rows.length+' match':rows.length+(rows.length===1?' entry, ':' entries, ')+n+' today';
 $('more').hidden=m.length<=shown;$('empty').hidden=m.length>0;$('empty').textContent=rows.length?'No entry matches that search.':'Nothing here yet. The first entry you save will appear here.'}
async function del(r){asking=null;if(syncing){list();return note('An upload is running. Try again when it finishes.')}
 await tx(['entries','photos'],'readwrite',t=>{t.objectStore('entries').delete(r.id);for(const p of r.pics)t.objectStore('photos').delete(p.id)});if(editId===r.id)await fresh();await load();note('Deleted account '+r.acc+'.')}
$('q').oninput=()=>{shown=50;list()};$('more').onclick=()=>{shown+=50;list()};

/* Upload to the Google Sheet. Retries are safe: each entry and photo has its own ID. */
function status(){const w=rows.filter(r=>r.state==='wait').length,b=rows.filter(r=>r.state==='bad').length;
 $('stat').textContent=(syncing?'Uploading… '+w+' left':w?w+' waiting to upload'+(navigator.onLine?'':', offline'):rows.length?'All uploaded':navigator.onLine?'Online':'Offline, you can still save')+(b?', '+b+' need fixing':'')+(problem&&!syncing?'. '+problem:'');
 $('sync').hidden=!w&&!b;$('sync').disabled=syncing}
const code64=b=>new Promise((r,j)=>{const f=new FileReader();f.onload=()=>r(f.result.slice(f.result.indexOf(',')+1));f.onerror=j;f.readAsDataURL(b)});
async function sync(hand){if(syncing||!me||!navigator.onLine)return status();const u=me;syncing=true;problem='';status();let relog=false;
 try{const ids=rows.filter(r=>r.state==='wait'||(hand&&r.state==='bad')).sort((a,b)=>a.at-b.at).map(r=>r.id);
  for(const id of ids){if(me!==u)break;let e=await get('entries',id);if(!e)continue;const rev=e.rev;let r={ok:true};
   for(const p of e.pics){if(p.url)continue;const ph=await get('photos',p.id);
    if(!ph){r={ok:false,code:'bad',message:'A photo is missing on this phone. Edit the entry, remove it and add it again.'};break}
    r=await post({action:'photo',token:u.token,id:p.id,acc:e.acc,data:await code64(ph.blob)});if(!r.ok)break;
    const link=r.url;p.url=link;await patch('entries',id,x=>{const y=x.pics.find(z=>z.id===p.id);if(!y)return false;y.url=link})}
   if(r.ok){const {acc,mob,subd,subs,feed,ed,rd,at}=e;r=await post({action:'save',token:u.token,entry:{id,acc,mob,subd,subs,feed,ed,rd,at,photos:e.pics.map(p=>p.url)}})}
   if(r.ok){let done;await patch('entries',id,x=>{x.sent=true;if(x.rev===rev){x.state='done';x.err='';done=x}});if(done&&editId!==id)await tx(['photos'],'readwrite',t=>{for(const p of done.pics)t.objectStore('photos').delete(p.id)})}
   else if(r.code==='bad')await patch('entries',id,x=>{if(x.rev!==rev)return false;x.state='bad';x.err=r.message||'The Sheet refused this entry.'});
   else if(r.code==='auth'){relog=true;break}
   else{problem=r.code==='net'?'Could not reach Google, will try again.':'The Sheet is busy, will try again.';break}
   await load()}}
 catch{problem='Upload stopped, will try again.'}
 syncing=false;
 if(relog){await patch('users',u.login,x=>{x.again=true});if(me===u)await out('Log in again to upload. Your entries are safe on this phone.')}
 else{await load();status();if(!problem&&me&&hand!==0&&rows.some(r=>r.state==='wait'))sync(0)}}
$('sync').onclick=()=>sync(true);
addEventListener('online',()=>sync());addEventListener('offline',status);setInterval(()=>{if(!document.hidden&&rows.some(r=>r.state==='wait'))sync()},60000);

/* Install */
let ask;addEventListener('beforeinstallprompt',e=>{e.preventDefault();ask=e;$('inst').hidden=false});addEventListener('appinstalled',()=>$('inst').hidden=true);
$('inst').onclick=()=>{ask?.prompt();$('inst').hidden=true};
if('serviceWorker'in navigator)navigator.serviceWorker.register('sw.js').catch(()=>{});
(async()=>{try{const es=await all('entries'),old=Date.now()-WEEK,keep=new Set();
  for(const d of await all('kv'))for(const p of d.pics||[])keep.add(p.id);
  const gone=es.filter(e=>e.state==='done'&&e.at<old);for(const e of es)if(e.state!=='done')for(const p of e.pics)keep.add(p.id);
  const ph=await all('photos');await tx(['entries','photos'],'readwrite',t=>{for(const e of gone)t.objectStore('entries').delete(e.id);for(const p of ph)if(!keep.has(p.id))t.objectStore('photos').delete(p.id)});
  await gate()}catch{$('logF').hidden=false;$('logE').textContent='This browser is blocking storage, so the app cannot save. Turn off private mode and reopen.'}})();
}
