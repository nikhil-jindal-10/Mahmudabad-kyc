// Opens from the phone's saved copy, then refreshes that copy when there is internet.
const C='kyc-v2',FILES=['./','app.js','config.js','manifest.webmanifest','icon-192.png','icon-512.png','mukta-400.woff2','mukta-600.woff2','mukta-800.woff2'];
self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(C).then(c=>c.addAll(FILES.map(f=>new Request(f,{cache:'reload'})))))});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C&&x.startsWith('kyc-')).map(x=>caches.delete(x)))).then(()=>clients.claim())));
self.addEventListener('fetch',e=>{const r=e.request;if(r.method!=='GET'||new URL(r.url).origin!==location.origin)return;
 const key=r.mode==='navigate'?'./':r;
 const net=fetch(r.mode==='navigate'?'./':r.url,{cache:'no-cache'}).then(async s=>{if(s.ok&&!s.redirected)await(await caches.open(C)).put(key,s.clone());return s});
 e.waitUntil(net.catch(()=>{}));
 e.respondWith(caches.match(key,{ignoreSearch:true}).then(h=>h||net))});
