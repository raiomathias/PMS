self.addEventListener("push",e=>{let d={};try{d=e.data?e.data.json():{}}catch(_){d={body:e.data?.text()||""}}e.waitUntil(self.registration.showNotification(d.title||"Aviso de limpieza",{body:d.body||"Una unidad quedó disponible para limpieza.",tag:d.tag||"pms-limpieza",renotify:true,data:{url:d.url||"./"}}))});
self.addEventListener("notificationclick",e=>{e.notification.close();const u=new URL(e.notification.data?.url||"./",self.location.origin).href;e.waitUntil((async()=>{const w=await clients.matchAll({type:"window",includeUncontrolled:true});for(const c of w)if(new URL(c.url).origin===self.location.origin){await c.focus();if("navigate"in c)await c.navigate(u);return}await clients.openWindow(u)})())});
// Sin internet, en vez del error del navegador se muestra la planilla de emergencia.
// El PMS siempre se pide a la red: aquí no se guarda ninguna versión antigua.
const CACHE_EM="pms-emergencia-1",URL_EM=new URL("./emergencia.html",self.registration.scope).href;
const guardarEm=()=>caches.open(CACHE_EM).then(c=>c.add(new Request(URL_EM,{cache:"reload"}))).catch(()=>{});
self.addEventListener("install",e=>{self.skipWaiting();e.waitUntil(guardarEm())});
self.addEventListener("activate",e=>e.waitUntil((async()=>{for(const k of await caches.keys())if(k.startsWith("pms-emergencia-")&&k!==CACHE_EM)await caches.delete(k);await self.clients.claim()})()));
self.addEventListener("fetch",e=>{
 if(e.request.mode!=="navigate"||e.request.method!=="GET")return;
 e.respondWith((async()=>{
  try{const r=await fetch(e.request);if(r.status<500){e.waitUntil(guardarEm());return r}const c=await caches.match(URL_EM);return c||r}
  catch(err){const c=await caches.match(URL_EM);if(c)return c;throw err}
 })());
});
