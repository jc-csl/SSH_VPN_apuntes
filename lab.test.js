// node lab.test.js — ejecuta la solución modelo de cada ejercicio y exige que pasen todas las comprobaciones,
// y que sin hacer nada no pasen todas.
const {Env,SPECS}=require('./lab.js');
const fs=require('fs');
const path=require('path');
let bad=0;
const un=x=>x.replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&');
// rellena los <MARCADORES> con los valores del laboratorio; las claves se leen de su fichero (vars[k][2] = [máquina, ruta])
const fillFor=(e,spec,id)=>t=>t.replace(/<([A-Z][A-Z0-9_]*)>/g,(m,k)=>{ const v=(spec.vars||{})[k]; if(!v){ bad++; console.log('✗',id,'marcador sin valor:',m); return m; } return v[2]?(e.A.f(v[2][0],v[2][1])||'').trim():v[0]; });
(async()=>{
for(const [id,spec] of Object.entries(SPECS)){
  const e=Env(); const err=e.setup(spec); if(err){ console.log('✗',id,'setup:',err.message); bad++; continue; }
  const idle=(spec.checks||[]).every(([,f])=>{ try{ return f(e.A); }catch(x){ return false; } });
  e.E.answers=[...(spec.ans||[])];
  for(const st of spec.sol){ const line=typeof st==='string'?st:st.line; await e.run(line,st.body); if(e.E.edit) e.cancelEdit(); }
  const log=e.takeOut().map(o=>o.s).join('');
  const res=spec.checks.map(([t,f])=>{ let ok=false; try{ ok=!!f(e.A); }catch(x){ t+=' ('+x.message+')'; } return [t,ok]; });
  const fails=res.filter(r=>!r[1]);
  if(fails.length||idle||e.E.answers.length){ bad++; console.log('✗',id); fails.forEach(f=>console.log('   ✗',f[0])); if(idle) console.log('   ✗ pasa sin hacer nada'); if(e.E.answers.length) console.log('   ✗ respuestas sin usar:',e.E.answers);
    if(process.argv.includes('-v')||fails.length) console.log(log.split('\n').map(l=>'   │ '+l).join('\n')); }
  else console.log('✓',id);
}
// La ruta guiada usa las plantillas visibles y el editor, no los here-docs de la solución modelo.
try{
  const html=fs.readFileSync(path.join(__dirname,'index.html'),'utf8');
  const section=html.match(/<section class="slide ex" id="e-wg-cs"[\s\S]*?<\/section>/);
  if(!section) throw new Error('No se encuentra el ejercicio WireGuard');
  const templates=[...section[0].matchAll(/<pre class="txt"><code>([\s\S]*?)<\/code><\/pre>/g)].map(m=>un(m[1]));
  if(templates.length!==2) throw new Error('Se esperaban dos plantillas para nano');
  const e=Env(), spec=SPECS['e-wg-cs'], err=e.setup(spec);
  if(err) throw err;
  e.E.answers=['alumno']; const fill=fillFor(e,spec,'e-wg-cs');
  const run=async cmd=>{ if(await e.run(cmd)!==0) throw new Error('Falló: '+cmd); };
  const edit=async text=>{ await run('sudo nano /etc/wireguard/wg0.conf'); if(!e.E.edit||e.E.edit.ro) throw new Error('No se abrió el editor con permisos'); e.saveEdit(text); };
  const gen='wg genkey | sudo tee /etc/wireguard/private.key | wg pubkey | sudo tee /etc/wireguard/public.key';
  await run('sudo apt install wireguard'); await run(gen); await run('sudo chmod 600 /etc/wireguard/private.key');
  await run('sudo cat /etc/wireguard/public.key | ssh servidor "cat > cliente.pub"');
  await run('ssh servidor'); await run('sudo apt install wireguard'); await run(gen); await run('sudo chmod 600 /etc/wireguard/private.key');
  await edit(fill(templates[0]));
  await run('sudo chmod 600 /etc/wireguard/wg0.conf'); await run('sudo systemctl enable --now wg-quick@wg0');
  await run('sudo wg show'); await run('ip a show wg0'); await run('exit');
  const client=fill(templates[1]);
  await edit(client); await run('sudo chmod 600 /etc/wireguard/wg0.conf'); await run('sudo wg-quick up wg0');
  await run('sudo wg show'); await run('ip a show wg0'); await run('ping -c 3 10.8.0.1');
  await run('ssh servidor "ping -c 3 10.8.0.2"'); await run('ssh servidor "sudo wg show"');
  const failed=spec.checks.filter(([,f])=>!f(e.A)).map(([title])=>title);
  if(failed.length) throw new Error('Comprobaciones pendientes: '+failed.join(', '));
  const peerCheck=spec.checks.find(([title])=>title.startsWith('Cliente: peer con la pública'));
  if(!peerCheck) throw new Error('Falta la comprobación del peer del cliente');
  await run('sudo wg-quick down wg0'); await edit(client.replace('PersistentKeepalive = 25','PersistentKeepalive = 0')); await run('sudo wg-quick up wg0');
  if(peerCheck[1](e.A)) throw new Error('Se aceptó PersistentKeepalive incorrecto');
  await run('sudo wg-quick down wg0'); await edit(client.replace('AllowedIPs = 10.8.0.0/24','AllowedIPs = 0.0.0.0/0')); await run('sudo wg-quick up wg0');
  if(peerCheck[1](e.A)) throw new Error('Se aceptó AllowedIPs incorrecto');
  console.log('✓ e-wg-cs: plantillas y edición con nano');
}catch(x){ bad++; console.log('✗ e-wg-cs: plantillas y edición con nano:',x.message); }
try{
  const {splitScript,copyText}=require('./lab.js');
  const html=fs.readFileSync(path.join(__dirname,'index.html'),'utf8');
  const section=html.match(/<section class="slide ex" id="e-wg-entrega"[\s\S]*?<details class="sol">([\s\S]*?)<\/details>/);
  if(!section) throw new Error('No se encuentra la solución del laboratorio de entrega');
  const e=Env(), spec=SPECS['e-wg-entrega'], err=e.setup(spec);
  if(err) throw err;
  e.E.answers=[...spec.ans];
  for(const [,block] of section[1].matchAll(/<pre class="sh"><code>([\s\S]*?)<\/code><\/pre>/g))
    for(const step of splitScript(copyText(un(block))))
      if(await e.run(step.line,step.body)!==0) throw new Error('Falló: '+step.line);
  const failed=spec.checks.filter(([,check])=>!check(e.A)).map(([title])=>title);
  if(failed.length) throw new Error('Comprobaciones pendientes: '+failed.join(', '));
  e.E.M.srv.mode['/home/alumno/cliente1']=0o755;
  if(spec.checks[0][1](e.A)) throw new Error('Se aceptó una carpeta del servidor sin proteger');
  e.E.M.srv.mode['/home/alumno/cliente1']=0o700;
  e.E.M.pc.mode['/home/alumno/cliente1/private.key']=0o644;
  if(spec.checks[0][1](e.A)) throw new Error('Se aceptó una clave privada sin proteger');
  console.log('✓ e-wg-entrega: solución visible y protección de la carpeta');
}catch(x){ bad++; console.log('✗ e-wg-entrega: solución visible:',x.message); }
// casos sueltos: comando → texto que debe aparecer en la salida
const e=Env(); e.setup(SPECS['e-tunel-l']); e.E.answers=[];
for(const [cmd,want] of [['ssh -p22 server_aula hostname','server'],['ssh -lalumno -i~/.ssh/id_ed25519 192.168.8.105 hostname','server'],['ssh -oStrictHostKeyChecking=yes server_aula hostname','server'],
  ['rm -r /tmp','Permission denied'],['curl http://','No host part'],['ssh -J user@[::1] x','Could not resolve'],
  ['ssh -L 8080 alumno@192.168.8.105','Bad local forwarding'],['ssh -L a:b:c server_aula','Bad local forwarding'],['ssh -D abc server_aula','Bad dynamic'],['ssh -R 9090 server_aula','Bad remote forwarding'],
  // opciones juntas o separadas, antes o después del destino (como el ssh real)
  ['ssh -LfN 8081:10.10.0.20:80 alumno@server_aula',"Bad local forwarding specification 'fN'"],['ssh -DfN 1080 server_aula',"-fND 1080"],
  ['ssh -fNL 8081:10.10.0.20:80 alumno@server_aula',''],['ssh -f -N -L 8082:10.10.0.20:80 alumno@server_aula',''],
  ['ssh alumno@server_aula -fN -L 8083:10.10.0.20:80',''],['ssh -fN alumno@server_aula -L8084:10.10.0.20:80',''],['ss -tln','127.0.0.1:8081'],['ss -tln','127.0.0.1:8082'],['ss -tln','127.0.0.1:8083'],['ss -tln','127.0.0.1:8084'],
  ['ssh server_aula -p 22 hostname','server'],['ssh server_aula -l alumno hostname','server'],['ssh server_aula ls -l /etc/hostname','ls: cannot access'],['ssh server_aula -- hostname','server'],
  // pkill/ps como procps: sin -f solo se mira el nombre del proceso; ps a secas no ve los ssh -f
  ['ssh -L 8085:10.10.0.20:80 -N -f server_aula',''],['pkill "ssh -L 8085"','pkill no ha cerrado nada'],['echo $?','1'],['ps','bash'],['ps aux | grep ssh','grep --color=auto ssh'],['pgrep -af "ssh -L 8085"','ssh -L 8085'],
  ['pkill -f "ssh -L 8085"',''],['echo $?','0'],['pgrep -af ssh','ssh -fNL 8081'],['pkill -f "ssh -L 8082"',''],['pgrep -f "ssh -L 8082"',''],['echo $?','1'],
  ['pkill ssh',''],['pgrep ssh',''],['echo $?','1'],['ssh server_aula',''],['pkill ssh','killing pid 742 failed: Operation not permitted'],['killall sshd','sshd(742): Operation not permitted'],['exit','logout']]){
  await e.run(cmd); const o=e.takeOut().map(x=>x.s).join('');
  if(!o.includes(want)||/error interno/.test(o)){ bad++; console.log('✗',cmd,'\n   │ '+o.trim()); } else console.log('✓',cmd); }
// sudo cd, shells de root y Tab (comandos y rutas, también /etc/wireguard con sudo)
{ const w=Env(); w.setup(SPECS['e-wg-split']); w.E.answers=['alumno'];
  const ok=(c,m)=>{ if(c) console.log('✓',m); else { bad++; console.log('✗',m); } };
  await w.run('sudo cd /etc/wireguard'); ok(/command not found[\s\S]*sudo -i/.test(w.takeOut().map(x=>x.s).join('')),'sudo cd explica sudo -i');
  await w.run('sudo -s'); await w.run('cd /etc/wireguard'); ok(w.prompt().path==='/etc/wireguard'&&w.prompt().root,'sudo -s y cd /etc/wireguard'); await w.run('exit');
  for(const [inp,want] of [['wg-qu','wg-quick '],['sudo wg-qu','sudo wg-quick '],['ls Desc','ls Descargas/'],['cat /etc/wireguard/','cat /etc/wireguard/'],
    ['sudo nano /etc/wireg','sudo nano /etc/wireguard/'],['sudo nano /etc/wireguard/wg','sudo nano /etc/wireguard/wg0.conf '],['sudo cat /etc/wireguard/p','sudo cat /etc/wireguard/p'],['cd ~/Des','cd ~/Descargas/']])
    ok(w.complete(inp).line===want,`Tab: "${inp}" → "${w.complete(inp).line}"`);
  ok(w.complete('sudo cat /etc/wireguard/p').opts.join()==='private.key,public.key','Tab: opciones private.key, public.key');
  // las plantillas del editor (Insertar plantilla) son las de la guía de la página
  const html=fs.readFileSync(path.join(__dirname,'index.html'),'utf8');
  for(const id of ['e-wg-cs','e-wg-s2s']){ const sec=html.match(new RegExp(`id="${id}"[\\s\\S]*?</section>`))[0];
    const page=[...sec.matchAll(/<pre class="txt"><code>([\s\S]*?)<\/code><\/pre>/g)].map(m=>un(m[1]));
    ok(JSON.stringify(SPECS[id].tpl.map(t=>t[1]))===JSON.stringify(page),id+': plantillas del editor = página'); } }
// plantillas de comandos de WireGuard: Copiar + pegar cada bloque, tal cual, debe completar el ejercicio
{ const {splitScript,copyText}=require('./lab.js'), html=fs.readFileSync(path.join(__dirname,'index.html'),'utf8');
  for(const id of ['e-wg-cs','e-wg-split','e-wg-docker','e-wg-s2s']){
    const g=(html.match(new RegExp(`id="${id}"[\\s\\S]*?<details class="guia">([\\s\\S]*?)</details>`))||[])[1];
    if(!g){ bad++; console.log('✗',id,'sin plantilla de comandos'); continue; }
    const e=Env(), spec=SPECS[id]; e.setup(spec); e.E.answers=[...(spec.ans||[])];
    const fill=fillFor(e,spec,id), txt=[...g.matchAll(/<pre class="txt"><code>([\s\S]*?)<\/code><\/pre>/g)].map(m=>un(m[1]));
    for(const [,c] of g.matchAll(/<pre class="sh"><code>([\s\S]*?)<\/code><\/pre>/g))
      for(const x of splitScript(fill(copyText(un(c))))){ await e.run(x.line,x.body);
        // nano abierto: se pega la siguiente plantilla de la guía, se cambian los marcadores y se guarda (Ctrl+X, Y, Enter)
        if(e.E.edit){ const t=txt.shift(); if(t==null){ bad++; console.log('✗',id,'nano sin plantilla:',x.line); e.cancelEdit(); } else e.saveEdit(fill(t)); } }
    if(txt.length){ bad++; console.log('✗',id,'plantillas sin usar:',txt.length); }
    const fails=spec.checks.filter(([,f])=>{ try{ return !f(e.A); }catch(x){ return true; } }).map(([t])=>t);
    if(fails.length){ bad++; console.log('✗',id,'plantilla pegada:',fails.join(' | ')); console.log(e.takeOut().map(o=>o.s).join('').split('\n').slice(-30).map(l=>'   │ '+l).join('\n')); }
    else console.log('✓',id,'plantilla de comandos copiada, adaptada y pegada'); }
  const e=Env(); e.setup(SPECS['e-wg-cs']); const code=await e.run('ping -c 3 <VPN_SERVIDOR>'), o=e.takeOut().map(x=>x.s).join('');
  if(code===0||!o.includes('en este laboratorio, 10.8.0.1')){ bad++; console.log('✗ marcador sin cambiar no avisado:',o); } else console.log('✓ marcador sin cambiar: avisa con su valor'); }
console.log(bad?`\n${bad} ejercicio(s) con fallos`:'\nTodo correcto'); process.exit(bad?1:0);
})();
