/* Laboratorio de SSH: una terminal simulada por ejercicio, sin servidor.
   Mundo: varias máquinas en memoria (pc-aula, server, bastion, interno, aws, aws2) con su sistema de archivos,
   sshd_config (se aplica al reiniciar el servicio), claves, known_hosts, authorized_keys, agente, túneles y red.
   Cada ejercicio (SPECS) define: nota de partida, preparación, comprobaciones y una solución modelo (lab.test.js). */
(function(){
"use strict";
class Fail extends Error{}
const die=m=>{ throw new Fail(m); };
const dirname=p=>p.replace(/\/[^/]*$/,'')||'/', basename=p=>p.replace(/\/+$/,'').replace(/.*\//,'');
function norm(cwd,p){ const out=[]; for(const s of (p.startsWith('/')?p:cwd+'/'+p).split('/')){ if(!s||s==='.') continue; if(s==='..') out.pop(); else out.push(s); } return '/'+out.join('/'); }
const globRe=g=>new RegExp('^'+g.replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*').replace(/\?/g,'.')+'$');
const rnd=n=>{ const A='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'; let s=''; for(let i=0;i<n;i++) s+=A[Math.floor(Math.random()*A.length)]; return s; };
function hash(s){ let h=2166136261; for(const c of s){ h^=c.charCodeAt(0); h=Math.imul(h,16777619)>>>0; } return h; }
function fp(tok){ const A='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'; let h=hash(tok), s=''; for(let i=0;i<43;i++){ h=Math.imul(h^(h>>>13),2654435761)>>>0; s+=A[h%64]; } return 'SHA256:'+s; }
function art(tok,title){ const W=17,H=9,g=Array(W*H).fill(0); let x=8,y=4,h=hash(tok);
  for(let i=0;i<64;i++){ h=Math.imul(h^(h>>>15),2246822519)>>>0; const d=h&3; x=Math.max(0,Math.min(W-1,x+(d&1?1:-1))); y=Math.max(0,Math.min(H-1,y+(d&2?1:-1))); g[y*W+x]++; }
  const C=' .o+=*BOX@%&#/^'; const rows=[]; for(let r=0;r<H;r++){ let s=''; for(let c=0;c<W;c++) s+=r===4&&c===8?'S':r===y&&c===x?'E':C[Math.min(g[r*W+c],14)]; rows.push('|'+s+'|'); }
  const t=`[${title}]`, l=Math.floor((W-t.length)/2); return ['+'+'-'.repeat(l)+t+'-'.repeat(W-l-t.length)+'+',...rows,'+----[SHA256]-----+'].join('\n'); }
const ip2n=ip=>ip.split('.').reduce((a,b)=>a*256+(+b),0);
const inCidr=(ip,c)=>{ const [n,b]=c.split('/'), bits=b==null?32:+b; if(!bits) return true; return Math.floor(ip2n(ip)/2**(32-bits))===Math.floor(ip2n(n)/2**(32-bits)); };
const isIp=s=>/^\d+\.\d+\.\d+\.\d+$/.test(s);
const WEB={'ifconfig.me':'34.160.111.145','ipinfo.io':'34.117.59.81','ipconfig.io':'104.21.3.14','ifconfig.io':'104.21.3.14','icanhazip.com':'104.16.184.241','example.com':'93.184.215.14'};
const NAT_AULA='83.45.120.17', AWS_IP='54.234.203.133', SERVER='192.168.8.105';

/* ── sshd ── */
const SSHD_DEF={port:'22',permitrootlogin:'prohibit-password',maxauthtries:'6',logingracetime:'120',pubkeyauthentication:'yes',passwordauthentication:'yes',kbdinteractiveauthentication:'yes',usepam:'no',allowtcpforwarding:'yes',gatewayports:'no',x11forwarding:'no',permittunnel:'no',allowagentforwarding:'yes',authenticationmethods:'any',strictmodes:'yes'};
const SSHD_OK=new Set([...Object.keys(SSHD_DEF),'challengeresponseauthentication','listenaddress','authorizedkeysfile','printmotd','acceptenv','subsystem','allowusers','denyusers','allowgroups','denygroups','include','permitemptypasswords','clientaliveinterval','clientalivecountmax','maxsessions','banner','hostkey','usedns','syslogfacility','loglevel','x11displayoffset','x11uselocalhost','printlastlog','tcpkeepalive','compression','maxstartups','kexalgorithms','ciphers','macs','hostkeyalgorithms','pubkeyacceptedalgorithms']);
const SSHD_BOOL=new Set(['pubkeyauthentication','passwordauthentication','kbdinteractiveauthentication','usepam','x11forwarding','strictmodes','allowagentforwarding','permitemptypasswords','printmotd','usedns','printlastlog','tcpkeepalive']);
const SSHD_VAL={permitrootlogin:['yes','no','prohibit-password','without-password','forced-commands-only'],gatewayports:['yes','no','clientspecified'],allowtcpforwarding:['yes','no','local','remote','all'],permittunnel:['yes','no','point-to-point','ethernet']};
const UBUNTU_SSHD=`# This is the sshd server system-wide configuration file.  See
# sshd_config(5) for more information.

Include /etc/ssh/sshd_config.d/*.conf

#Port 22
#ListenAddress 0.0.0.0

# Authentication:

#LoginGraceTime 2m
#PermitRootLogin prohibit-password
#MaxAuthTries 6

#PubkeyAuthentication yes
#AuthorizedKeysFile	.ssh/authorized_keys .ssh/authorized_keys2

# To disable tunneled clear text passwords, change to no here!
#PasswordAuthentication yes

# Change to yes to enable challenge-response passwords (beware issues with
# some PAM modules and threads)
KbdInteractiveAuthentication no

UsePAM yes

#AllowAgentForwarding yes
#AllowTcpForwarding yes
#GatewayPorts no
X11Forwarding yes
#PermitTunnel no

PrintMotd no
AcceptEnv LANG LC_*
Subsystem	sftp	/usr/lib/openssh/sftp-server
`;
const PAM_SSHD=`# PAM configuration for the Secure Shell service

# Standard Un*x authentication.
@include common-auth

# Disallow non-root logins when /etc/nologin exists.
account    required     pam_nologin.so

# Standard Un*x authorization.
@include common-account

# Standard Un*x session setup and teardown.
@include common-session
`;

/* ── tokenizador ── */
// texto pegado en la terminal → órdenes, como bash: salta líneas vacías y comentarios; une los here-doc (<< EOF … EOF)
function splitScript(t){ const out=[]; let h=null;
  for(const l of t.replace(/\r/g,'').split('\n')){
    if(h){ if(l.trim()===h.tag){ out.push(h); h=null; } else h.body+=l+'\n'; continue; }
    const v=l.trim(); if(!v||v.startsWith('#')) continue;
    const m=v.match(/<<-?\s*['"]?(\w+)['"]?/); if(m) h={line:v,tag:m[1],body:''}; else out.push({line:v}); }
  if(h) out.push(h); return out; }
// lo que copia el botón Copiar (igual que en la página): sin salidas │ ni comentarios al final de línea
const copyText=raw=>raw.split('\n').filter(l=>!/^│/.test(l)).map(l=>l.replace(/\s{2,}#\s.*$/,'')).join('\n').trim();
function tokenize(line){ const T=[]; let i=0, cur=null; const push=()=>{ if(cur){ T.push(cur); cur=null; } };
  while(i<line.length){ const ch=line[i];
    if(ch==='"'||ch==="'"){ const e=line.indexOf(ch,i+1), s=e<0?line.slice(i+1):line.slice(i+1,e); cur=cur||{v:'',q:''}; cur.v+=s; cur.q+=ch; i=e<0?line.length:e+1; continue; }
    if(/\s/.test(ch)){ push(); i++; continue; }
    const op=['&&','||','2>&1','2>','>>','<<','|',';','>','&'].find(o=>line.startsWith(o,i)&&!(o==='2>'&&cur));
    if(op){ push(); T.push({op}); i+=op.length; continue; }
    cur=cur||{v:'',q:''}; cur.v+=ch; i++; }
  push(); return T; }
// [{prev:'&&'|'||'|';', pipe:[{argv:[tok], out:{path,append}|null, here:bool}]}]
function parse(line){ const T=tokenize(line), groups=[]; let g={prev:';',pipe:[]}, c={argv:[],out:null,here:false};
  const endCmd=()=>{ g.pipe.push(c); c={argv:[],out:null,here:false}; };
  for(let i=0;i<T.length;i++){ const t=T[i];
    if(!t.op){ c.argv.push(t); continue; }
    if(t.op==='>'||t.op==='>>'){ const n=T[++i]; if(n&&!n.op) c.out={path:n,append:t.op==='>>'}; continue; }
    if(t.op==='2>'){ i++; continue; } if(t.op==='2>&1') continue;
    if(t.op==='<<'){ const n=T[++i]; c.here=n&&n.q?'q':true; continue; }
    if(t.op==='|'){ endCmd(); continue; }
    endCmd(); groups.push(g); g={prev:t.op==='&'?';':t.op,pipe:[]}; }
  endCmd(); groups.push(g);
  return groups.map(g=>({...g,pipe:g.pipe.filter(c=>c.argv.length)})).filter(g=>g.pipe.length); }
const raw=t=>t.q?(t.q[0]==='"'?`"${t.v}"`:`'${t.v}'`):t.v;
const SHAPE=a=>{ const x=a[0]==='sudo'?a.slice(1):a; return (x[0]||'')+(x[1]&&/^-/.test(x[1])?' '+x[1].slice(0,2):''); };

/* ════════════════ mundo ════════════════ */
function Env(){
const E={M:{},keys:{},stack:[],out:[],hist:[],logins:[],procs:[],tuns:[],pid:2400,edit:null,answers:null,asker:null,cap:null,clearReq:false,otp:[],traffic:[],seen:[],flags:{}};
const out=(s,c)=>{ if(E.cap&&(c!=='e'||E.capAll)){ E.cap.push(s); return; } E.out.push({s,c}); };
const say=(s,c)=>{ if(s!=null) out(String(s).endsWith('\n')?s:s+'\n',c); };
async function ask(text,hidden){ E.out.push({s:text,c:''});
  let v; if(E.answers){ v=E.answers.length?E.answers.shift():null; if(v==='@code'){ const o=E.otp.find(o=>!o.used); v=o?o.code:''; } } else if(E.asker){ v=await E.asker(text,hidden); } else v=null;
  if(v==null){ E.out.push({s:'^C\n',c:''}); throw new Fail(''); }
  if(E.answers) E.out.push({s:(hidden?'':v)+'\n',c:''}); return v; }

function machine(name,o){ const M={name,host:o.host,ips:o.ips,pub:o.pub||null,inet:o.inet!==false,iface:o.iface||'eth0',gw:o.gw||null,os:o.os||'Ubuntu 22.04.5 LTS',
  users:o.users,f:{},d:new Set(['/']),mode:{},pkgs:new Set(o.pkgs||[]),svc:o.svc||[],sysctl:{'net.ipv4.ip_forward':'0'},links:{},routes:[],nat:[],fwd:[],wg:{},enabled:new Set(),ctr:{},images:new Set(),wgLog:{},udpFwd:o.udpFwd||null,pubDirect:!!o.pubDirect,mounts:{},sshdUp:o.sshd!==false,eff:null,agent:null,hostTok:'H'+rnd(23)};
  E.keys[M.hostTok]={type:'ed25519',comment:'root@'+M.host,pass:''};
  for(const u in M.users) mkdirp(M,M.users[u].home);
  ['/etc/ssh/sshd_config.d','/tmp','/var/log','/etc/pam.d'].forEach(d=>mkdirp(M,d));
  if(o.sshd!==false){ M.f['/etc/ssh/sshd_config']=UBUNTU_SSHD; M.f['/etc/pam.d/sshd']=PAM_SSHD; M.f['/etc/ssh/ssh_host_ed25519_key.pub']=`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${M.hostTok} root@${M.host}\n`; M.eff=sshdParse(M).eff; }
  M.routes=[{net:'0.0.0.0/0',via:M.gw||M.ips[0].replace(/\.\d+$/,'.1'),dev:M.iface,def:true},...M.ips.map((ip,i)=>({net:cidrNet(ip+'/'+pfx(ip)),dev:i?'eth'+i:M.iface,src:ip}))];
  wr(M,'/etc/sysctl.conf',SYSCTL_CONF); mkdirp(M,'/etc/sysctl.d');
  E.M[name]=M; return M; }
function mkdirp(M,p){ while(p!=='/'&&!M.d.has(p)){ M.d.add(p); p=dirname(p); } }
function owner(M,p){ for(const u in M.users){ const h=M.users[u].home; if(u!=='root'&&(p===h||p.startsWith(h+'/'))) return u; } return 'root'; }
function wr(M,p,c,mode){ mkdirp(M,dirname(p)); M.f[p]=c; if(mode!=null) M.mode[p]=mode; else if(M.mode[p]==null) M.mode[p]=0o644; }
const isDir=(M,p)=>M.d.has(p), isFile=(M,p)=>p in M.f;
function kids(M,dir){ const s=new Set(), pre=dir==='/'?'/':dir+'/'; for(const f of [...Object.keys(M.f),...M.d]) if(f.startsWith(pre)&&f!==dir){ const r=f.slice(pre.length).split('/')[0]; if(r) s.add(r); } return [...s].sort(); }
function rmPath(M,p){ delete M.f[p]; delete M.mode[p]; if(isDir(M,p)){ for(const f of Object.keys(M.f)) if(f.startsWith(p+'/')) delete M.f[f]; for(const d of [...M.d]) if(d===p||d.startsWith(p+'/')) M.d.delete(d); } }
const modeOf=(M,p)=>M.mode[p]!=null?M.mode[p]:isDir(M,p)?0o755:0o644;

function sshdParse(M){ const c={}, lists={allowusers:[],denyusers:[]}, errs=[];
  const proc=path=>{ const txt=M.f[path]; if(txt==null) return; txt.split('\n').forEach((r,i)=>{ const l=r.replace(/#.*/,'').trim(); if(!l) return;
    const m=l.match(/^(\S+?)(?:\s*=\s*|\s+)(.*)$/); if(!m){ errs.push(`${path} line ${i+1}: no argument after keyword "${l}"`); return; }
    let k=m[1].toLowerCase(); let v=m[2].trim();
    // como sshd: yes/no y los valores de lista no distinguen mayúsculas (GatewayPorts Yes es válido)
    if(SSHD_BOOL.has(k)||SSHD_VAL[k]||k==='challengeresponseauthentication') v=v.toLowerCase();
    if(k==='include'){ const dir=dirname(v), re=globRe(basename(v)); kids(M,dir).filter(n=>re.test(n)).forEach(n=>proc(dir+'/'+n)); return; }
    if(k==='match'){ errs.push(`${path} line ${i+1}: Match no se simula en el laboratorio`); return; }
    if(!SSHD_OK.has(k)){ errs.push(`${path}: line ${i+1}: Bad configuration option: ${m[1]}`); return; }
    if(k==='challengeresponseauthentication') k='kbdinteractiveauthentication';
    if(SSHD_BOOL.has(k)&&!/^(yes|no)$/.test(v)){ errs.push(`${path} line ${i+1}: unsupported option "${v}".`); return; }
    if(SSHD_VAL[k]&&!SSHD_VAL[k].includes(v)){ errs.push(`${path} line ${i+1}: unsupported option "${v}".`); return; }
    if(k==='port'&&!/^\d+$/.test(v)){ errs.push(`${path} line ${i+1}: Badly formatted port number.`); return; }
    if(k in lists){ lists[k].push(...v.split(/\s+/)); return; }
    if(!(k in c)) c[k]=v; }); };
  proc('/etc/ssh/sshd_config');
  if(errs.length) return {errs};
  const eff={...SSHD_DEF,...c,...lists}; eff.port=+eff.port; if(eff.permitrootlogin==='without-password') eff.permitrootlogin='prohibit-password'; return {eff}; }
function pamStack(M){ return (M.f['/etc/pam.d/sshd']||'').split('\n').map(l=>l.replace(/#.*/,'').trim()).filter(Boolean)
  .map(l=>/pam_google_authenticator\.so/.test(l)&&/^auth\s/.test(l)?{ga:true,nullok:/\bnullok\b/.test(l)}:/^@include\s+common-auth/.test(l)?{pw:true}:null).filter(Boolean); }

/* ── red ── */
function byIp(ip){ return Object.values(E.M).find(m=>m.ips.includes(ip)||(m.wg&&wgOwns(m,ip))||(m.pub===ip&&ip!==NAT_AULA&&!m.ctrOf)); }
function resolveName(M,h){ if(h==='localhost'||h==='127.0.0.1') return {T:M,ip:'127.0.0.1'};
  if(E.dns&&E.dns[h]) return {T:byIp(E.dns[h])||null,ip:E.dns[h]};
  if(isIp(h)){ const w=Object.keys(WEB).find(k=>WEB[k]===h); return w?{T:null,ip:h,web:w}:{T:byIp(h)||null,ip:h}; }
  const N={bastion:'192.168.8.110',interno:'10.10.0.20',servidor:SERVER}; if(N[h]) return {T:byIp(N[h]),ip:N[h]};
  if(WEB[h]) return {T:null,ip:WEB[h],web:h}; return null; }
const sameNet=(a,b)=>{ const k=ip=>ip.startsWith('172.31.')?'172.31':ip.replace(/\.\d+$/,''); return k(a)===k(b); };
function reach(M,T,ip){ if(T===M) return true; if(T.pub===ip) return M.inet; return M.ips.some(x=>sameNet(x,ip)); }
function listeners(T){ const L=[]; if(T.sshdUp&&T.eff) L.push({port:T.eff.port,bind:'0.0.0.0',name:'sshd'});
  T.svc.forEach(s=>L.push(s)); E.tuns.forEach(t=>{ if(t.on===T&&t.up!==false) L.push({port:t.port,bind:t.bind,name:'ssh',tun:t}); }); return L; }
// Abre una conexión TCP desde M. Devuelve {ok,T,svc,tun} o {err}
function connect(M,host,port,d=0){ if(d>6) return {err:'timeout'};
  const r=resolveName(M,host); if(!r) return {err:'resolve'};
  if(M.name==='pc'&&E.shuttle&&r.ip!=='127.0.0.1'&&shuttles(r.ip)) return connect(E.shuttle.via,r.ip,port,d+1);
  if(r.web){ if(!egress(M,r.ip)) return {err:'timeout'}; return {ok:true,web:r.web,from:M}; }
  let T=r.T; const w=r.ip==='127.0.0.1'?null:wgEntry(M,r.ip); if(w){ if(!w.ok) return {err:'timeout'}; T=w.T; } else if(!T||!reach(M,T,r.ip)) return {err:'timeout'};
  const l=listeners(T).find(l=>l.port===port&&(l.bind==='0.0.0.0'||l.bind===r.ip||(T===M&&l.bind==='127.0.0.1'&&r.ip==='127.0.0.1')));
  if(!l) return {err:'refused'};
  const t=l.tun; if(!t) return {ok:true,T,svc:l};
  if(t.type==='D') return {ok:true,T,socks:t};
  const from=t.type==='L'?t.srv:t.cli; if(t.type==='L'&&t.srv.eff.allowtcpforwarding==='no') return {err:'prohibited'};
  return connect(from,t.dHost,t.dPort,d+1); }
function shuttles(ip){ const s=E.shuttle; return s&&s.nets.some(n=>inCidr(ip,n))&&!s.excl.some(n=>inCidr(ip,n)); }
// IP pública con la que M sale a Internet (o null si no sale)
function egress(M,dst){ if(M.name==='pc'&&shuttles(dst)) return egress(E.shuttle.via,dst);
  const w=wgEntry(M,dst); if(w){ if(!w.ok) return null; E.traffic.push({m:M.name,dst,port:80}); return w.pub||null; }
  const rt=route(M,dst); if(rt&&rt.dev==='tun0'){ const v=vpnOk(); if(!v.ok) return null; return egress(E.M.aws,dst); }
  if(!M.inet) return null; E.traffic.push({m:M.name,dst,port:80}); return M.pub; }
function route(M,ip){ let best=null; for(const r of M.routes){ if(inCidr(ip,r.net)&&(!best||+(r.net.split('/')[1]||32)>+(best.net.split('/')[1]||32))) best=r; } return best; }
function vpnOk(){ const P=E.M.pc, A=E.M.aws, a=P.links.tun0, b=A.links.tun0;
  if(!a||!b) return {ok:false,why:'no existe tun0 en los dos extremos'};
  if(!a.addr||!b.addr) return {ok:false,why:'falta la IP de tun0 en algún extremo'}; if(!a.up||!b.up) return {ok:false,why:'tun0 no está levantada (ip link set tun0 up) en algún extremo'};
  if(A.sysctl['net.ipv4.ip_forward']!=='1') return {ok:false,why:'el servidor no reenvía paquetes (ip_forward=0)'};
  if(!A.nat.some(n=>n.out===A.iface&&inCidr(a.addr.split('/')[0],n.src||'0.0.0.0/0'))) return {ok:false,why:'falta el MASQUERADE con la interfaz de salida correcta del servidor'};
  return {ok:true}; }

/* ── sesiones ── */
const cur=()=>E.stack[E.stack.length-1];
function sess(M,user,o={}){ const U=M.users[user]; return {M,user,home:U.home,cwd:U.home,x11:false,agent:null,sudo:false,docker:!!U.docker,...o}; }
function prompt(){ const s=cur(); if(s.sftp) return {sftp:true}; const h=s.home, p=s.cwd===h?'~':s.cwd.startsWith(h+'/')?'~'+s.cwd.slice(h.length):s.cwd; return {user:s.user,host:s.M.host,path:p,root:s.user==='root',remote:E.stack.length>1}; }
function loc(s,p){ const a=norm(s.cwd,p); const mps=Object.keys(s.M.mounts).sort((x,y)=>y.length-x.length);
  for(const mp of mps) if(a===mp||a.startsWith(mp+'/')){ const mt=s.M.mounts[mp]; return {M:mt.M,p:norm('/',mt.rp+a.slice(mp.length)),u:mt.user,mounted:true}; }
  return {M:s.M,p:a,u:s.user}; }
// un directorio 700 de otro usuario (p. ej. /etc/wireguard de root) impide llegar a lo que hay dentro
function dirOk(L){ for(let d=dirname(L.p);d!=='/';d=dirname(d)){ const m=L.M.mode[d]; if(m!=null&&owner(L.M,d)!==L.u&&!(m&0o005)) return false; } return true; }
function canW(L){ if(L.u==='root') return true; const h=L.M.users[L.u]&&L.M.users[L.u].home; return L.p.startsWith('/tmp/')||(h&&(L.p===h||L.p.startsWith(h+'/'))); }
function canR(L){ if(L.u==='root') return true; if(L.p.startsWith('/root')||/ssh_host_.*_key$/.test(L.p)||L.p==='/etc/shadow') return false; if(!dirOk(L)) return false; const o=owner(L.M,L.p); return o===L.u||(modeOf(L.M,L.p)&0o004); }
function readF(L,name){ if(L.p.startsWith('/proc/sys/')) return (L.M.sysctl[L.p.slice(10).replace(/\//g,'.')]??'0')+'\n'; if(isDir(L.M,L.p)) die(`${name}: ${L.p}: Is a directory`); if(!isFile(L.M,L.p)) die(`${name}: No such file or directory`); if(!canR(L)) die(`${name}: Permission denied`); return L.M.f[L.p]; }
function writeF(L,c,append,name){ if(L.p.startsWith('/proc/sys/')){ if(L.u!=='root') die(`${name}: Permission denied`); L.M.sysctl[L.p.slice(10).replace(/\//g,'.')]=c.trim(); return; } if(isDir(L.M,L.p)) die(`${name}: Is a directory`); if(!isDir(L.M,dirname(L.p))) die(`${name}: No such file or directory`); if(!canW(L)) die(`${name}: Permission denied`);
  if(!dirOk(L)) die(`${name}: Permission denied`); const neu=!isFile(L.M,L.p); wr(L.M,L.p,(append&&!neu?L.M.f[L.p]:'')+c,neu?0o666&~(E.umask??0o022):null); }

/* ── claves ── */
function newKey(type,comment,pass,bits){ const tok='K'+rnd(23); E.keys[tok]={type,comment,pass:pass||'',bits:bits||(type==='rsa'?3072:256)}; return tok; }
const PRE={ed25519:'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI',rsa:'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQ',ecdsa:'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAI'};
const pubLine=tok=>`${PRE[E.keys[tok].type]}${tok} ${E.keys[tok].comment}`;
const privText=(tok,pem)=>pem?`-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA${tok}\n-----END RSA PRIVATE KEY-----\n`:`-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA${tok}\n-----END OPENSSH PRIVATE KEY-----\n`;
const tokIn=t=>t?Object.keys(E.keys).find(k=>t.includes(k)):null;
const toksIn=t=>t?Object.keys(E.keys).filter(k=>t.includes(k)):[];
function mkKey(M,path,type,comment,pass,bits,pem){ const tok=newKey(type,comment,pass,bits); wr(M,path,privText(tok,pem),0o600); if(!pem) wr(M,path+'.pub',pubLine(tok)+'\n',0o644); return tok; }

/* ── ~/.ssh/config ── */
function sshCfg(s,host){ const txt=s.M.f[s.home+'/.ssh/config']||''; const o={}; let on=false;
  for(const r of txt.split('\n')){ const l=r.replace(/#.*/,'').trim(); if(!l) continue; const m=l.match(/^(\S+?)(?:\s*=\s*|\s+)(.*)$/); if(!m) continue; const k=m[1].toLowerCase(), v=m[2].trim();
    if(k==='host'){ on=v.split(/\s+/).some(p=>globRe(p).test(host)); continue; }
    if(on&&!(k in o)) o[k]=v; }
  return o; }
const tilde=(s,p)=>p&&(p==='~'||p.startsWith('~/'))?s.home+p.slice(1):p;

/* ── conexión y autenticación ── */
// opt: {user,host,port,ids,jump,A,X,o:{}}. Devuelve {T,user,label,s0} (s0 = sesión de la que salen las credenciales)
async function sshConnect(s,opt,quietBanner){
  const c=sshCfg(s,opt.host); const host=c.hostname||opt.host;
  let user=opt.user||c.user||s.user; const port=+(opt.port||c.port||22);
  const ids=[...opt.ids,...(c.identityfile?[c.identityfile]:[])].map(p=>tilde(s,p));
  const jump=opt.jump||(c.proxyjump&&c.proxyjump!=='none'?c.proxyjump:null);
  let from=s.M;
  if(jump){ const jm=jump.match(/^(?:([^@]+)@)?([^:]+)(?::(\d+))?$/); if(!jm) die(`ssh: Could not resolve hostname ${jump}: Name or service not known`); const J=await sshConnect(s,{user:jm[1],host:jm[2],port:jm[3],ids:[],o:{}},true); from=J.T; }
  const r=resolveName(from,host); if(!r) die(`ssh: Could not resolve hostname ${host}: Name or service not known`);
  const w=r.web||r.ip==='127.0.0.1'?null:wgEntry(from,r.ip);
  if(r.web||(w?!w.ok:(!r.T||!reach(from,r.T,r.ip)))) die(`ssh: connect to host ${host} port ${port}: Connection timed out`);
  const T=w?w.T:r.T; const L=listeners(T).find(l=>l.port===port&&l.name==='sshd');
  if(!L){ const tl=listeners(T).find(l=>l.port===port&&l.tun); if(!tl||(tl.bind==='127.0.0.1'&&T!==from)) die(`ssh: connect to host ${host} port ${port}: Connection refused`); }
  // known_hosts
  const kname=port===22?host:`[${host}]:${port}`, khp=s.home+'/.ssh/known_hosts', kh=s.M.f[khp]||'';
  const lines=kh.split('\n'); const idx=lines.findIndex(l=>l.split(/\s+/)[0].split(',').includes(kname)); const sh=(opt.o.stricthostkeychecking||c.stricthostkeychecking||'ask').toLowerCase();
  if(idx>=0&&!lines[idx].includes(T.hostTok)){
    say(`@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!
Someone could be eavesdropping on you right now (man-in-the-middle attack)!
It is also possible that a host key has just been changed.
The fingerprint for the ED25519 key sent by the remote host is
${fp(T.hostTok)}.
Please contact your system administrator.
Add correct host key in ${khp} to get rid of this message.
Offending ED25519 key in ${khp}:${idx+1}
  remove with:
  ssh-keygen -f "${khp}" -R "${kname}"
Host key for ${kname} has changed and you have requested strict checking.`,'e'); die('Host key verification failed.'); }
  if(idx<0){
    if(sh==='yes') die(`No ED25519 host key is known for ${kname} and you have requested strict checking.\nHost key verification failed.`);
    if(sh==='ask'){ say(`The authenticity of host '${kname} (${r.ip})' can't be established.\nED25519 key fingerprint is ${fp(T.hostTok)}.\nThis key is not known by any other names.`);
      let a=await ask('Are you sure you want to continue connecting (yes/no/[fingerprint])? ');
      while(!/^(yes|no)$/i.test(a.trim())&&a.trim()!==fp(T.hostTok)) a=await ask("Please type 'yes', 'no' or the fingerprint: ");
      if(/^no$/i.test(a.trim())) die('Host key verification failed.'); }
    if(!isDir(s.M,s.home+'/.ssh')) wr(s.M,s.home+'/.ssh/.keep','',0o600), delete s.M.f[s.home+'/.ssh/.keep'];
    wr(s.M,khp,kh+(kh&&!kh.endsWith('\n')?'\n':'')+`${kname} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${T.hostTok}\n`,0o644);
    say(`Warning: Permanently added '${kname}' (ED25519) to the list of known hosts.`); }
  if(!T.sshdUp) die(`ssh: connect to host ${host} port ${port}: Connection refused`);
  const label=`${user}@${host}`, meth=await auth(s,T,user,r.ip,ids,opt);
  E.logins.push({from:s.M.name,fromUser:s.user,to:T.name,user,host:opt.host,port,meth,jump:!!jump,X:!!opt.X,A:!!opt.A,t:E.hist.length});
  return {T,user,label,ip:r.ip}; }

async function auth(s,T,user,ip,ids,opt){ const c=T.eff, U=T.users[user], who=`${user}@${ip===SERVER||isIp(opt.host)?opt.host:ip}`, lbl=`${user}@${isIp(opt.host)?opt.host:ip}`;
  const allowed=!!U&&!c.denyusers.includes(user)&&(!c.allowusers.length||c.allowusers.includes(user));
  const rootMode=user==='root'?c.permitrootlogin:'yes';
  const kiOK=c.kbdinteractiveauthentication==='yes'&&c.usepam==='yes', pwOK=c.passwordauthentication==='yes';
  const pubOK=c.pubkeyauthentication==='yes'&&(opt.o.pubkeyauthentication||'yes')!=='no';
  const list=['publickey',...(pwOK?['password']:[]),...(kiOK?['keyboard-interactive']:[])];
  const denied=()=>die(`${lbl}: Permission denied (${c.authenticationmethods!=='any'?c.authenticationmethods.split(',')[0]:list.join(',')}).`);
  const done=[];
  const ak=U?(T.f[U.home+'/.ssh/authorized_keys']||''):'', akLines=ak.split('\n');
  const agent=s.agent||(s.M.agent&&s.agentOn?s.M.agent:null);
  if(pubOK){
    const cand=[]; ids.forEach(p=>cand.push({p})); (agent?agent.keys:[]).forEach(k=>cand.push({tok:k.tok,agent:true}));
    ['id_rsa','id_ecdsa','id_ed25519'].forEach(n=>cand.push({p:s.home+'/.ssh/'+n,def:true}));
    for(const k of cand){ let tok=k.tok;
      if(k.p){ if(!isFile(s.M,k.p)){ if(!k.def) say(`Warning: Identity file ${k.p} not accessible: No such file or directory.`); continue; }
        if(modeOf(s.M,k.p)&0o077){ say(`@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
Permissions 0${modeOf(s.M,k.p).toString(8)} for '${k.p}' are too open.
It is required that your private key files are NOT accessible by others.
This private key will be ignored.
Load key "${k.p}": bad permissions`,'e'); continue; }
        tok=tokIn(s.M.f[k.p]); }
      if(!tok) continue;
      const line=akLines.find(l=>l.includes(tok)); if(!line||!allowed||rootMode==='no') continue;
      if(k.p&&E.keys[tok].pass&&!(agent&&agent.keys.some(a=>a.tok===tok))){ let ok=false;
        for(let i=0;i<3&&!ok;i++){ const v=await ask(`Enter passphrase for key '${k.p}': `,true); if(v==='') break; ok=v===E.keys[tok].pass; }
        if(!ok) continue; E.flags.passAsked=true; }
      if(/command="/.test(line)){ say((line.match(/command="echo '([^']*)'/)||[])[1]||'Please login as the user "ubuntu" rather than the user "root".'); say(''); die(`Connection to ${opt.host} closed.`); }
      done.push(agent&&agent.keys.some(a=>a.tok===tok)?'publickey(agente)':'publickey'); break; }
  }
  const ki=async()=>{ const st=pamStack(T); if(!st.length) return false;
    for(let tries=0;tries<3;tries++){ let ok=true;
      for(const p of st){ if(p.ga){ const has=U&&isFile(T,U.home+'/.google_authenticator'); if(!has){ if(p.nullok) continue; ok=false; break; }
          const v=await ask(`(${lbl}) Verification code: `,true); const i=E.otp.findIndex(o=>o.code===v.trim()&&o.m===T.name&&o.user===user&&!o.used); if(i<0) ok=false; else E.otp[i].used=true; E.flags.code=true; }
        if(p.pw){ const v=await ask(`(${lbl}) Password: `,true); if(!(allowed&&rootMode==='yes'&&U.pass&&v===U.pass)) ok=false; } }
      if(ok) return true; say('Permission denied, please try again.'); }
    return false; };
  const pw=async()=>{ const n=Math.min(3,+c.maxauthtries||6); for(let i=0;i<n;i++){ const v=await ask(`${lbl}'s password: `,true); if(allowed&&rootMode==='yes'&&U.pass&&v===U.pass) return true; if(i<n-1) say('Permission denied, please try again.'); } return false; };
  if(c.authenticationmethods!=='any'){ const need=c.authenticationmethods.split(',');
    for(const m of need){ if(m==='publickey'){ if(!done.some(d=>d.startsWith('publickey'))) denied(); continue; }
      if(m==='keyboard-interactive'){ if(!kiOK||!await ki()) denied(); done.push('keyboard-interactive'); continue; }
      if(m==='password'){ if(!pwOK||!await pw()) denied(); done.push('password'); } }
    return done; }
  if(done.length) return done;
  if(kiOK&&pamStack(T).length){ if(await ki()) return ['keyboard-interactive']; denied(); }
  if(pwOK){ E.flags.pwAsked=true; if(await pw()) return ['password']; }
  denied(); }

function banner(T){ say(`Welcome to ${T.os} (GNU/Linux ${T.name.startsWith('aws')?'6.8.0-1021-aws':'5.15.0-133-generic'} x86_64)\n\n * Documentation:  https://help.ubuntu.com\n\nLast login: Thu Nov 19 09:12:44 2026 from ${E.M.pc.ips[0]}`); }

/* ── argumentos de ssh ── */
function sshArgs(a,prog){ const o={ids:[],L:[],R:[],D:[],o:{},w:null,N:false,f:false,X:false,A:false,jump:null,port:null,user:null,rest:[],r:false,v:false};
  const need=new Set(['-p','-P','-i','-L','-R','-D','-J','-l','-o','-w','-F','-b','-c','-e','-E','-m','-O','-Q','-S','-W']);
  for(let i=0;i<a.length;i++){ const x=a[i];
    // ssh real: tras el destino vuelve a leer opciones (ssh host -fN -L …); lo primero que no es opción empieza la orden remota
    if(prog==='ssh'&&(o.rest.length>1||(o.rest.length===1&&(o.cmd||!/^-./.test(x)||x==='--')))){ if(x==='--'&&!o.cmd){ o.cmd=true; continue; } o.cmd=true; o.rest.push(x); continue; }
    if(/^-[a-zA-Z]/.test(x)&&!o.dest){ let fl=x, v=null;
      if(x.length>2&&need.has(x.slice(0,2))&&!(x[1]==='p'&&/\D/.test(x.slice(2)))){ fl=x.slice(0,2); v=x.slice(2); } // valor pegado: -p2222, -L8080:…, -oX=y ("-pr" de scp no es un puerto)
      const setv=(fl,v)=>({'-p':()=>o.port=v,'-P':()=>o.port=v,'-i':()=>o.ids.push(v),'-L':()=>o.L.push(v),'-R':()=>o.R.push(v),'-D':()=>o.D.push(v),'-J':()=>o.jump=v,'-l':()=>o.user=v,'-w':()=>o.w=v,'-o':()=>{ const m=v.match(/^(\w+)\s*[= ]\s*(.*)$/); if(m) o.o[m[1].toLowerCase()]=m[2]; }}[fl]||(()=>{}))();
      if(need.has(fl)){ if(v==null) v=a[++i]; if(v==null) die(`${prog}: option requires an argument -- ${fl.slice(1)}`); setv(fl,v); continue; }
      // como getopt: en un grupo (-fNL 8080:…, -fND 1080) la opción con valor se lleva el resto o el siguiente argumento
      const cs=fl.slice(1);
      for(let j=0;j<cs.length;j++){ const ch=cs[j];
        if(need.has('-'+ch)&&!(ch==='p'&&prog!=='ssh')){ let w=cs.slice(j+1)||a[++i]; if(w==null) die(`${prog}: option requires an argument -- ${ch}`); setv('-'+ch,w); break; }
        if(ch==='N') o.N=true; else if(ch==='f') o.f=true; else if(ch==='X'||ch==='Y') o.X=true; else if(ch==='A') o.A=true; else if(ch==='r') o.r=true; else if(ch==='v') o.v=true; else if('azCTtq4p'.includes(ch)) ; else die(`${prog}: illegal option -- ${ch}`); }
      continue; }
    o.rest.push(x); }
  return o; }
function splitDest(d){ const m=d.match(/^(?:([^@]+)@)?(.+)$/); return {user:m[1]||null,host:m[2]}; }
function fwdSpec(v,n,kind){ const p=v.split(':'), f=p.length===n+1?{bind:p[0]==='*'?'0.0.0.0':p[0]==='localhost'?'127.0.0.1':p[0],port:+p[1],dHost:p[2],dPort:+p[3]}:p.length===n?{bind:null,port:+p[0],dHost:p[1],dPort:+p[2]}:null;
  if(!f||!(f.port>0)||!(f.dPort>0)) die(`Bad ${kind||'local'} forwarding specification '${v}'`+(FLAGS.test(v)?`\n(Simulador) -${kind==='remote'?'R':'L'} se queda con lo que lleva pegado ("${v}") como especificación. Junta delante las opciones sin valor (-${v}${kind==='remote'?'R':'L'} 8081:…) o sepáralas (-${v.split('').join(' -')} -${kind==='remote'?'R':'L'} 8081:…).`:'')); return f; }
const FLAGS=/^[fNTqCvAXYgnkKstxy46]+$/; // opciones de ssh que no llevan valor

/* ════════════════ comandos ════════════════ */
const C={};
async function runLine(s,line,stdin){ // ejecuta una línea en la sesión s; devuelve código de salida
  line=line.replace(/eval\s+["']?\$\(\s*ssh-agent(?:\s+-s)?\s*\)["']?/g,'ssh-agent --eval').replace(/eval\s+`ssh-agent(?:\s+-s)?`/g,'ssh-agent --eval');
  if(line.includes('$(')) line=await subst(s,line,false);
  let code=0; const pipe0=E.pipe;
  for(const g of parse(line)){ if(g.prev==='&&'&&code!==0) continue; if(g.prev==='||'&&code===0) continue;
    let input=stdin; code=0; E.pipe=g.pipe.map(c=>c.argv.map(t=>t.v).join(' ')); E.pipeBase=E.pid; E.pid+=g.pipe.length;
    for(let i=0;i<g.pipe.length;i++){ const c=g.pipe[i], last=i===g.pipe.length-1, buf=(!last||c.out)?[]:null;
      const prev=E.cap; if(buf) E.cap=buf;
      try{ code=await runCmd(s,c.argv,c.here?(c.here===true&&stdin&&stdin.includes('$(')?await subst(s,stdin,true):stdin):input); }
      finally{ E.cap=prev; }
      input=buf?buf.join(''):'';
      if(c.out){ try{ const p=expand(s,c.out.path)[0]; if(p!=='/dev/null') writeF(loc(s,p),input,c.out.append,`bash: ${p}`); }catch(e){ if(!(e instanceof Fail)) throw e; say(e.message,'e'); code=1; } input=''; } }
  }
  E.pipe=pipe0; E.rc=code; return code; }
function expand(s,t){ if(t.q&&t.q.includes("'")&&!t.q.includes('"')) return [t.v];
  let v=t.v.replace(/\$\?/g,()=>String(E.rc||0)).replace(/\$\{?(HOME|USER|DISPLAY|SSH_AUTH_SOCK|SSH_AGENT_PID|PWD)\}?/g,(_,k)=>({HOME:s.home,USER:s.user,DISPLAY:s.x11?'localhost:10.0':'',SSH_AUTH_SOCK:(s.agentOn||s.agent)?'/tmp/ssh-XXXXk2Lp/agent.2431':'',SSH_AGENT_PID:s.agentOn?'2431':'',PWD:s.cwd})[k])
    .replace(/%USERPROFILE%/gi,s.home);
  if(!t.q&&(v==='~'||v.startsWith('~/'))) v=s.home+v.slice(1);
  return [v]; }
// $(orden): se ejecuta en la misma sesión y se sustituye por su salida (sin saltos finales)
async function subst(s,t,here){ let o='', q=false;
  for(let i=0;i<t.length;i++){ const ch=t[i];
    if(!here&&ch==="'"){ q=!q; o+=ch; continue; }
    if(!q&&ch==='$'&&t[i+1]==='('){ let d=1, j=i+2; for(;j<t.length&&d;j++){ if(t[j]==='(') d++; else if(t[j]===')') d--; }
      const buf=[], prev=E.cap; E.cap=buf; try{ await runLine(s,t.slice(i+2,j-1),''); } finally{ E.cap=prev; }
      o+=buf.join('').replace(/\n+$/,''); i=j-1; continue; }
    o+=ch; }
  return o; }
async function runCmd(s,toks,stdin){ const argv=toks.flatMap(t=>expand(s,t)); const [name,...a]=argv; E.umask=s.umask??0o022;
  if(!name) return 0;
  if(s.sftp) return sftpCmd(s,argv);
  const f=C[name];
  try{
    if(!f) die(`${name}: command not found`);
    if(f.pkg&&!s.M.pkgs.has(f.pkg)) die(`Command '${name}' not found, but can be installed with:\nsudo apt install ${f.pkg}`);
    const r=await f(s,a,stdin||'',toks.slice(1)); return r==null?0:r; }
  catch(e){ if(!(e instanceof Fail)) throw e; if(e.message) say(e.message,'e'); return 1; } }
const needRoot=(s,msg)=>{ if(s.user!=='root') die(msg); };

C.help=()=>{ say(`Comandos del laboratorio (Linux):
  Shell:   ls [-la]  cd  pwd  cat  echo  touch  mkdir [-p]  rm [-r]  cp [-r]  mv  chmod  nano  grep  tee  sed -i  history  clear  whoami  hostname
  SSH:     ssh  ssh-keygen  ssh-copy-id  ssh-agent  ssh-add  scp  sftp  rsync  sshfs  fusermount3 -u
  Red:     curl  nc -vz  ping  ss -tulpn  ip a | ip route  mysql  tcpdump  tsocks  sshuttle
  Procesos: ps | ps aux | ps -ef  pgrep -af  pkill [-f]  kill PID  killall  echo $?
  Sistema: sudo  apt install  systemctl restart|status ssh  sshd -t | sshd -T  sysctl -w|-p  iptables  google-authenticator  movil  reboot  umask
  VPN:     wg genkey|pubkey|show  wg-quick up|down  systemctl enable --now wg-quick@wg0  ip a | ip route get  docker compose up -d|logs|ps  docker exec
Máquinas: pc-aula (tu PC), ${SERVER} (server del aula), bastion (192.168.8.110), interno (10.10.0.20, solo desde bastion), aws (${AWS_IP}).
Pipes (|), &&, ;, > y >> funcionan. Ctrl+C cancela una pregunta. "exit" cierra la sesión remota.`,'m'); };
C.clear=()=>{ E.clearReq=true; };
C.pwd=s=>say(s.cwd);
C.whoami=s=>say(s.user);
C.hostname=s=>say(s.M.host);
C.id=s=>say(s.user==='root'?'uid=0(root) gid=0(root) groups=0(root)':`uid=1000(${s.user}) gid=1000(${s.user}) groups=1000(${s.user}),27(sudo)`);
C.history=()=>E.hist.forEach((h,i)=>say(String(i+1).padStart(5)+'  '+h.cmd));
C.uptime=()=>say(' 09:41:07 up 3 days,  2:17,  1 user,  load average: 0.08, 0.03, 0.01');
C.wsl=()=>say('Ya estás en la terminal Linux (WSL) del laboratorio.','m');
const cdOk=(s,L)=>!(L.p.startsWith('/root')&&s.user!=='root')&&dirOk({...L,p:L.p+'/x'});
const ROOTSH=p=>`(Simulador) Es una carpeta solo de root. Usa rutas completas con sudo (sudo ls ${p}${p==='/etc/wireguard'?`, sudo nano ${p}/wg0.conf`:''}) o abre una shell de root con sudo -i, haz cd ${p} y sal con exit.`;
C.cd=(s,a)=>{ const p=a[0]?a[0]:s.home; const L=loc(s,p); if(!isDir(L.M,L.p)) die(`bash: cd: ${p}: No such file or directory`); if(!cdOk(s,L)) die(`bash: cd: ${p}: Permission denied
`+ROOTSH(L.p)); s.cwd=norm(s.cwd,p); };
C.ls=(s,a)=>{ const fl=a.filter(x=>x.startsWith('-')).join(''), ps=a.filter(x=>!x.startsWith('-')); const all=/a/.test(fl), long=/l/.test(fl);
  for(const p of ps.length?ps:['.']){ const L=loc(s,p);
    if(isFile(L.M,L.p)){ say(long?lsl(L.M,L.p,p):p); continue; }
    if(!isDir(L.M,L.p)){ say(`ls: cannot access '${p}': No such file or directory`,'e'); continue; }
    if(!dirOk({...L,p:L.p+'/x'})||(!canR({...L,p:L.p+'/x'})&&L.p.startsWith('/root'))) die(`ls: cannot open directory '${p}': Permission denied`);
    if(ps.length>1) say(p+':');
    let k=kids(L.M,L.p); if(!all) k=k.filter(n=>!n.startsWith('.'));
    if(long){ say('total '+k.length*4); if(all){ say(lsl(L.M,L.p,'.')); } k.forEach(n=>say(lsl(L.M,L.p+'/'+n,n))); }
    else if(k.length) out(k.map(n=>isDir(L.M,L.p+'/'+n)?n+'/':n).join('  ')+'\n',''); } };
function lsl(M,p,n){ const d=isDir(M,p), m=modeOf(M,p), o=owner(M,p); const r=b=>(m>>b&4?'r':'-')+(m>>b&2?'w':'-')+(m>>b&1?'x':'-');
  return `${d?'d':'-'}${r(6)}${r(3)}${r(0)} 1 ${o.padEnd(6)} ${o.padEnd(6)} ${String(d?4096:(M.f[p]||'').length).padStart(5)} Nov 19 09:12 ${n}${d?'/':''}`; }
C.cat=(s,a,stdin)=>{ const ps=a.filter(x=>!x.startsWith('-')); if(!ps.length){ out(stdin); return; } for(const p of ps) out(readF(loc(s,p),`cat: ${p}`)); };
C.type=(s,a,stdin)=>C.cat(s,a.map(x=>x.replace(/\\/g,'/')),stdin);
C.echo=(s,a)=>{ const n=a[0]==='-n'; say((n?a.slice(1):a).join(' ')); };
C.touch=(s,a)=>a.forEach(p=>{ const L=loc(s,p); if(!isFile(L.M,L.p)) writeF(L,'',false,`touch: cannot touch '${p}'`); });
C.mkdir=(s,a)=>{ const P=a.includes('-p'); a.filter(x=>!x.startsWith('-')).forEach(p=>{ const L=loc(s,p);
  if(isDir(L.M,L.p)){ if(!P) die(`mkdir: cannot create directory '${p}': File exists`); return; }
  if(!P&&!isDir(L.M,dirname(L.p))) die(`mkdir: cannot create directory '${p}': No such file or directory`);
  if(!canW(L)) die(`mkdir: cannot create directory '${p}': Permission denied`); mkdirp(L.M,L.p); L.M.mode[L.p]=0o755; }); };
C.rm=(s,a)=>{ const R=a.some(x=>/^-\w*r/i.test(x)); a.filter(x=>!x.startsWith('-')).forEach(p=>{ const L=loc(s,p); if(!isFile(L.M,L.p)&&!isDir(L.M,L.p)) die(`rm: cannot remove '${p}': No such file or directory`);
  if(isDir(L.M,L.p)&&!R) die(`rm: cannot remove '${p}': Is a directory`); if(!canW(L)) die(`rm: cannot remove '${p}': Permission denied`); rmPath(L.M,L.p); }); };
function copyTree(SM,sp,DM,dp,mode){ if(isFile(SM,sp)){ wr(DM,dp,SM.f[sp],mode?modeOf(SM,sp):null); return 1; } mkdirp(DM,dp); let n=0; kids(SM,sp).forEach(k=>n+=copyTree(SM,sp+'/'+k,DM,dp+'/'+k,mode)); return n; }
C.cp=(s,a)=>{ const R=a.some(x=>/^-\w*r/i.test(x)), ps=a.filter(x=>!x.startsWith('-')); if(ps.length<2) die('cp: missing destination file operand');
  const D=loc(s,ps.pop()); for(const p of ps){ const S=loc(s,p); if(!isFile(S.M,S.p)&&!isDir(S.M,S.p)) die(`cp: cannot stat '${p}': No such file or directory`); if(isDir(S.M,S.p)&&!R) die(`cp: -r not specified; omitting directory '${p}'`);
    if(!canR(S)) die(`cp: cannot open '${p}' for reading: Permission denied`); const dp=isDir(D.M,D.p)?D.p+'/'+basename(S.p):D.p; if(!canW({...D,p:dp})) die(`cp: cannot create regular file '${dp}': Permission denied`); copyTree(S.M,S.p,D.M,dp); } };
C.mv=(s,a)=>{ const ps=a.filter(x=>!x.startsWith('-')); if(ps.length<2) die('mv: missing destination file operand'); const S=loc(s,ps[0]), D=loc(s,ps[1]);
  if(!isFile(S.M,S.p)&&!isDir(S.M,S.p)) die(`mv: cannot stat '${ps[0]}': No such file or directory`); const dp=isDir(D.M,D.p)?D.p+'/'+basename(S.p):D.p;
  if(!canW(S)||!canW({...D,p:dp})) die(`mv: cannot move '${ps[0]}': Permission denied`); copyTree(S.M,S.p,D.M,dp,true); rmPath(S.M,S.p); };
C.chmod=(s,a)=>{ const [m,...ps]=a.filter(x=>x!=='-R'); if(!ps.length) die('chmod: missing operand');
  ps.forEach(p=>{ const L=loc(s,p); if(!isFile(L.M,L.p)&&!isDir(L.M,L.p)) die(`chmod: cannot access '${p}': No such file or directory`); if(!canW(L)) die(`chmod: changing permissions of '${p}': Operation not permitted`);
    let v=modeOf(L.M,L.p);
    if(/^[0-7]{3,4}$/.test(m)) v=parseInt(m,8);
    else for(const part of m.split(',')){ const mm=part.match(/^([ugoa]*)([+=-])([rwx]*)$/); if(!mm||(!mm[3]&&mm[2]!=='=')) die(`chmod: invalid mode: '${m}'`); const who=mm[1]||'a', bits=(mm[3].includes('r')?4:0)|(mm[3].includes('w')?2:0)|(mm[3].includes('x')?1:0);
      let mask=0, all=0; if(/[ua]/.test(who)){ mask|=bits<<6; all|=7<<6; } if(/[ga]/.test(who)){ mask|=bits<<3; all|=7<<3; } if(/[oa]/.test(who)){ mask|=bits; all|=7; } v=mm[2]==='+'?v|mask:mm[2]==='-'?v&~mask:(v&~all)|mask; }
    L.M.mode[L.p]=v; }); };
C.grep=(s,a,stdin)=>{ const fl=a.filter(x=>/^-[a-zA-Z]+$/.test(x)).join(''), r=a.filter(x=>!/^-[a-zA-Z]+$/.test(x)); const pat=r[0]; if(pat==null) die('Usage: grep [OPTION]... PATTERNS [FILE]...');
  let re; try{ re=new RegExp(pat,/i/.test(fl)?'i':''); }catch(e){ re=new RegExp(pat.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),/i/.test(fl)?'i':''); }
  const txt=r.length>1?r.slice(1).map(p=>readF(loc(s,p),`grep: ${p}`)).join(''):stdin; const ls=txt.split('\n').filter(l=>l!==''&&(re.test(l)!==/v/.test(fl)));
  ls.forEach(l=>say(l)); return ls.length?0:1; };
C.head=(s,a,stdin)=>{ const n=+(a.find(x=>/^-\d+$/.test(x))||'-10').slice(1); const p=a.find(x=>!x.startsWith('-')); (p?readF(loc(s,p),'head: '+p):stdin).split('\n').slice(0,n).forEach(l=>say(l)); };
C.tail=(s,a,stdin)=>{ const n=+(a.find(x=>/^-\d+$/.test(x))||'-10').slice(1); const p=a.find(x=>!x.startsWith('-')); (p?readF(loc(s,p),'tail: '+p):stdin).replace(/\n$/,'').split('\n').slice(-n).forEach(l=>say(l)); };
C.tee=(s,a,stdin)=>{ const ap=a.includes('-a'); a.filter(x=>!x.startsWith('-')).forEach(p=>writeF(loc(s,p),stdin,ap,`tee: ${p}`)); out(stdin); };
C.sed=(s,a)=>{ if(!a.includes('-i')) die('sed: en el laboratorio usa sed -i \'s/antes/después/\' fichero'); const r=a.filter(x=>x!=='-i'); const ins=(r[0]||'').match(/^(\d+)i\s?(.*)$/);
  if(ins){ for(const p of r.slice(1)){ const L=loc(s,p); const t=readF(L,`sed: can't read ${p}`); if(!canW(L)) die(`sed: couldn't open temporary file ${dirname(L.p)}/sedXyZ12: Permission denied`); const ls=t.split('\n'); ls.splice(+ins[1]-1,0,ins[2]); wr(L.M,L.p,ls.join('\n')); } return; }
  const m=(r[0]||'').match(/^s(.)(.*?)\1(.*?)\1(g?)$/); if(!m) die(`sed: -e expression #1, char 1: unknown command: \`${r[0]}'`);
  for(const p of r.slice(1)){ const L=loc(s,p); const t=readF(L,`sed: can't read ${p}`); if(!canW(L)) die(`sed: couldn't open temporary file ${dirname(L.p)}/sedXyZ12: Permission denied`);
    let re; try{ re=new RegExp(m[2],m[4]?'g':''); }catch(e){ die('sed: -e expression #1: invalid regex'); } wr(L.M,L.p,t.split('\n').map(l=>l.replace(re,m[3].replace(/\\\//g,'/'))).join('\n')); } };
for(const ed of ['nano','vi','vim','code','gedit-text']) C[ed]=(s,a)=>{ const p=a.filter(x=>!x.startsWith('-'))[0]; if(!p) die(`${ed}: indica el fichero que quieres editar`); const L=loc(s,p);
  if(isDir(L.M,L.p)) die(`"${p}" is a directory`); if(!isDir(L.M,dirname(L.p))) die(`[ Directory '${dirname(p)}' does not exist ]`); if(isFile(L.M,L.p)&&!canR(L)) die(`[ Error reading ${p}: Permission denied ]`);
  if(!dirOk(L)) die(`[ Error reading ${p}: Permission denied ]`);
  E.edit={title:`${ed==='code'?'nano':ed} ${p} · ${s.user}@${s.M.host}${canW(L)?'':' · SOLO LECTURA (te falta sudo)'}`,text:L.M.f[L.p]||'',L,ro:!canW(L),um:s.umask}; };

C.sudo=async(s,a,stdin,toks)=>{ if(!a.length) die('usage: sudo -h | -K | -k | -V');
  const U=s.M.users[s.user];
  if(s.user!=='root'){ if(!U.sudo) die(`${s.user} is not in the sudoers file.  This incident will be reported.`);
    if(!s.sudo&&!U.nopass){ let ok=false; for(let i=0;i<3&&!ok;i++){ const v=await ask(`[sudo] password for ${s.user}: `,true); ok=v===U.pass; if(!ok&&i<2) say('Sorry, try again.'); } if(!ok) die('sudo: 3 incorrect password attempts'); }
    s.sudo=true; }
  // cd es interna de bash: sudo no la encuentra (y aunque la ejecutara, no cambiaría la carpeta de tu terminal)
  if(a[0]==='cd') die(`sudo: cd: command not found
`+ROOTSH(a[1]?loc(s,a[1]).p:'/etc/wireguard'));
  // shells de root: -i y "su -" empiezan en /root; -s, bash, sh y "su" se quedan en la carpeta actual
  if(a[0]==='-i'||(a[0]==='su'&&a.length<=2)||(['-s','bash','sh'].includes(a[0])&&a.length===1)){ E.stack.push(sess(s.M,'root',{parentSudo:true,...(a[0]==='-i'||a[1]==='-'?{}:{cwd:s.cwd})})); return 0; }
  const r=sess(s.M,'root',{cwd:s.cwd,agent:s.agent,umask:s.umask}); return runCmd(r,toks.slice(a[0]==='-E'?1:0).map(t=>t.q?t:{v:t.v.replace(/^~(?=\/|$)/,s.home),q:''}),stdin); };
C.su=(s,a)=>{ if(s.user!=='root') die('su: Authentication failure'); };
C.exit=s=>{ if(E.stack.length<2){ say('(Estás en tu PC: no hay sesión remota que cerrar.)','m'); return; }
  const x=E.stack.pop(); if(x.parentSudo){ say('logout'); return; }
  E.tuns=E.tuns.filter(t=>t.owner!==x); say(`logout\nConnection to ${x.label} closed.`); };
C.logout=C.exit;

/* sistema */
const PKG={sshfs:'sshfs',sshuttle:'sshuttle',tsocks:'tsocks','libpam-google-authenticator':'libpam-google-authenticator',rsync:'rsync','openssh-server':'openssh-server','mysql-client':'mysql-client',netcat:'netcat-openbsd','netcat-openbsd':'netcat-openbsd',tcpdump:'tcpdump',curl:'curl',proxychains4:'proxychains4',gedit:'gedit',wireguard:'wireguard','wireguard-tools':'wireguard-tools',openresolv:'openresolv',resolvconf:'resolvconf','docker.io':'docker.io','docker-compose-v2':'docker-compose-v2'};
const PKG_DEPS={wireguard:['wireguard-tools'],'docker-compose-v2':['docker.io']};
C.apt=C['apt-get']=(s,a)=>{ const op=a[0]; if(op==='update'){ needRoot(s,'Reading package lists... Done\nE: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\nE: Unable to lock directory /var/lib/apt/lists/'); say('Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\nReading package lists... Done\nBuilding dependency tree... Done\nAll packages are up to date.'); return; }
  if(op!=='install') die('E: en el laboratorio: apt update | apt install <paquete>');
  needRoot(s,'E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?');
  for(const p of a.slice(1).filter(x=>!x.startsWith('-'))){ if(!PKG[p]) die(`E: Unable to locate package ${p}`);
    if(s.M.pkgs.has(p)){ say(`${p} is already the newest version.`); continue; }
    const extra=(PKG_DEPS[p]||[]).filter(d=>!s.M.pkgs.has(d)); [p,...extra].forEach(x=>s.M.pkgs.add(x));
    if(p==='wireguard'||p==='wireguard-tools'){ if(!isDir(s.M,'/etc/wireguard')){ mkdirp(s.M,'/etc/wireguard'); s.M.mode['/etc/wireguard']=0o700; } }
    if(p==='openresolv'||p==='resolvconf') s.M.pkgs.add('resolvconf-any');
    if(p==='tsocks') wr(s.M,'/etc/tsocks.conf','# tsocks.conf: configuración de ejemplo\n# local = 192.168.0.0/255.255.255.0\nserver = 192.168.0.1\nserver_type = 4\nserver_port = 1080\n');
    say(`Reading package lists... Done\nBuilding dependency tree... Done\nThe following NEW packages will be installed:\n  ${[p,...extra].join(' ')}\n0 upgraded, ${1+extra.length} newly installed, 0 to remove and 0 not upgraded.\n${[...extra,p].map(x=>`Setting up ${x} ...`).join('\n')}`); } };
C.systemctl=(s,a)=>{ const op=a[0], u=(a[1]||'').replace(/\.service$/,''); if(!['ssh','sshd','ssh.socket'].includes(u.replace('.socket','.socket'))) die(`Unit ${a[1]||''}.service could not be found.`);
  if(!s.M.eff&&!s.M.f['/etc/ssh/sshd_config']) die(`Unit ${u}.service could not be found.`);
  if(op==='status'){ say(`● ssh.service - OpenBSD Secure Shell server\n     Loaded: loaded (/lib/systemd/system/ssh.service; enabled; vendor preset: enabled)\n     Active: ${s.M.sshdUp?'active (running)':'failed (Result: exit-code)'} since Thu 2026-11-19 09:02:11 UTC\n   Main PID: 812 (sshd)`,s.M.sshdUp?'':'e'); if(s.M.sshdUp) say(`             └─812 "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"`); return; }
  if(op==='daemon-reload'){ needRoot(s,'Failed to reload daemon: Access denied'); return; }
  if(!['restart','reload','start'].includes(op)) die('systemctl: en el laboratorio usa restart | reload | status');
  needRoot(s,`Failed to ${op} ${u}.service: Interactive authentication required.\nSee system logs and 'systemctl status ${u}.service' for details.`);
  const r=sshdParse(s.M); if(r.errs){ s.M.sshdUp=false; die(`Job for ssh.service failed because the control process exited with error code.\nSee "systemctl status ssh.service" and "journalctl -xeu ssh.service" for details.`); }
  s.M.eff=r.eff; s.M.sshdUp=true; s.M.restarts=(s.M.restarts||0)+1; };
C.service=(s,a)=>C.systemctl(s,[a[1],a[0]]);
C.sshd=(s,a)=>{ if(s.user!=='root') die('sshd: no hostkeys available -- exiting.'); const r=sshdParse(s.M);
  if(r.errs){ r.errs.forEach(e=>say(e,'e')); die(`/etc/ssh/sshd_config: terminating, ${r.errs.length} bad configuration options`); }
  if(a.includes('-T')){ const e=r.eff; Object.keys(e).sort().forEach(k=>{ const v=Array.isArray(e[k])?e[k].join(' '):e[k]; if(v!=='') say(`${k} ${v}`); }); } };
C.sysctl=(s,a)=>{ const w=a.includes('-w'), kv=a.filter(x=>!x.startsWith('-'))[0]||''; const [k,v]=kv.split('=');
  if(v!=null){ needRoot(s,`sysctl: permission denied on key "${k}"`); s.M.sysctl[k]=v.trim(); say(`${k} = ${v.trim()}`); } else say(`${k} = ${s.M.sysctl[k]??0}`); };
C.iptables=(s,a)=>{ needRoot(s,'iptables v1.8.7 (nf_tables): Permission denied (you must be root)');
  const L=a.join(' '); if(/-L/.test(L)){ say('Chain POSTROUTING (policy ACCEPT)\ntarget     prot opt source               destination'); s.M.nat.forEach(n=>say(`MASQUERADE  all  --  ${(n.src||'anywhere').padEnd(20)} anywhere     (out ${n.out})`)); return; }
  if(!/-t nat/.test(L)||!/-A POSTROUTING/.test(L)||!/-j MASQUERADE/.test(L)) die('iptables: en el laboratorio solo se simula: iptables -t nat -A POSTROUTING -s RED -o IFACE -j MASQUERADE');
  const g=f=>{ const i=a.indexOf(f); return i>=0?a[i+1]:null; }; s.M.nat.push({src:g('-s'),out:g('-o')}); };
C.ip=(s,a)=>{ const ob=a[0]||'', op=a[1]||'show';
  if(/^a/.test(ob)&&(op==='show'||op==='s'||!a[1])){ say(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n2: ${s.M.iface}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP\n    inet ${s.M.ips[0]}/${s.M.ips[0].startsWith('172.31')?20:24} brd ${s.M.ips[0].replace(/\.\d+$/,'.255')} scope global ${s.M.iface}`);
    s.M.ips.slice(1).forEach((x,i)=>say(`${3+i}: eth${1+i}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet ${x}/24 scope global eth${1+i}`));
    const t=s.M.links.tun0; if(t) say(`9: tun0: <POINTOPOINT,MULTICAST,NOARP${t.up?',UP,LOWER_UP':''}> mtu 1500 qdisc ${t.up?'fq_codel':'noop'} state ${t.up?'UNKNOWN':'DOWN'}\n    link/none ${t.addr?`\n    inet ${t.addr.split('/')[0]} peer ${t.peer}/${t.addr.split('/')[1]} scope global tun0`:''}`); return; }
  if(/^a/.test(ob)&&op==='add'){ needRoot(s,'RTNETLINK answers: Operation not permitted'); const dev=a[a.indexOf('dev')+1], t=s.M.links[dev]; if(!t) die(`Cannot find device "${dev}"`); const pi=a.indexOf('peer'); t.addr=a[2]; t.peer=pi>0?a[pi+1]:null; return; }
  if(ob==='link'&&op==='set'){ needRoot(s,'RTNETLINK answers: Operation not permitted'); const t=s.M.links[a[2]]; if(!t) die(`Cannot find device "${a[2]}"`); t.up=a[3]==='up'; return; }
  if(/^r/.test(ob)&&(op==='show'||!a[1])){ s.M.routes.forEach(r=>say(`${r.def?'default':r.net}${r.via?' via '+r.via:''} dev ${r.dev}${r.src?' proto kernel scope link src '+r.src:''}`));
    const t=s.M.links.tun0; if(t&&t.addr&&t.up) say(`${t.peer} dev tun0 proto kernel scope link src ${t.addr.split('/')[0]}`); return; }
  if(/^r/.test(ob)&&(op==='add'||op==='del')){ needRoot(s,'RTNETLINK answers: Operation not permitted'); const net=a[2]==='default'?'0.0.0.0/0':a[2].includes('/')?a[2]:a[2]+'/32'; const vi=a.indexOf('via'), di=a.indexOf('dev'); const via=vi>0?a[vi+1]:null; let dev=di>0?a[di+1]:null;
    if(op==='del'){ const n=s.M.routes.length; s.M.routes=s.M.routes.filter(r=>r.net!==net); if(n===s.M.routes.length) die('RTNETLINK answers: No such process'); return; }
    if(s.M.routes.some(r=>r.net===net)) die('RTNETLINK answers: File exists');
    if(via){ const t=s.M.links.tun0; const onTun=t&&t.addr&&t.up&&t.peer===via; const onLan=s.M.ips.some(x=>sameNet(x,via)); if(!onTun&&!onLan) die('Error: Nexthop has invalid gateway.'); dev=dev||(onTun?'tun0':s.M.iface); }
    s.M.routes.push({net,via,dev}); if(s.M.name==='pc'&&dev==='tun0') checkCollapse(); return; }
  die('ip: en el laboratorio: ip a | ip addr add | ip link set | ip route [add|del]'); };
function checkCollapse(){ const P=E.M.pc, rt=route(P,AWS_IP); if(rt&&rt.dev==='tun0'&&P.links.tun0){ delete P.links.tun0; delete E.M.aws.links.tun0; E.procs=E.procs.filter(p=>!p.tunW); P.routes=P.routes.filter(r=>r.dev!=='tun0');
  say('client_loop: send disconnect: Broken pipe','e'); say(`(Simulador) El túnel -w se ha caído: los paquetes de la propia conexión SSH hacia ${AWS_IP} ahora van por tun0, es decir, dentro de sí mismos. Las rutas por tun0 se han borrado. Antes de las rutas /1 añade una ruta /32 al servidor por tu puerta de enlace original.`,'y'); E.flags.collapsed=true; } }
C.ss=(s,a)=>{ const fl=a.join(''); say('Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process');
  const rows=[]; if(s.M.name!=='aws'&&s.M.name!=='aws2'){ if(/u/.test(fl)||!/t/.test(fl)) rows.push(['udp','UNCONN','127.0.0.53%lo:53','systemd-resolve']); rows.push(['tcp','LISTEN','127.0.0.53%lo:53','systemd-resolve']); }
  listeners(s.M).forEach(l=>{ rows.push(['tcp','LISTEN',`${l.bind}:${l.port}`,l.name]); if(l.name==='sshd') rows.push(['tcp','LISTEN',`[::]:${l.port}`,'sshd']); });
  rows.forEach(r=>say(`${r[0].padEnd(5)} ${r[1].padEnd(6)} 0      128    ${r[2].padStart(18)}  ${'0.0.0.0:*'.padStart(16)} ${s.user==='root'&&/p/.test(fl)?`users:(("${r[3]}"))`:''}`)); };
C.df=()=>say('Filesystem      Size  Used Avail Use% Mounted on\ntmpfs           392M  1.1M  391M   1% /run\n/dev/sda2        49G   12G   35G  26% /\ntmpfs           2.0G     0  2.0G   0% /dev/shm');
/* procesos, como procps: el "nombre" de un proceso es el de su ejecutable (15 caracteres como máximo); la línea completa son sus argumentos.
   ssh -f y ssh-agent se separan de la terminal (TTY ?), así que "ps" a secas no los muestra. */
const pcomm=cmd=>basename(cmd.split(' ')[0].replace(/^-/,'').replace(/:$/,'')).slice(0,15);
function procList(s){ const M=s.M, rem=M!==E.M.pc, login=(E.stack.find(x=>x.M===M&&!x.parentSudo)||s).user;
  const L=[{pid:1,pp:0,user:'root',cmd:'/sbin/init',tty:'?',st:'Ss'},{pid:418,pp:1,user:'root',cmd:'/lib/systemd/systemd-journald',tty:'?',st:'Ss'},{pid:611,pp:1,user:'root',cmd:'/usr/sbin/cron -f -P',tty:'?',st:'Ss'}];
  if(M.sshdUp&&M.eff) L.push({pid:742,pp:1,user:'root',cmd:'sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups',tty:'?',st:'Ss'});
  if(rem) L.push({pid:1003,pp:742,user:'root',cmd:`sshd: ${login} [priv]`,tty:'?',st:'Ss'},{pid:1009,pp:1003,user:login,cmd:`sshd: ${login}@pts/0`,tty:'?',st:'S'});
  L.push({pid:1012,pp:rem?1009:1,user:login,cmd:'-bash',tty:'pts/0',st:'Ss',me:s.user===login});
  if(s.parentSudo) L.push({pid:1040,pp:1012,user:'root',cmd:'sudo -i',tty:'pts/0',st:'S+'},{pid:1041,pp:1040,user:'root',cmd:'-bash',tty:'pts/0',st:'S',me:true});
  for(const p of E.procs.filter(p=>p.M===M)) L.push({pid:p.pid,pp:1,user:p.user,cmd:p.cmd,tty:p.shuttle?'pts/1':'?',st:p.shuttle?'S+':'Ss',P:p});
  (E.pipe||[]).forEach((c,i)=>L.push({pid:(E.pipeBase||E.pid)+i,pp:s.parentSudo?1041:1012,user:s.user,cmd:c.replace(/^grep /,'grep --color=auto '),tty:'pts/0',st:i?'S+':'R+',pipe:i}));
  return L; }
C.ps=(s,a)=>{ const o=a.join(' '), L=procList(s);
  if(o&&!/^-?(aux|axu|ax|aux[wf]*|e|A|ef|eF|aef|-?help)$/.test(o.replace(/\s/g,''))) die(`error: unsupported option (BSD syntax)\n\nUsage:\n ps [options]\n\n(Simulador) En el laboratorio: ps, ps aux o ps -ef`);
  if(!o){ say('    PID TTY          TIME CMD'); L.filter(p=>p.tty==='pts/0'&&(p.me||p.pipe!=null)).forEach(p=>say(`${String(p.pid).padStart(7)} ${p.tty.padEnd(8)} 00:00:00 ${pcomm(p.cmd)}`));
    if(E.procs.some(p=>p.M===s.M&&!p.shuttle)) say('(Simulador) ps sin opciones solo lista los procesos de esta terminal: ssh -f y ssh-agent se separan de ella (TTY ?). Para verlos: ps aux | grep ssh  o  pgrep -af ssh','m'); return; }
  if(/f/.test(o.replace(/^-/,''))||o==='-ef'){ say('UID          PID    PPID  C STIME TTY          TIME CMD'); L.forEach(p=>say(`${p.user.slice(0,8).padEnd(8)} ${String(p.pid).padStart(7)} ${String(p.pp).padStart(7)}  0 09:41 ${p.tty.padEnd(8)} 00:00:00 ${p.cmd}`)); return; }
  say('USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND'); L.forEach(p=>{ const h=hash(p.cmd); say(`${p.user.slice(0,8).padEnd(8)} ${String(p.pid).padStart(7)}  0.0  0.${h%3} ${String(9000+h%160000).padStart(6)} ${String(1200+h%9000).padStart(5)} ${p.tty.padEnd(8)} ${p.st.padEnd(4)} 09:41   0:00 ${p.cmd}`); }); };
// pgrep / pkill: el patrón es una expresión regular que basta con que aparezca (salvo -x); sin -f se compara solo con el nombre
function pmatch(s,a,prog){ const o={f:false,x:false,l:false,a:false,u:null,sig:null}; const pats=[];
  for(let i=0;i<a.length;i++){ const x=a[i];
    if(/^-(\d+|SIG\w+|[A-Z]{3,}\d*)$/.test(x)&&prog==='pkill'){ o.sig=x.slice(1); continue; }
    if(x==='--signal'){ o.sig=a[++i]; continue; } if(x==='-u'||x==='-U'){ o.u=a[++i]; continue; }
    if(/^-[a-zA-Z]+$/.test(x)){ for(const ch of x.slice(1)){ if(ch==='f') o.f=true; else if(ch==='x') o.x=true; else if(ch==='l'&&prog==='pgrep') o.l=true; else if(ch==='a'&&prog==='pgrep') o.a=true; else if(ch==='e'&&prog==='pkill') o.e=true; else if(ch==='c') o.c=true; else die(`${prog}: invalid option -- '${ch}'\n\nUsage:\n ${prog} [options] <pattern>`); } continue; }
    pats.push(x); }
  if(!pats.length&&!o.u) die(`${prog}: no matching criteria specified\nTry \`${prog} --help' for more information.`);
  if(pats.length>1) die(`${prog}: only one pattern can be provided\nTry \`${prog} --help' for more information.`);
  const pat=pats[0]; let re=null; if(pat!=null){ try{ re=new RegExp(o.x?`^(?:${pat})$`:pat); }catch(e){ die(`${prog}: invalid regular expression`); } }
  const L=procList(s).filter(p=>!(p.pipe!=null&&(prog==='pkill'||E.pipe[p.pipe].split(' ')[0]===prog)));
  const hit=(p,full)=>(!re||re.test(full?p.cmd:pcomm(p.cmd)))&&(!o.u||p.user===o.u);
  return {o,pat,re,L:L.filter(p=>hit(p,o.f)),alt:o.f?[]:L.filter(p=>hit(p,true))}; }
C.pgrep=(s,a)=>{ const r=pmatch(s,a,'pgrep'); if(r.o.c){ say(String(r.L.length)); return r.L.length?0:1; } r.L.forEach(p=>say(r.o.a?`${p.pid} ${p.cmd}`:r.o.l?`${p.pid} ${pcomm(p.cmd)}`:String(p.pid)));
  if(!r.L.length&&r.alt.length) say(`(Simulador) Sin -f, pgrep busca "${r.pat}" solo en el nombre del proceso (ssh, sshd…), no en sus argumentos. Prueba: pgrep -af "${r.pat}"`,'m');
  return r.L.length?0:1; };
function kill(list){ list.forEach(p=>{ E.procs=E.procs.filter(x=>x!==p); if(p.tuns) E.tuns=E.tuns.filter(t=>!p.tuns.includes(t)); if(p.shuttle) E.shuttle=null; if(p.agent){ p.M.agent=null; } if(p.tunW){ delete E.M.pc.links.tun0; delete E.M.aws.links.tun0; } }); }
C.pkill=(s,a)=>{ const r=pmatch(s,a,'pkill'), L=r.L.filter(p=>p.P||(s.user!=='root'&&p.user!==s.user)); // tu propia sesión (bash, sshd: tú@pts) no se toca
  if(!L.length){ if(r.o.f&&r.pat&&E.procs.some(p=>p.M===s.M)) say(`(Simulador) pkill no ha cerrado nada: "${r.pat}" no aparece en ninguna línea de órdenes (fíjate en cómo escribiste el túnel, p. ej. -fNL en vez de -L). Míralo con: pgrep -af ssh`,'m'); else if(r.alt.length) say(`(Simulador) pkill no ha cerrado nada (no muestra ningún mensaje y devuelve 1): sin -f compara "${r.pat}" solo con el nombre del proceso (ssh), no con la línea de órdenes completa. Usa: pkill -f "${r.pat}"`,'m'); return 1; }
  let code=0; for(const p of L){ if(!p.P||(p.user!==s.user&&s.user!=='root')){ say(`pkill: killing pid ${p.pid} failed: Operation not permitted`,'e'); code=1; continue; } kill([p.P]); if(r.o.e) say(`${pcomm(p.cmd)} killed (pid ${p.pid})`); }
  return code; };
C.killall=(s,a)=>{ const n=a.filter(x=>!x.startsWith('-'))[0]; if(!n) die('Usage: killall [OPTION]... [--] NAME...'); const L=procList(s).filter(p=>p.pipe==null&&pcomm(p.cmd)===n.slice(0,15)&&(p.P||p.user!==s.user||s.user==='root'));
  if(!L.length) die(`${n}: no process found`); let code=0;
  for(const p of L){ if(!p.P&&s.user==='root'){ say('(Simulador) En el laboratorio no se cierran procesos del sistema.','m'); continue; } if(!p.P||(p.user!==s.user&&s.user!=='root')){ say(`${n}(${p.pid}): Operation not permitted`,'e'); code=1; continue; } kill([p.P]); } return code; };
C.kill=(s,a)=>{ const ids=a.filter(x=>!x.startsWith('-')); if(!ids.length) die('kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]'); let code=0;
  for(const id of ids){ const p=E.procs.find(p=>p.M===s.M&&String(p.pid)===id), q=procList(s).find(q=>String(q.pid)===id);
    if(!q){ say(`bash: kill: (${id}) - No such process`,'e'); code=1; continue; }
    if(!p||(p.user!==s.user&&s.user!=='root')){ if(q.user!==s.user&&s.user!=='root'){ say(`bash: kill: (${id}) - Operation not permitted`,'e'); code=1; } else say('(Simulador) Ese proceso es parte de tu sesión o del sistema: en el laboratorio no se cierra.','m'); continue; }
    kill([p]); } return code; };

/* red */
function cerr(r,host,port,tool){ const T={resolve:{curl:`curl: (6) Could not resolve host: ${host}`,nc:`nc: getaddrinfo for host "${host}" port ${port}: Name or service not known`},
    refused:{curl:`curl: (7) Failed to connect to ${host} port ${port} after 0 ms: Connection refused`,nc:`nc: connect to ${host} port ${port} (tcp) failed: Connection refused`},
    timeout:{curl:`curl: (28) Failed to connect to ${host} port ${port} after 130001 ms: Connection timed out`,nc:`nc: connect to ${host} port ${port} (tcp) failed: Connection timed out`},
    prohibited:{curl:`channel 3: open failed: administratively prohibited: open failed\ncurl: (52) Empty reply from server`,nc:`channel 3: open failed: administratively prohibited: open failed`}};
  return T[r.err][tool]; }
function webBody(site,ip){ if(site==='ipinfo.io') return `{\n  "ip": "${ip}",\n  ${ip===AWS_IP?`"hostname": "ec2-54-234-203-133.compute-1.amazonaws.com",\n  "city": "Ashburn",\n  "region": "Virginia",\n  "country": "US",\n  "org": "AS14618 Amazon.com, Inc."`:`"city": "Bilbao",\n  "region": "Basque Country",\n  "country": "ES",\n  "org": "AS3352 Telefonica de Espana"`}\n}`; if(site==='example.com') return '<!doctype html><title>Example Domain</title>'; return ip; }
async function viaSocks(s,spec){ const m=spec.match(/^(?:socks5h?:\/\/)?([^:]+):(\d+)$/); if(!m) die(`curl: (5) Unsupported proxy syntax in '${spec}'`); const r=connect(s.M,m[1],+m[2]);
  if(!r.ok) die(cerr(r,m[1],m[2],'curl')); if(!r.socks) die('curl: (97) Can\'t complete SOCKS5 connection to 0.0.0.0:0. (1)'); if(r.socks.srv.eff.allowtcpforwarding==='no') die(cerr({err:'prohibited'},'','','curl')); return r.socks; }
function urlOf(u){ const m=u.replace(/^https?:\/\//,'').match(/^([^/:]+)(?::(\d+))?/); if(!m) die('curl: (3) URL rejected: No host part in the URL'); return {host:m[1],port:m[2]?+m[2]:/^https/.test(u)?443:80}; }
C.curl=async(s,a)=>{ let proxy=null, url=null; for(let i=0;i<a.length;i++){ const x=a[i]; if(x==='--socks5'||x==='--socks5-hostname'||x==='-x'||x==='--proxy') proxy=a[++i]; else if(!x.startsWith('-')) url=x; }
  if(!url) die('curl: try \'curl --help\' for more information'); return doCurl(s,url,proxy?(await viaSocks(s,proxy)).srv:null); };
function doCurl(s,url,from){ const u=urlOf(url); const r=connect(from||s.M,u.host,u.port); if(!r.ok) die(cerr(r,u.host,u.port,'curl'));
  if(r.web){ const ip=egress(r.from,WEB[r.web]); E.seen.push({ip,from:s.M.name,via:r.from.name,wg:Object.keys(r.from.wg).length>0,full:!!wgFull(r.from)}); say(webBody(r.web,ip)); return; }
  if(r.svc&&r.svc.http){ E.seen.push({svc:r.svc.name,from:s.M.name,host:u.host}); say(r.svc.http); return; }
  if(r.svc&&r.svc.name==='sshd') { say('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10'); die('curl: (1) Received HTTP/0.9 when not allowed'); }
  die('curl: (52) Empty reply from server'); }
C.nc=C.netcat=(s,a)=>{ const r0=a.filter((x,i)=>!x.startsWith('-')&&a[i-1]!=='-w'); const [host,port]=r0; if(!port) die('usage: nc [-46CDdFhklNnrStUuvZz] destination port'); const r=connect(s.M,host,+port);
  if(!r.ok) die(cerr(r,host,port,'nc')); E.seen.push({nc:host+':'+port,from:s.M.name,svc:r.svc&&r.svc.name}); say(`Connection to ${host} ${port} port [tcp/${({22:'ssh',80:'http',3306:'mysql'})[port]||'*'}] succeeded!`); };
C.ping=(s,a)=>{ const host=a.filter(x=>!x.startsWith('-')&&!/^\d+$/.test(x)).pop(); if(!host) die('ping: usage error: Destination address required'); const n=+(a[a.indexOf('-c')+1])||3; let ok, t2=0;
  const t=s.M.links.tun0; if(t&&host===t.peer){ const v=vpnOk(); const o=s.M===E.M.pc?E.M.aws.links.tun0:E.M.pc.links.tun0; ok=t.up&&t.addr&&o&&o.up&&o.addr; if(ok&&!v.ok&&v.why.includes('ip_forward')) ok=true; }
  else { const r=resolveName(s.M,host); if(!r) die(`ping: ${host}: Name or service not known`); if(r.web) ok=!!egress(s.M,r.ip); else { const w=r.ip==='127.0.0.1'?null:wgEntry(s.M,r.ip); ok=w?w.ok:r.T&&reach(s.M,r.T,r.ip); if(w&&w.ok) t2=w.tun?18:2; } }
  say(`PING ${host} 56(84) bytes of data.`); if(ok) for(let i=1;i<=n;i++) say(`64 bytes from ${host}: icmp_seq=${i} ttl=64 time=${((t&&host===t.peer?85:t2||1)+i*0.3).toFixed(1)} ms`);
  say(`\n--- ${host} ping statistics ---\n${n} packets transmitted, ${ok?n:0} received, ${ok?0:100}% packet loss`); if(ok) E.seen.push({ping:host,from:s.M.name}); return ok?0:1; };
C.mysql=async(s,a)=>{ let h='localhost',P=3306; for(let i=0;i<a.length;i++){ if(a[i]==='-h') h=a[++i]; else if(a[i].startsWith('-h')&&a[i].length>2) h=a[i].slice(2); else if(a[i]==='-P') P=+a[++i]; else if(/^-P\d+/.test(a[i])) P=+a[i].slice(2); else if(a[i].startsWith('--port=')) P=+a[i].slice(7); else if(a[i].startsWith('--host=')) h=a[i].slice(7); }
  if(h==='localhost'&&!listeners(s.M).some(l=>l.name==='mysqld')) die("ERROR 2002 (HY000): Can't connect to local MySQL server through socket '/var/run/mysqld/mysqld.sock' (2)");
  if(a.includes('-p')) await ask('Enter password: ',true);
  const r=connect(s.M,h,P); if(!r.ok) die(`ERROR 2003 (HY000): Can't connect to MySQL server on '${h}:${P}' (${r.err==='refused'?111:110})`);
  if(!r.svc||r.svc.name!=='mysqld') die("ERROR 2013 (HY000): Lost connection to MySQL server at 'reading initial communication packet', system error: 0");
  E.seen.push({mysql:`${h}:${P}`,from:s.M.name}); say(`Welcome to the MySQL monitor.  Commands end with ; or \\g.\nYour MySQL connection id is 12\nServer version: 8.0.39-0ubuntu0.22.04.1 (Ubuntu)\n\nmysql> SHOW DATABASES;\n+--------------------+\n| Database           |\n+--------------------+\n| instituto          |\n| mysql              |\n+--------------------+\nmysql> exit\nBye`); };
C.tcpdump=(s,a)=>{ needRoot(s,'tcpdump: any: You don\'t have permission to perform this capture on that device'); say('tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\nlistening on any, link-type LINUX_SLL2 (Linux cooked v2), snapshot length 262144 bytes');
  const tr=E.traffic.filter(t=>t.m===s.M.name).slice(-4); tr.forEach((t,i)=>say(`09:4${i}:0${i}.21${i} ${s.M.iface} Out IP ${s.M.ips[0]}.4${i}812 > ${t.dst}.80: Flags [S], seq 1182${i}, length 0`));
  say(`^C\n${tr.length} packets captured`); };
C.gedit=C.firefox=C.xeyes=(s,a,_,t,n)=>{ if(!s.x11) die(`Unable to init server: Could not connect: Connection refused\n(gedit:${E.pid++}): Gtk-WARNING **: 09:41:07.512: cannot open display: ${s.remote?'':':0'}`); E.flags.gui={m:s.M.name}; say(`(Simulador) 🪟 Se abre la ventana de la aplicación de ${s.M.host} en tu escritorio local. La dibuja tu PC, pero el programa se ejecuta en el servidor.`,'ok'); };
C.movil=()=>{ const g=Object.values(E.M).flatMap(M=>Object.keys(M.users).filter(u=>M.f[M.users[u].home+'/.google_authenticator']).map(u=>({M,u})));
  if(!g.length){ say('📱 Google Authenticator: todavía no hay ninguna cuenta. Ejecuta google-authenticator en el servidor y escanea el QR.','m'); return; }
  g.forEach(({M,u})=>{ let o=E.otp.find(o=>o.m===M.name&&o.user===u&&!o.used); if(!o){ o={m:M.name,user:u,code:String(100000+Math.floor(Math.random()*900000))}; E.otp.push(o); } say(`📱 Google Authenticator · ${u}@${M.host}: ${o.code.slice(0,3)} ${o.code.slice(3)}`,'ok'); }); };
C['google-authenticator']=async s=>{ if(!s.M.pkgs.has('libpam-google-authenticator')) die("Command 'google-authenticator' not found, but can be installed with:\nsudo apt install libpam-google-authenticator");
  const tb=await ask('Do you want authentication tokens to be time-based (y/n) ');
  const sec=rnd(26).toUpperCase().replace(/[^A-Z2-7]/g,'7');
  say(`Warning: pasting the following URL into your browser exposes the OTP secret to Google:\n  https://www.google.com/chart?chs=200x200&chld=M|0&cht=qr&chl=otpauth://${/^y/i.test(tb)?'totp':'hotp'}/${s.user}@${s.M.host}%3Fsecret%3D${sec}\n\n  ██▀▀▀▀▀██ ▄▀█ ▀▄ ██▀▀▀▀▀██\n  ██ ███ ██ ▀▄▀▄█▀ ██ ███ ██\n  ██▄▄▄▄▄██ █ ▄ █▄ ██▄▄▄▄▄██\n  ▄▄▄ ▄▄▄▄█▀▄█▀ ▄▄ ▄ ▄▄  ▄▄\n  ██▀▀▀▀▀██ ▄█▀▄▀█ ▀▄█▀▄ ██\n  ██▄▄▄▄▄██ ▀ ▄▀ █▄▄▀▀▄█▀▄█\n  (Simulador) Escanea el QR: tu móvil queda listo. Usa el comando "movil" para ver el código.\n\nYour new secret key is: ${sec}\nYour emergency scratch codes are:\n  ${10000000+Math.floor(Math.random()*9e7)}\n  ${10000000+Math.floor(Math.random()*9e7)}`);
  const up=await ask(`Do you want me to update your "${s.home}/.google_authenticator" file? (y/n) `);
  if(!/^y/i.test(up)){ say('Ok, no se ha guardado nada.','m'); return 1; }
  wr(s.M,s.home+'/.google_authenticator',`${sec}\n" ${/^y/i.test(tb)?'TOTP_AUTH':'HOTP_COUNTER 1'}\n" DISALLOW_REUSE\n`,0o400);
  await ask('Do you want to disallow multiple uses of the same authentication\ntoken? (y/n) '); if(/^y/i.test(tb)) await ask('Do you want to increase the time window? (y/n) '); await ask('Do you want to enable rate-limiting? (y/n) '); };

/* ── ssh-keygen / ssh-copy-id / agente ── */
C['ssh-keygen']=async(s,a)=>{ const o={t:'ed25519',b:null,f:null,N:null,C:`${s.user}@${s.M.host}`,R:null,l:false};
  for(let i=0;i<a.length;i++){ const x=a[i]; if(x==='-t') o.t=a[++i]; else if(x==='-b') o.b=+a[++i]; else if(x==='-f') o.f=a[++i]; else if(x==='-N') o.N=a[++i]; else if(x==='-C') o.C=a[++i]; else if(x==='-R') o.R=a[++i]; else if(x==='-l'||x==='-lf'){ o.l=true; if(x==='-lf') o.f=a[++i]; } else if(x==='-q') ; else die(`ssh-keygen: en el laboratorio: -t -b -f -N -C -R -l`); }
  if(o.R){ const kp=o.f||s.home+'/.ssh/known_hosts', L=loc(s,kp); const t=L.M.f[L.p]; if(t==null) die(`do_known_hosts: ${kp}: No such file or directory`); const ls=t.split('\n'); const i=ls.findIndex(l=>l.split(/\s+/)[0].split(',').includes(o.R));
    if(i<0) return; say(`# Host ${o.R} found: line ${i+1}\n${kp} updated.\nOriginal contents retained as ${kp}.old`); wr(L.M,L.p+'.old',t); wr(L.M,L.p,ls.filter((l,j)=>j!==i).join('\n')); return; }
  if(o.l){ const L=loc(s,o.f||''); const tk=tokIn(readF(L,`${o.f}`)); if(!tk) die(`${o.f} is not a key file.`); const k=E.keys[tk]; say(`${k.bits||256} ${fp(tk)} ${k.comment} (${k.type.toUpperCase()})`); return; }
  if(!PRE[o.t]) die(`unknown key type ${o.t}`); const def=s.home+'/.ssh/id_'+o.t;
  say(`Generating public/private ${o.t} key pair.`);
  let path=o.f?norm(s.cwd,o.f):null; if(!path){ const v=await ask(`Enter file in which to save the key (${def}): `); path=v.trim()?norm(s.cwd,tilde(s,v.trim())):def; }
  if(!isDir(s.M,dirname(path))){ if(dirname(path)===s.home+'/.ssh'){ mkdirp(s.M,dirname(path)); s.M.mode[dirname(path)]=0o700; say(`Created directory '${dirname(path)}'.`); } else die(`Saving key "${path}" failed: No such file or directory`); }
  if(isFile(s.M,path)){ const v=await ask(`${path} already exists.\nOverwrite (y/n)? `); if(!/^y/i.test(v)) return 1; }
  let pass=o.N; if(pass==null){ for(;;){ const p1=await ask('Enter passphrase (empty for no passphrase): ',true); const p2=await ask('Enter same passphrase again: ',true); if(p1===p2){ pass=p1; break; } say('Passphrases do not match.  Try again.'); } }
  const bits=o.t==='rsa'?(o.b||3072):o.t==='ecdsa'?256:256; const tok=mkKey(s.M,path,o.t,o.C,pass,bits);
  say(`Your identification has been saved in ${path}\nYour public key has been saved in ${path}.pub\nThe key fingerprint is:\n${fp(tok)} ${o.C}\nThe key's randomart image is:\n${art(tok,o.t==='rsa'?`RSA ${bits}`:o.t==='ecdsa'?'ECDSA 256':'ED25519 256')}`); };
C['ssh-copy-id']=async(s,a)=>{ const o=sshArgs(a,'ssh-copy-id'); const d=o.rest[0]; if(!d) die('Usage: /usr/bin/ssh-copy-id [-h|-?|-f|-n|-s|-x] [-i [identity_file]] [-p port] [-F alternative ssh_config file] [-t target_path] [[-o <ssh -o options>] ...] [user@]hostname');
  let pub=o.ids[0]?tilde(s,o.ids[0]):null; if(pub&&!pub.endsWith('.pub')) pub+='.pub';
  if(!pub){ pub=['id_ed25519','id_ecdsa','id_rsa'].map(n=>s.home+'/.ssh/'+n+'.pub').find(p=>isFile(s.M,p)); if(!pub) die('/usr/bin/ssh-copy-id: ERROR: No identities found'); }
  if(!isFile(s.M,pub)) die(`/usr/bin/ssh-copy-id: ERROR: failed to open ID file '${pub.replace(/\.pub$/,'')}': No such file or directory`);
  say(`/usr/bin/ssh-copy-id: INFO: Source of key(s) to be installed: "${pub}"`); const line=s.M.f[pub].trim(), tok=tokIn(line);
  say('/usr/bin/ssh-copy-id: INFO: attempting to log in with the new key(s), to filter out any that are already installed');
  const sd=splitDest(d); const c=sshCfg(s,sd.host); const user=sd.user||o.user||c.user||s.user;
  const pre=connectPreview(s,sd.host,user); if(pre&&pre.includes(tok)){ say('\n/usr/bin/ssh-copy-id: WARNING: All keys were skipped because they already exist on the remote system.\n\t\t(if you think this is a mistake, you may want to use -f option)\n'); return; }
  say('/usr/bin/ssh-copy-id: INFO: 1 key(s) remain to be installed -- if you are prompted now it is to install the new keys');
  const cn=await sshConnect(s,{user:sd.user||o.user,host:sd.host,port:o.port,ids:[],o:o.o,jump:o.jump});
  const T=cn.T, h=T.users[cn.user].home; mkdirp(T,h+'/.ssh'); T.mode[h+'/.ssh']=0o700; const ak=T.f[h+'/.ssh/authorized_keys']||''; wr(T,h+'/.ssh/authorized_keys',ak+(ak&&!ak.endsWith('\n')?'\n':'')+line+'\n',0o600);
  say(`\nNumber of key(s) added: 1\n\nNow try logging into the machine, with:   "ssh ${o.port?`-p '${o.port}' `:''}'${d}'"\nand check to make sure that only the key(s) you wanted were added.\n`); };
function connectPreview(s,host,user){ const c=sshCfg(s,host), r=resolveName(s.M,c.hostname||host); if(!r||!r.T) return null; const U=r.T.users[user]; return U?r.T.f[U.home+'/.ssh/authorized_keys']:null; }
C['ssh-agent']=(s,a)=>{ if(a.includes('-k')){ if(!s.agentOn) die('SSH_AGENT_PID not set, cannot kill agent'); kill(E.procs.filter(p=>p.agent)); s.agentOn=false; say('unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid 2431 killed;'); return; }
  const pid=E.pid++; if(!s.M.agent){ s.M.agent={keys:[]}; E.procs.push({pid,M:s.M,user:s.user,cmd:'ssh-agent -s',agent:true}); }
  if(a.includes('--eval')){ s.agentOn=true; E.flags.agent=true; say(`Agent pid ${pid}`); return; }
  say(`SSH_AUTH_SOCK=/tmp/ssh-XXXXk2Lp/agent.${pid}; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=${pid}; export SSH_AGENT_PID;\necho Agent pid ${pid};`); say('(Así solo se imprimen las variables. Para que la terminal las use: eval $(ssh-agent -s))','m'); };
C['ssh-add']=async(s,a)=>{ const ag=s.agent||(s.agentOn?s.M.agent:null); if(!ag) die('Could not open a connection to your authentication agent.');
  if(a.includes('-l')||a.includes('-L')){ if(!ag.keys.length){ say('The agent has no identities.'); return 1; } ag.keys.forEach(k=>{ const K=E.keys[k.tok]; say(a.includes('-L')?pubLine(k.tok):`${K.bits||256} ${fp(k.tok)} ${K.comment} (${K.type.toUpperCase()})`); }); E.flags.listed=true; return; }
  if(a.includes('-D')){ ag.keys=[]; say('All identities removed.'); return; }
  if(a.includes('-d')){ const p=norm(s.cwd,a[a.indexOf('-d')+1]||s.home+'/.ssh/id_ed25519'); const tk=tokIn(s.M.f[p]||s.M.f[p+'.pub']); ag.keys=ag.keys.filter(k=>k.tok!==tk); say(`Identity removed: ${p} (${tk?E.keys[tk].comment:''})`); return; }
  const ps=a.filter(x=>!x.startsWith('-')); const files=ps.length?ps.map(p=>norm(s.cwd,p)):['id_rsa','id_ecdsa','id_ed25519'].map(n=>s.home+'/.ssh/'+n).filter(p=>isFile(s.M,p));
  if(!files.length) return 1;
  for(const p of files){ if(!isFile(s.M,p)) die(`${p}: No such file or directory`); if(modeOf(s.M,p)&0o077) die(`@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @\n@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\nPermissions 0${modeOf(s.M,p).toString(8)} for '${p}' are too open.`);
    const tk=tokIn(s.M.f[p]); const K=E.keys[tk]; if(K.pass){ let ok=false; for(let i=0;i<3&&!ok;i++){ const v=await ask(`Enter passphrase for ${p}: `,true); ok=v===K.pass; if(!ok) say('Bad passphrase, try again for '+p+': ','e'); } if(!ok) return 1; }
    if(!ag.keys.some(k=>k.tok===tk)) ag.keys.push({tok:tk}); E.flags.added=true; say(`Identity added: ${p} (${K.comment})`); } };

/* ── ssh ── */
C.ssh=async(s,a,stdin)=>{ const o=sshArgs(a,'ssh'); const d=o.rest[0]; if(!d) die('usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]\n           [-i identity_file] [-J destination] [-L address] [-l login_name]\n           [-o option] [-p port] [-R address] [-w local_tun[:remote_tun]] destination [command [argument ...]]');
  const sd=splitDest(d), cmd=o.rest.slice(1).join(' ');
  o.L.forEach(v=>fwdSpec(v,3,'local')); o.R.forEach(v=>fwdSpec(v,3,'remote')); o.D.forEach(v=>{ if(!(+v.split(':').pop()>0)) die(`Bad dynamic forwarding specification '${v}'`+(FLAGS.test(v)?`\n(Simulador) -D se queda con "${v}" como puerto. Escribe -${v}D 1080 o -${v.split('').join(' -')} -D 1080.`:'')); }); // como el ssh real: antes de conectar
  if(o.w&&s.user!=='root'){ say('Tunnel device open failed.\nCould not request tunnel forwarding.','e'); }
  const cn=await sshConnect(s,{user:sd.user||o.user,host:sd.host,port:o.port,ids:o.ids,o:o.o,jump:o.jump,X:o.X,A:o.A});
  const T=cn.T, rs=sess(T,cn.user,{x11:o.X&&T.eff.x11forwarding==='yes',agent:o.A&&T.eff.allowagentforwarding==='yes'?(s.agent||(s.agentOn?s.M.agent:null)):null,remote:true,label:sd.host});
  if(o.X&&T.eff.x11forwarding!=='yes') say('X11 forwarding request failed on channel 0','e');
  const tuns=[];
  for(const v of o.L){ const f=fwdSpec(v,3,'local'), bind=f.bind||'127.0.0.1'; if(listeners(s.M).some(l=>l.port===f.port)){ say(`bind [${bind}]:${f.port}: Address already in use\nchannel_setup_fwd_listener_tcpip: cannot listen to port: ${f.port}\nCould not request local forwarding.`,'e'); continue; }
    tuns.push({type:'L',on:s.M,bind,port:f.port,dHost:f.dHost,dPort:f.dPort,cli:s.M,srv:T,spec:v}); }
  for(const v of o.R){ const f=fwdSpec(v,3,'remote'); const gp=T.eff.gatewayports; const bind=gp==='yes'?'0.0.0.0':gp==='clientspecified'&&f.bind?f.bind:'127.0.0.1';
    if(T.eff.allowtcpforwarding==='no'||T.eff.allowtcpforwarding==='local'||listeners(T).some(l=>l.port===f.port)){ say(`Warning: remote port forwarding failed for listen port ${f.port}`,'e'); continue; }
    tuns.push({type:'R',on:T,bind,port:f.port,dHost:f.dHost,dPort:f.dPort,cli:s.M,srv:T,spec:v}); }
  for(const v of o.D){ const p=v.split(':'), port=+p[p.length-1], bind=p.length>1?p[0]:'127.0.0.1'; if(listeners(s.M).some(l=>l.port===port)){ say(`bind [127.0.0.1]:${port}: Address already in use\nCould not request local forwarding.`,'e'); continue; } tuns.push({type:'D',on:s.M,bind:bind==='*'?'0.0.0.0':bind,port,cli:s.M,srv:T,spec:v}); }
  let tunW=false; if(o.w){ if(s.user==='root'&&cn.user==='root'&&['yes','point-to-point'].includes(T.eff.permittunnel)){ s.M.links.tun0={addr:null,peer:null,up:false}; T.links.tun0={addr:null,peer:null,up:false}; tunW=true; E.flags.tunW=true; }
    else if(s.user==='root') say('Tunnel forwarding failed: '+(cn.user!=='root'?'remote user is not root (no puede crear tun0)':'PermitTunnel no en el servidor'),'e'); }
  E.tuns.push(...tuns);
  const bg=o.N||o.f||tunW&&!cmd;
  if(bg){ if(o.N&&!o.f) say('(Simulador) Sin -f la terminal se quedaría bloqueada aquí hasta Ctrl+C; el laboratorio deja la conexión en segundo plano.','m');
    const p={pid:E.pid++,M:s.M,user:s.user,cmd:'ssh '+a.join(' '),tuns,tunW}; E.procs.push(p); return; }
  if(cmd){ const prev=E.stack; const code=await runLine(rs,cmd,stdin); E.tuns=E.tuns.filter(t=>!tuns.includes(t)); return code; }
  banner(T); rs.owner=true; tuns.forEach(t=>t.owner=rs); rs.label=cn.ip===SERVER&&!isIp(sd.host)?sd.host:sd.host; E.stack.push(rs); };

/* ── copias: scp, sftp, rsync, sshfs ── */
function remoteSpec(x){ const m=x.match(/^(?:([^@/]+)@)?([^:/]+):(.*)$/); return m&&!/^[A-Za-z]$/.test(m[2])?{user:m[1]||null,host:m[2],path:m[3]}:null; }
async function endpoint(s,x,o,cache){ const r=remoteSpec(x); if(!r) return {M:s.M,p:norm(s.cwd,x),u:s.user,label:x};
  const k=(r.user||'')+'@'+r.host; if(!cache[k]) cache[k]=await sshConnect(s,{user:r.user,host:r.host,port:o.port,ids:o.ids,o:o.o,jump:o.jump}); const cn=cache[k]; const h=cn.T.users[cn.user].home;
  return {M:cn.T,p:r.path===''?h:norm(h,r.path.replace(/^~\/?/,'')),u:cn.user,label:x,remote:true}; }
C.scp=async(s,a)=>{ const o=sshArgs(a,'scp'); if(o.rest.length<2) die('usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n           [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n           [-P port] [-S program] [-X sftp_option] source ... target');
  const cache={}, D=await endpoint(s,o.rest[o.rest.length-1],o,cache);
  for(const x of o.rest.slice(0,-1)){ const S=await endpoint(s,x,o,cache);
    if(isDir(S.M,S.p)&&!o.r){ say(`scp: ${basename(S.p)}: not a regular file`,'e'); continue; }
    if(!isFile(S.M,S.p)&&!isDir(S.M,S.p)) die(`scp: ${S.remote?S.p:x}: No such file or directory`);
    if(!canR(S)) die(`scp: ${S.p}: Permission denied`);
    let dp=isDir(D.M,D.p)?D.p+'/'+basename(S.p):D.p; if(!isDir(D.M,dirname(dp))) die(`scp: dest open "${D.p}": No such file or directory`);
    if(!canW({...D,p:dp})) die(`scp: dest open "${dp}": Permission denied`);
    const files=[]; (function walk(p,q){ if(isFile(S.M,p)) files.push([p,q]); else kids(S.M,p).forEach(k=>walk(p+'/'+k,q+'/'+k)); })(S.p,dp);
    if(isDir(S.M,S.p)) mkdirp(D.M,dp);
    files.forEach(([p,q])=>{ wr(D.M,q,S.M.f[p]); const n=(S.M.f[p]||'').length; say(`${basename(p).padEnd(40)} 100%  ${String(n).padStart(4)}    ${(20+n/50).toFixed(1)}KB/s   00:00`); });
    E.copies=(E.copies||[]).concat(files.map(([p,q])=>({tool:'scp',from:S.M.name,to:D.M.name,dst:q}))); } };
C.sftp=async(s,a)=>{ const o=sshArgs(a,'sftp'); const d=o.rest[0]; if(!d) die('usage: sftp [-46AaCfNpqrv] [-B buffer_size] [-b batchfile] [-c cipher]\n          [-D sftp_server_path] [-F ssh_config] [-i identity_file]\n          [-J destination] [-l limit] [-o ssh_option] [-P port]\n          [-R num_requests] [-S program] [-s subsystem | sftp_server]\n          destination');
  const sd=splitDest(d); const cn=await sshConnect(s,{user:sd.user||o.user,host:sd.host,port:o.port,ids:o.ids,o:o.o,jump:o.jump});
  say(`Connected to ${sd.host}.`); E.stack.push({...s,sftp:{T:cn.T,user:cn.user,rcwd:cn.T.users[cn.user].home,label:sd.host}}); };
function sftpCmd(s,argv){ const f=s.sftp, [c,...a]=argv, R=p=>({M:f.T,p:norm(f.rcwd,p||'.'),u:f.user}), Lc=p=>({M:s.M,p:norm(s.cwd,p||'.'),u:s.user});
  try{ switch(c){
    case 'ls': { const L=R(a.filter(x=>!x.startsWith('-'))[0]); if(!isDir(L.M,L.p)) die(`Can't ls: "${L.p}" not found`); const k=kids(L.M,L.p).filter(n=>!n.startsWith('.')||a.some(x=>/a/.test(x))); if(k.length) say(k.join('  ')); break; }
    case 'lls': { const L=Lc(a[0]); const k=kids(L.M,L.p).filter(n=>!n.startsWith('.')); if(k.length) say(k.join('  ')); break; }
    case 'pwd': say(`Remote working directory: ${f.rcwd}`); break;
    case 'lpwd': say(`Local working directory: ${s.cwd}`); break;
    case 'cd': { const L=R(a[0]||f.T.users[f.user].home); if(!isDir(L.M,L.p)) die(`Can't change directory: "${L.p}" is not a directory`); f.rcwd=L.p; break; }
    case 'lcd': { const L=Lc(a[0]||s.home); if(!isDir(L.M,L.p)) die(`Couldn't change local directory to "${a[0]}": No such file or directory`); s.cwd=L.p; break; }
    case 'mkdir': { const L=R(a[0]); if(!canW(L)) die(`remote mkdir "${L.p}": Permission denied`); mkdirp(L.M,L.p); break; }
    case 'put': case 'get': { const up=c==='put', src=(up?Lc:R)(a[0]); if(!a[0]) die(`${c}: missing argument`);
      if(!isFile(src.M,src.p)) die(`${up?'stat':'File'} ${src.p}${up?': No such file or directory':' not found.'}`);
      const dst=(up?R:Lc)(a[1]||basename(src.p)); const dp=isDir(dst.M,dst.p)?dst.p+'/'+basename(src.p):dst.p; if(!canW({...dst,p:dp})) die(`dest open "${dp}": Permission denied`);
      say(up?`Uploading ${a[0]} to ${dp}`:`Fetching ${src.p} to ${a[1]||basename(src.p)}`); wr(dst.M,dp,src.M.f[src.p]); say(`${basename(src.p).padEnd(40)} 100%  ${String(src.M.f[src.p].length).padStart(4)}    31.6KB/s   00:00`);
      E.copies=(E.copies||[]).concat([{tool:'sftp',from:src.M.name,to:dst.M.name,dst:dp}]); break; }
    case 'rm': { const L=R(a[0]); if(!isFile(L.M,L.p)) die(`Couldn't delete file: No such file or directory`); rmPath(L.M,L.p); say(`Removing ${L.p}`); break; }
    case 'help': case '?': say('cd ruta · lcd ruta · ls · lls · pwd · lpwd · mkdir · put local [remoto] · get remoto [local] · rm · quit','m'); break;
    case 'quit': case 'exit': case 'bye': E.stack.pop(); break;
    default: die(`Invalid command.`); }
  }catch(e){ if(!(e instanceof Fail)) throw e; say(e.message,'e'); return 1; } return 0; }
C.rsync=async(s,a)=>{ const fl=a.filter(x=>x.startsWith('-')).join(' '), ps=a.filter(x=>!x.startsWith('-')); if(ps.length<2) die('rsync: en el laboratorio: rsync -avz [--delete] origen/ destino/');
  const del=/--delete/.test(fl), dry=/--dry-run|(^|\s)-\w*n/.test(fl); const o={ids:[],o:{}}; const cache={};
  const S=await endpoint(s,ps[0],o,cache), D=await endpoint(s,ps[1],o,cache);
  if(!isDir(S.M,S.p)&&!isFile(S.M,S.p)) die(`rsync: [sender] link_stat "${S.p}" failed: No such file or directory (2)`);
  if(isDir(S.M,S.p)&&!/(^|\s)-\w*[ar]/.test(fl)) { say(`skipping directory ${basename(S.p)}`); return; }
  const target=ps[0].endsWith('/')||isFile(S.M,S.p)?D.p:D.p+'/'+basename(S.p);
  if(!isDir(D.M,dirname(target))&&!isDir(D.M,target)) die(`rsync: [Receiver] mkdir "${target}" failed: No such file or directory (2)`);
  if(!canW({...D,p:target+'/x'})) die(`rsync: [Receiver] mkdir "${target}" failed: Permission denied (13)`);
  const src={}; (function walk(p,r){ if(isFile(S.M,p)) src[r||basename(p)]=S.M.f[p]; else kids(S.M,p).forEach(k=>walk(p+'/'+k,r?r+'/'+k:k)); })(S.p,'');
  const dst={}; if(isDir(D.M,target)) (function walk(p,r){ if(isFile(D.M,p)) dst[r]=D.M.f[p]; else kids(D.M,p).forEach(k=>walk(p+'/'+k,r?r+'/'+k:k)); })(target,'');
  say('sending incremental file list'); let sent=0; if(!isDir(D.M,target)&&isDir(S.M,S.p)){ say((isDir(S.M,S.p)&&!ps[0].endsWith('/')?basename(S.p)+'/':'./')); if(!dry) mkdirp(D.M,target); }
  if(del) Object.keys(dst).filter(k=>!(k in src)).forEach(k=>{ say('deleting '+k); if(!dry) rmPath(D.M,target+'/'+k); });
  Object.keys(src).sort().forEach(k=>{ if(dst[k]===src[k]) return; say((ps[0].endsWith('/')||isFile(S.M,S.p)?'':basename(S.p)+'/')+k); sent+=src[k].length; if(!dry) wr(D.M,isFile(S.M,S.p)?(isDir(D.M,D.p)?D.p+'/'+basename(S.p):D.p):target+'/'+k,src[k]); });
  const tot=Object.values(src).reduce((n,v)=>n+v.length,0);
  say(`\nsent ${sent+120} bytes  received ${40} bytes  ${(sent+160)/2|0}.00 bytes/sec\ntotal size is ${tot}  speedup is ${(tot/(sent+160)).toFixed(2)}${dry?' (DRY RUN)':''}`);
  if(!dry) E.rsyncs=(E.rsyncs||0)+1; };
C.sshfs=async(s,a)=>{ const ps=a.filter(x=>!x.startsWith('-')); const r=remoteSpec(ps[0]||''); if(!r||!ps[1]) die('usage: sshfs [user@]host:[dir] mountpoint [options]');
  const lp=norm(s.cwd,ps[1]); if(!isDir(s.M,lp)) die(`fuse: bad mount point \`${ps[1]}': No such file or directory`); if(s.M.mounts[lp]) die(`fuse: mountpoint is not empty\nfuse: if you are sure this is safe, use the 'nonempty' mount option`);
  const cn=await sshConnect(s,{user:r.user,host:r.host,ids:[],o:{}}); const rp=r.path?norm(cn.T.users[cn.user].home,r.path):cn.T.users[cn.user].home;
  if(!isDir(cn.T,rp)) die('remote host has disconnected'); s.M.mounts[lp]={M:cn.T,rp,user:cn.user,label:ps[0]}; E.flags.mounted=true; };
C.fusermount3=C.fusermount=(s,a)=>{ if(!a.includes('-u')) die('fusermount3: en el laboratorio usa fusermount3 -u <carpeta>'); const lp=norm(s.cwd,a.filter(x=>x!=='-u')[0]||''); if(!s.M.mounts[lp]) die(`fusermount3: entry for ${lp} not found in /etc/mtab`); delete s.M.mounts[lp]; E.flags.unmounted=true; };
C.umount=(s,a)=>{ needRoot(s,'umount: /home/alumno: must be superuser to unmount.'); delete s.M.mounts[norm(s.cwd,a[0]||'')]; };
C.mount=s=>{ say('/dev/sda2 on / type ext4 (rw,relatime)'); Object.entries(s.M.mounts).forEach(([k,m])=>say(`${m.label} on ${k} type fuse.sshfs (rw,nosuid,nodev,relatime,user_id=1000,group_id=1000)`)); };

/* ── tsocks y sshuttle ── */
C.tsocks=async(s,a,stdin)=>{ const cf=s.M.f['/etc/tsocks.conf']||''; const g=k=>{ const m=cf.match(new RegExp('^\\s*'+k+'\\s*=\\s*(\\S+)','m')); return m?m[1]:null; };
  const srv=g('server'), port=+(g('server_port')||1080), type=g('server_type'); const locals=[...cf.matchAll(/^\s*local\s*=\s*([\d.]+)\/([\d.]+)/gm)].map(m=>{ const bits=m[2].split('.').map(Number).reduce((n,o)=>n+((o>>>0).toString(2).match(/1/g)||[]).length,0); return m[1]+'/'+bits; });
  const r=connect(s.M,srv||'0.0.0.0',port); if(!r.ok||!r.socks) die(`(tsocks) no se pudo conectar con el proxy SOCKS ${srv}:${port} (revisa server/server_port y que el túnel ssh -D esté abierto)`);
  if(type!=='5') say(`(Simulador) server_type = ${type}: SOCKS4 no resuelve nombres por el proxy; para ssh -D usa server_type = 5.`,'y');
  const via=r.socks.srv; const [cmd,...rest]=a;
  if(cmd==='curl'){ let url=rest.find(x=>!x.startsWith('-')); const u=urlOf(url||''); const ip=resolveName(s.M,u.host); if(ip&&locals.some(n=>inCidr(ip.ip,n))) return C.curl(s,rest); E.flags.tsocks=true; return doCurl(s,url,via); }
  if(cmd==='nc'||cmd==='netcat'||cmd==='ssh'||cmd==='mysql'){ if(cmd!=='nc'&&cmd!=='netcat') die('(Simulador) con tsocks prueba curl o nc'); const [h,p]=rest.filter(x=>!x.startsWith('-')); const ip=resolveName(s.M,h);
    if(ip&&locals.some(n=>inCidr(ip.ip,n))) return C.nc(s,rest); const c=connect(via,h,+p); if(!c.ok) die(cerr(c,h,p,'nc')); E.flags.tsocks=true; E.seen.push({nc:h+':'+p,from:s.M.name,via:via.name,svc:c.svc&&c.svc.name}); say(`Connection to ${h} ${p} port [tcp/${({22:'ssh',80:'http'})[p]||'*'}] succeeded!`); return; }
  die('(Simulador) con tsocks prueba curl o nc'); };
C.sshuttle=async(s,a)=>{ if(s.user!=='root'){ const U=s.M.users[s.user]; if(!s.sudo){ const v=await ask('[local sudo] Password: ',true); if(v!==U.pass) die('sudo: 1 incorrect password attempt\nc : fatal: [local sudo] Password: failed'); s.sudo=true; } }
  let dns=false, remote=null, nets=[], excl=[]; for(let i=0;i<a.length;i++){ const x=a[i]; if(x==='--dns') dns=true; else if(x==='-r'||x==='--remote') remote=a[++i]; else if(x==='-x'||x==='--exclude') excl.push(a[++i]); else if(!x.startsWith('-')) nets.push(x); }
  if(!remote||!nets.length) die('usage: sshuttle [-l [ip:]port] -r [user@]sshserver[:port] <subnets...>');
  if(E.shuttle) die('c : fatal: sshuttle ya está en marcha (ciérralo con sudo killall sshuttle)');
  const sd=splitDest(remote); const cn=await sshConnect(s,{user:sd.user,host:sd.host,ids:[],o:{}});
  nets=nets.map(n=>n.includes('/')?n:n+'/32'); excl=excl.map(n=>n.includes('/')?n:n+'/32');
  E.shuttle={via:cn.T,nets,excl,dns}; E.procs.push({pid:E.pid++,M:s.M,user:'root',cmd:'sshuttle '+a.join(' '),shuttle:true});
  say('c : Connected to server.'); say('(Simulador) sshuttle sigue en primer plano en una terminal real: abre otra terminal para probar. Aquí queda en segundo plano.','m'); };

/* ════════════════ WireGuard ════════════════
   Modelo: cada máquina tiene M.wg = {nombre: interfaz}. Un paquete que la tabla de rutas manda a una interfaz wg
   va al [Peer] cuyas AllowedIPs lo contienen (crypto-routing); el otro extremo solo lo acepta si el origen está en
   las AllowedIPs de SU [Peer] para nosotros. El handshake exige claves cruzadas correctas y que alguien sepa llegar
   al otro (Endpoint IP:puerto UDP, con la redirección del router si la hay). */
const WGKEY=/^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;
function wgKeyFrom(seed){ const B='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'; let h=hash(seed), s='';
  for(let i=0;i<42;i++){ h=Math.imul(h^(h>>>15),2246822519)>>>0; h=(h+Math.imul(i+1,2654435761))>>>0; s+=B[(h>>>7)%64]; }
  h=Math.imul(h^(h>>>13),3266489917)>>>0; return s+'AEIMQUYcgkosw048'[(h>>>5)%16]+'='; }
const wgGen=()=>wgKeyFrom('k'+rnd(32)+Math.random());
const wgPub=k=>k?wgKeyFrom('pub:'+k):null;
const plen=c=>+(c.split('/')[1]??32);
const n2ip=n=>[24,16,8,0].map(b=>Math.floor(n/2**b)%256).join('.');
function cidrNet(c){ const [ip,b]=c.split('/'), bits=b==null?32:+b, n=ip2n(ip); return n2ip(bits?Math.floor(n/2**(32-bits))*2**(32-bits):0)+'/'+bits; }
const isPriv=ip=>inCidr(ip,'10.0.0.0/8')||inCidr(ip,'172.16.0.0/12')||inCidr(ip,'192.168.0.0/16')||inCidr(ip,'100.64.0.0/10');
const validIp=ip=>isIp(ip)&&ip.split('.').every(o=>+o<=255);
const ifMatch=(pat,ifc)=>pat===ifc||(pat&&pat.endsWith('+')&&ifc.startsWith(pat.slice(0,-1)));
function ifaceOf(M,ip){ const i=M.ips.findIndex(x=>sameNet(x,ip)); return i<0?null:i===0?M.iface:'eth'+i; }
function srcFor(M,dev){ if(M.wg[dev]) return wgAddr(M.wg[dev]); if(dev===M.iface) return M.ips[0]; const m=dev.match(/^eth(\d+)$/); return m&&M.ips[+m[1]]||M.ips[0]; }
const wgAddr=W=>W.addr[0]?W.addr[0].split('/')[0]:null;
const wgOwns=(M,ip)=>Object.values(M.wg||{}).some(W=>W.addr.some(a=>a.split('/')[0]===ip));
const own=(M,ip)=>ip==='127.0.0.1'||M.ips.includes(ip)||wgOwns(M,ip);
const wgFull=M=>Object.values(M.wg).find(W=>W.full);
const allW=()=>Object.values(E.M).flatMap(M=>Object.values(M.wg||{}).map(W=>({M,W})));
const short=k=>k?k.slice(0,10)+'…':'(ninguna)';
// ruta elegida para ip: tabla main (wg-quick añade las AllowedIPs) y, con túnel completo, la tabla 51820 para lo que iría por defecto
function wgRoute(M,ip){ const F=wgFull(M); let best=null;
  for(const r of M.routes){ if(F&&r.def) continue; if(inCidr(ip,r.net)&&(!best||plen(r.net)>plen(best.net))) best=r; }
  if(!best&&F) return {net:'0.0.0.0/0',dev:F.name,table:'51820'};
  return best; }
function wgPeerFor(W,ip){ let best=null, bl=-1; for(const P of W.peers) for(const a of P.allowed){ if(a.includes(':')) continue; if(inCidr(ip,a)&&plen(a)>bl){ best=P; bl=plen(a); } } return best; }
// ¿qué interfaz contesta en ip:puerto UDP? (directa, en la LAN o tras una redirección de puertos del router)
function wgAt(ip,port){ for(const x of allW()){ const {M,W}=x;
    if(M.ips.includes(ip)&&W.port===port&&!M.ctrOf) return x;
    if(M.pub===ip){ if(M.udpFwd){ if(M.udpFwd[port]===W.port) return x; } else if(M.pubDirect&&W.port===port) return x; } }
  return null; }
const epReach=(M,ip)=>M.ips.some(x=>sameNet(x,ip))||(!isPriv(ip)&&M.inet);
const seenAs=(A,ip)=>A.ips.some(x=>sameNet(x,ip))?A.ips.find(x=>sameNet(x,ip)):A.pub;
function initiate(A,AW,AP){ const ep=AP.ep; if(!ep) return {ok:false,why:'noep'};
  if(!ep.ip) return {ok:false,why:`no se puede resolver el Endpoint ${ep.host}`};
  if(!epReach(A,ep.ip)) return {ok:false,why:`${A.host} no llega a ${ep.ip}: ${isPriv(ep.ip)?'es una IP privada de otra red (desde fuera hay que usar la IP pública o el nombre DNS del router)':'no tiene salida a Internet'}`};
  const t=wgAt(ep.ip,ep.port);
  if(!t) return {ok:false,why:`nada contesta en ${ep.ip}:${ep.port}/udp: el otro extremo no tiene WireGuard levantado, el puerto no coincide con su ListenPort o falta abrir/redirigir ese puerto UDP`};
  if(wgPub(t.W.priv)!==AP.pub) return {ok:false,why:`la PublicKey del [Peer] en ${A.host} no es la clave pública de ${t.M.host}: el handshake no se completa (¿pegaste otra clave?)`};
  const Q=t.W.peers.find(q=>q.pub===wgPub(AW.priv));
  if(!Q) return {ok:false,why:`${t.M.host} no tiene ningún [Peer] con la clave pública de ${A.host} y descarta el handshake (¿pusiste allí la privada en vez de la pública?)`};
  return {ok:true,N:t.M,W2:t.W,Q}; }
const pairKey=(a,b)=>[a,b].sort().join('|');
function hsSet(k,A,AW,epIp){ const h=E.wgHs[k]||(E.wgHs[k]={ep:{}}); h.t=Date.now(); h.ep[wgPub(AW.priv)]=`${seenAs(A,epIp)}:${AW.port}`; }
// enlace entre M/W y su peer P. passive: solo mirar (wg show), sin generar tráfico salvo keepalive
function wgLink(M,W,P,passive){ if(!W.priv) return {ok:false,why:`${W.name} de ${M.host} no tiene clave privada (PrivateKey)`};
  const mine=wgPub(W.priv), k=pairKey(mine,P.pub);
  const r=(!passive||P.ka)?initiate(M,W,P):{ok:false,why:'noep'};
  if(r.ok){ hsSet(k,M,W,P.ep.ip); return r; }
  const o=allW().find(x=>x.W!==W&&x.W.priv&&wgPub(x.W.priv)===P.pub);
  if(!o) return {ok:false,why:r.why!=='noep'?r.why:`no hay ningún equipo con WireGuard levantado cuya clave pública sea la del [Peer] ${short(P.pub)}`};
  const Q=o.W.peers.find(q=>q.pub===mine);
  if(!Q) return {ok:false,why:`${o.M.host} no tiene un [Peer] con la clave pública de ${M.host}`};
  if(!Q.ep) return {ok:false,why:r.why!=='noep'?r.why:`ninguno de los dos extremos tiene Endpoint: al menos uno debe saber dónde está el otro`};
  const r2=initiate(o.M,o.W,Q); if(!r2.ok) return {ok:false,why:r2.why};
  if(r2.W2!==W) return {ok:false,why:`el Endpoint de ${o.M.host} apunta a otra interfaz`};
  if(!E.wgHs[k]&&!Q.ka) return {ok:false,why:passive?'sin handshake todavía':`${M.host} no tiene Endpoint para este peer y ${o.M.host} aún no ha iniciado el túnel: genera tráfico primero desde ${o.M.host} (por ejemplo un ping) o pon PersistentKeepalive allí`};
  if(!E.wgHs[k]||Q.ka) hsSet(k,o.M,o.W,Q.ep.ip);
  return {ok:true,N:o.M,W2:o.W,Q}; }
function wgCount(M,W,P,L,b){ const a=wgPub(W.priv), z=P.pub; for(const [x,y] of [[a,z],[z,a]]){ const c=E.wgTx[x+'>'+y]||(E.wgTx[x+'>'+y]={rx:0,tx:0}); c.tx+=b; c.rx+=b; } }
// ¿la respuesta de T a src vuelve por N?
function backVia(T,src,N){ const r=wgRoute(T,src); return !!(r&&r.via&&N.ips.includes(r.via)); }
function natOn(N,out,src){ return N.nat.some(n=>(!n.j||n.j==='MASQUERADE')&&(!n.out||ifMatch(n.out,out))&&(!n.src||inCidr(src,n.src))); }
// entrega final desde N (sin más túneles): equipo de su LAN o Internet
function finalHop(N,dst,src){ const out=ifaceOf(N,dst);
  if(out){ const T=Object.values(E.M).find(m=>m.ips.includes(dst)&&!m.ctrOf); if(!T) return {ok:false,why:`no hay ningún equipo con la IP ${dst}`};
    if(src&&!sameNet(src,dst)&&!natOn(N,out,src)&&!backVia(T,src,N)) return {ok:false,why:`${T.host} recibe el paquete, pero su respuesta a ${src} sale por su puerta de enlace (${T.gw||'?'}) y se pierde: falta MASQUERADE en ${N.host} (salida ${out}) o una ruta en ${T.host} hacia esa red vía ${N.ips[N.ips.indexOf(N.ips.find(x=>sameNet(x,dst)))]}`};
    return {ok:true,T,src}; }
  if(!isPriv(dst)){ if(!N.inet) return {ok:false,why:`${N.host} no tiene salida a Internet`};
    if(src&&isPriv(src)&&!N.ips.includes(src)&&!natOn(N,N.iface,src)) return {ok:false,why:`${N.host} reenvía hacia Internet, pero sin MASQUERADE en ${N.iface} la respuesta a ${src} (IP privada) nunca vuelve`};
    return {ok:true,pub:N.pub,T:byIp(dst)||null,src}; }
  return {ok:false,why:`${N.host} no tiene ruta hacia ${dst}: la manda a su puerta de enlace y en Internet las IP privadas no se enrutan`}; }
// N tiene el paquete (origen src) y lo encamina
function fwdFrom(N,dst,src,hop){ if(hop>8) return {ok:false,why:'bucle de enrutamiento'};
  if(own(N,dst)) return {ok:true,T:N,src};
  const rt=wgRoute(N,dst), W=rt&&N.wg[rt.dev];
  if(W){ if(natOn(N,W.name,src)) src=wgAddr(W);
    const P=wgPeerFor(W,dst); if(!P) return {ok:false,why:`la ruta lleva ${dst} a ${W.name} de ${N.host}, pero ningún [Peer] tiene ${dst} en AllowedIPs`};
    const L=wgLink(N,W,P); if(!L.ok) return L;
    if(wgPeerFor(L.W2,src)!==L.Q) return {ok:false,why:`${L.N.host} descarta lo que llega de ${N.host}: el origen ${src} no está en las AllowedIPs de su [Peer] de ${N.host}`};
    wgCount(N,W,P,L,148); E.wgHop=true;
    if(own(L.N,dst)) return {ok:true,T:L.N,src,tun:true};
    if(L.N.sysctl['net.ipv4.ip_forward']!=='1') return {ok:false,why:`${L.N.host} recibe el paquete por ${L.W2.name} pero no lo reenvía: net.ipv4.ip_forward = 0`};
    return fwdFrom(L.N,dst,src,hop+1); }
  if(rt&&rt.via){ const G=Object.values(E.M).find(m=>m!==N&&m.ips.includes(rt.via)&&!m.ctrOf);
    if(G){ if(G.sysctl['net.ipv4.ip_forward']!=='1') return {ok:false,why:`${G.host} recibe el paquete (es la ruta hacia ${dst}) pero no lo reenvía: net.ipv4.ip_forward = 0`};
      return fwdFrom(G,dst,src,hop+1); } }
  return finalHop(N,dst,src); }
// punto de entrada: null si WireGuard (o una ruta por un equipo del laboratorio) no interviene
function wgEntry(M,dst){ if(!M.wg) return null; const rt=wgRoute(M,dst); if(!rt) return null;
  const viaM=rt.via&&!rt.def&&Object.values(E.M).some(m=>m!==M&&m.ips.includes(rt.via));
  if(!M.wg[rt.dev]&&!viaM) return null;
  const src=M.wg[rt.dev]?wgAddr(M.wg[rt.dev]):srcFor(M,rt.dev);
  E.wgHop=false; const d=fwdFrom(M,dst,src,0); d.tun=E.wgHop; if(!d.ok) E.wgWhy=d.why; return d; }

function wgParseConf(t){ const r={iface:{addr:[],dns:[],pre:[],post:[],predown:[],postdown:[]},peers:[],errs:[]}; let sec=null, cur=null;
  for(const raw of String(t||'').split('\n')){ const l=raw.replace(/#.*/,'').trim(); if(!l) continue;
    const sm=l.match(/^\[(\w+)\]$/); if(sm){ sec=sm[1].toLowerCase(); if(sec==='peer'){ cur={pub:null,allowed:[],ep:null,ka:0,psk:null}; r.peers.push(cur); } else if(sec!=='interface') r.errs.push(`Line unrecognized: \`${l}'`); continue; }
    const m=l.match(/^([A-Za-z]+)\s*=\s*(.*)$/); if(!m||!sec){ r.errs.push(`Line unrecognized: \`${l.replace(/\s/g,'')}'`); continue; }
    const k=m[1].toLowerCase(), v=m[2].trim(), bad=()=>r.errs.push(`Line unrecognized: \`${m[1]}=${v.replace(/\s/g,'')}'`);
    const list=()=>v.split(',').map(x=>x.trim()).filter(Boolean);
    if(sec==='interface'){
      if(k==='address') r.iface.addr.push(...list());
      else if(k==='privatekey'){ if(WGKEY.test(v)) r.iface.priv=v; else r.errs.push(`Key is not the correct length or format: \`${v}'`); }
      else if(k==='listenport'){ if(/^\d+$/.test(v)&&+v<65536) r.iface.port=+v; else r.errs.push(`Listen port is neither a valid port number nor a service name: \`${v}'`); }
      else if(k==='dns') r.iface.dns.push(...list()); else if(k==='mtu') r.iface.mtu=+v; else if(k==='table') r.iface.table=v;
      else if(k==='preup') r.iface.pre.push(v); else if(k==='postup') r.iface.post.push(v); else if(k==='predown') r.iface.predown.push(v); else if(k==='postdown') r.iface.postdown.push(v);
      else if(k==='saveconfig'||k==='fwmark') ; else bad(); }
    else { if(k==='publickey'){ if(WGKEY.test(v)) cur.pub=v; else r.errs.push(`Key is not the correct length or format: \`${v}'`); }
      else if(k==='allowedips') for(const x of list()){ if(x.includes(':')){ cur.allowed.push(x); continue; } const mm=x.match(/^(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?$/);
          if(!mm||!validIp(mm[1])||+(mm[2]??32)>32){ r.errs.push(`Unable to parse IP address: \`${x}'`); continue; } cur.allowed.push(cidrNet(mm[1]+'/'+(mm[2]??32))); }
      else if(k==='endpoint'){ const em=v.match(/^(.+):(\d+)$/); if(em) cur.ep={host:em[1],port:+em[2]}; else r.errs.push(`Unable to parse endpoint: \`${v}'`); }
      else if(k==='persistentkeepalive') cur.ka=v==='off'?0:+v; else if(k==='presharedkey') cur.psk=v; else bad(); } }
  return r; }
async function hook(M,cmd,name){ say(`[#] ${cmd.replace(/%i/g,name)}`); return runLine(sess(M,'root',{cwd:'/'}),cmd.replace(/%i/g,name),''); }
// wg-quick up: devuelve true/false (la salida va con say)
async function wgUp(M,arg){ const path=arg.includes('/')?arg:`/etc/wireguard/${arg}.conf`, name=basename(path).replace(/\.conf$/,'');
  if(M.wg[name]) die(`wg-quick: \`${name}' already exists`);
  const FL=loc(sess(M,'root',{cwd:'/'}),path); if(!isFile(FL.M,FL.p)) die(`wg-quick: \`${path}' does not exist`);
  if(modeOf(FL.M,FL.p)&0o007) say(`Warning: \`${path}' is world accessible`,'e');
  const c=wgParseConf(FL.M.f[FL.p]), I=c.iface;
  for(const h of I.pre) if(await hook(M,h,name)) return false;
  say(`[#] ip link add ${name} type wireguard`);
  if(M.noNetAdmin){ say('RTNETLINK answers: Operation not permitted\nUnable to access interface: Protocol not supported','e'); say(`[#] ip link delete dev ${name}`); say(`Cannot find device "${name}"`,'e'); return false; }
  say(`[#] wg setconf ${name} /dev/fd/63`);
  for(const P of c.peers){ if(P.ep){ const r=resolveName(M,P.ep.host); if(!r||r.web) c.errs.push(`Name or service not known: \`${P.ep.host}:${P.ep.port}'`); else P.ep.ip=r.ip; } if(!P.pub) c.errs.push('A peer is missing a public key'); }
  const fail=m=>{ if(m) say(m,'e'); say(`[#] ip link delete dev ${name}`); return false; };
  if(c.errs.length){ c.errs.forEach(e=>say(e,'e')); return fail('Configuration parsing error'); }
  const port=I.port||(40000+hash(name+M.name+(I.priv||''))%20000);
  if(Object.values(M.wg).some(w=>w.port===port)||Object.values(M.ctr||{}).some(x=>x.running&&x.ports.some(p=>p.proto==='udp'&&p.host===port))) return fail('Unable to modify interface: Address already in use');
  // una misma red en dos peers: se la queda el último (como wg)
  c.peers.forEach((P,i)=>P.allowed.forEach(a=>c.peers.slice(0,i).forEach(Q=>Q.allowed=Q.allowed.filter(x=>x!==a))));
  const W={name,priv:I.priv||null,port,addr:[],peers:c.peers,full:false,dns:I.dns,mtu:I.mtu||1420,conf:path,post:I.postdown,predown:I.predown};
  for(const a of I.addr){ if(a.includes(':')){ say(`[#] ip -6 address add ${a} dev ${name}`); continue; }
    const mm=a.match(/^(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?$/); if(!mm||!validIp(mm[1])||+(mm[2]??32)>32) return fail(`Error: any valid prefix is expected rather than "${a}".`);
    const cid=mm[1]+'/'+(mm[2]??32); say(`[#] ip -4 address add ${cid} dev ${name}`); W.addr.push(cid); }
  M.wg[name]=W;
  for(const a of W.addr) if(plen(a)<32) M.routes.push({net:cidrNet(a),dev:name,src:a.split('/')[0],kernel:true,wg:name});
  say(`[#] ip link set mtu ${W.mtu} up dev ${name}`);
  const abort=m=>{ M.routes=M.routes.filter(r=>r.wg!==name); delete M.wg[name]; return fail(m); };
  if(W.dns.length){ say(`[#] resolvconf -a ${name} -m 0 -x`); if(!M.pkgs.has('openresolv')&&!M.pkgs.has('resolvconf')) return abort('/usr/bin/wg-quick: line 32: resolvconf: command not found'); }
  if((I.table||'auto')!=='off'){ const all=[...new Set(W.peers.flatMap(P=>P.allowed).filter(a=>!a.includes(':')))].sort((x,y)=>plen(y)-plen(x));
    for(const a of all){ if(plen(a)===0){ W.full=true; say(`[#] wg set ${name} fwmark 51820\n[#] ip -4 route add 0.0.0.0/0 dev ${name} table 51820\n[#] ip -4 rule add not fwmark 51820 table 51820\n[#] ip -4 rule add table main suppress_prefixlength 0\n[#] sysctl -q net.ipv4.conf.all.src_valid_mark=1\n[#] nft -f /dev/fd/63`); continue; }
      const r=wgRoute(M,a.split('/')[0]); if(r&&r.dev===name&&plen(r.net)<=plen(a)) continue;
      say(`[#] ip -4 route add ${a} dev ${name}`); M.routes.push({net:a,dev:name,link:true,wg:name}); } }
  for(const h of I.post) if(await hook(M,h,name)){ await wgDown(M,name,true); return false; }
  return true; }
async function wgDown(M,name,quiet){ const W=M.wg[name]; if(!W) die(`wg-quick: \`${name}' is not a WireGuard interface`);
  const FL=loc(sess(M,'root',{cwd:'/'}),W.conf); const c=isFile(FL.M,FL.p)?wgParseConf(FL.M.f[FL.p]).iface:{predown:W.predown,postdown:W.post};
  for(const h of c.predown) await hook(M,h,name);
  if(W.full) say('[#] ip -4 rule delete table 51820\n[#] ip -4 rule delete table main suppress_prefixlength 0');
  say(`[#] ip link delete dev ${name}`); if(W.dns.length) say(`[#] resolvconf -d ${name} -f`); if(W.full) say('[#] nft -f /dev/fd/63');
  delete M.wg[name]; M.routes=M.routes.filter(r=>r.wg!==name);
  for(const h of c.postdown) await hook(M,h,name); return true; }
C['wg-quick']=async(s,a)=>{ const [op,arg]=a; if(!op||!arg||!['up','down','strip','save'].includes(op)) die('Usage: wg-quick [ up | down | save | strip ] [ CONFIG_FILE | INTERFACE ]');
  if(s.user!=='root') die(`wg-quick must be run as root. (En el laboratorio, escribe: sudo wg-quick ${op} ${arg})`);
  if(op==='strip'){ const p=arg.includes('/')?arg:`/etc/wireguard/${arg}.conf`; if(!isFile(s.M,p)) die(`wg-quick: \`${p}' does not exist`); say(s.M.f[p].split('\n').filter(l=>!/^\s*(Address|DNS|MTU|Table|PreUp|PostUp|PreDown|PostDown|SaveConfig)\s*=/i.test(l)).join('\n').replace(/\n+$/,'')); return; }
  if(op==='save') die('wg-quick: en el laboratorio no se usa save (SaveConfig): edita el fichero .conf');
  const nm=basename(arg).replace(/\.conf$/,'');
  if(op==='up') return (await wgUp(s.M,arg))?0:1;
  if(s.M.wg[nm]&&s.M.wg[nm].svc) s.M.wg[nm].svc=false;
  return (await wgDown(s.M,nm))?0:1; };
C['wg-quick'].pkg='wireguard-tools';
function agoTxt(t){ const x=Math.max(1,Math.round((Date.now()-t)/1000)); return x<60?`${x} second${x>1?'s':''} ago`:`${Math.floor(x/60)} minute${x>=120?'s':''}, ${x%60} second${x%60!==1?'s':''} ago`; }
const bytes=n=>n<1024?`${n} B`:`${(n/1024).toFixed(2)} KiB`;
function wgShow(M,W,o={}){ const L=[`interface: ${W.name}`]; if(W.priv){ L.push(`  public key: ${wgPub(W.priv)}`,'  private key: (hidden)'); } L.push(`  listening port: ${W.port}`);
  if(W.full) L.push('  fwmark: 0xca6c');
  const mine=wgPub(W.priv);
  for(const P of W.peers){ L.push('',`peer: ${P.pub}`); if(P.psk) L.push('  preshared key: (hidden)');
    let lk=W.priv?wgLink(M,W,P,true):{ok:false}; const h=E.wgHs[pairKey(mine,P.pub)];
    const ep=P.ep?`${P.ep.ip||P.ep.host}:${P.ep.port}`:h&&lk.ok?h.ep[P.pub]:null; if(ep) L.push(`  endpoint: ${ep}`);
    L.push(`  allowed ips: ${P.allowed.length?P.allowed.join(', '):'(none)'}`);
    if(lk.ok&&h){ L.push(`  latest handshake: ${agoTxt(h.t)}`); const c=E.wgTx[mine+'>'+P.pub]||{rx:0,tx:0}; const k=P.ka?2:1; L.push(`  transfer: ${bytes(c.rx+92*k)} received, ${bytes(c.tx+148*k)} sent`); }
    if(P.ka) L.push(`  persistent keepalive: every ${P.ka} seconds`); }
  return L.join('\n'); }
C.wg=async(s,a,stdin)=>{ const op=a[0]||'show', M=s.M;
  if(op==='genkey'||op==='genpsk'){ say(wgGen()); return; }
  if(op==='pubkey'){ const k=(stdin||'').trim(); if(!WGKEY.test(k)) die('wg: Key is not the correct length or format'); say(wgPub(k)); return; }
  if(op==='--help'||op==='help') { say('Usage: wg <cmd> [<args>]\n\nAvailable subcommands:\n  show: Shows the current configuration and device information\n  showconf: Shows the current configuration of a given WireGuard interface, for use with `setconf\'\n  set: Change the current configuration, add peers, remove peers, or change peers\n  genkey: Generates a new private key and writes it to stdout\n  pubkey: Reads a private key from stdin and writes a public key to stdout'); return; }
  if(s.user!=='root') die('Unable to access interface: Operation not permitted');
  if(op==='show'){ const n=a[1]; const Ws=n&&n!=='all'&&n!=='interfaces'?[M.wg[n]]:Object.values(M.wg);
    if(n==='interfaces'){ say(Object.keys(M.wg).join(' ')); return; }
    if(n&&n!=='all'&&!M.wg[n]) die(`Unable to access interface: No such device`);
    if(a[2]==='latest-handshakes'){ const W=Ws[0]; W.peers.forEach(P=>{ const h=E.wgHs[pairKey(wgPub(W.priv),P.pub)]; say(`${P.pub}\t${h&&wgLink(M,W,P,true).ok?Math.floor(h.t/1000):0}`); }); return; }
    if(a[2]==='allowed-ips'){ Ws[0].peers.forEach(P=>say(`${P.pub}\t${P.allowed.join(' ')}`)); return; }
    if(a[2]==='public-key'){ say(wgPub(Ws[0].priv)||'(none)'); return; }
    say(Ws.map(W=>wgShow(M,W)).join('\n\n')); return; }
  if(op==='showconf'){ const W=M.wg[a[1]]; if(!W) die('Unable to access interface: No such device'); say(`[Interface]\nListenPort = ${W.port}${W.priv?'\nPrivateKey = '+W.priv:''}`); W.peers.forEach(P=>say(`\n[Peer]\nPublicKey = ${P.pub}\nAllowedIPs = ${P.allowed.join(', ')}${P.ep?`\nEndpoint = ${P.ep.ip||P.ep.host}:${P.ep.port}`:''}${P.ka?`\nPersistentKeepalive = ${P.ka}`:''}`)); return; }
  if(op==='set'){ const W=M.wg[a[1]]; if(!W) die('Unable to modify interface: No such device');
    for(let i=2;i<a.length;i++){ const x=a[i];
      if(x==='private-key'){ const L=loc(s,a[++i]); const k=readF(L,a[i]).trim(); if(!WGKEY.test(k)) die('Key is not the correct length or format'); W.priv=k; }
      else if(x==='listen-port') W.port=+a[++i];
      else if(x==='fwmark') i++;
      else if(x==='peer'){ const pk=a[++i]; if(!WGKEY.test(pk)) die(`Key is not the correct length or format: \`${pk}'`); let P=W.peers.find(p=>p.pub===pk);
        if(a[i+1]==='remove'){ W.peers=W.peers.filter(p=>p!==P); i++; continue; }
        if(!P){ P={pub:pk,allowed:[],ep:null,ka:0}; W.peers.push(P); }
        for(;i+1<a.length&&a[i+1]!=='peer';){ const kk=a[++i], v=a[++i];
          if(kk==='allowed-ips') P.allowed=v.split(',').map(y=>cidrNet(y.includes('/')?y:y+'/32'));
          else if(kk==='endpoint'){ const em=v.match(/^(.+):(\d+)$/); const r=em&&resolveName(M,em[1]); if(!r) die(`Name or service not known: \`${v}'`); P.ep={host:em[1],port:+em[2],ip:r.ip}; }
          else if(kk==='persistent-keepalive') P.ka=+v; else die(`Invalid argument: ${kk}`); } }
      else die(`Invalid argument: ${x}`); }
    return; }
  die(`Invalid subcommand: \`${op}'`); };
C.wg.pkg='wireguard-tools';
C.umask=(s,a)=>{ if(!a[0]){ say(('0000'+(s.umask??0o022).toString(8)).slice(-4)); return; } if(!/^[0-7]{3,4}$/.test(a[0])) die(`bash: umask: ${a[0]}: octal number out of range`); s.umask=parseInt(a[0],8); };

/* systemd: wg-quick@IF y docker */
async function capRun(fn){ const buf=[], prev=E.cap, pa=E.capAll; E.cap=buf; E.capAll=true; let ok=false;
  try{ ok=await fn(); }catch(e){ if(!(e instanceof Fail)) throw e; if(e.message) buf.push(e.message+'\n'); ok=false; } finally{ E.cap=prev; E.capAll=pa; }
  return {ok,txt:buf.join('')}; }
async function svcStart(M,name){ const u='wg-quick@'+name; let r;
  if(M.wg[name]) r={ok:false,txt:`wg-quick: \`${name}' already exists\n`}; else r=await capRun(()=>wgUp(M,name));
  if(r.ok) M.wg[name].svc=true; (M.wgLog||(M.wgLog={}))[name]={ok:r.ok,txt:r.txt,t:Date.now(),pid:E.pid++}; return r.ok; }
async function wgSvc(s,op,unit,now){ const M=s.M, name=unit.replace(/^wg-quick@/,'').replace(/\.service$/,''), u='wg-quick@'+name;
  if(!M.pkgs.has('wireguard-tools')) die(op==='status'?`Unit ${u}.service could not be found.`:`Failed to ${op} unit: Unit file ${u}.service does not exist.`);
  const W=M.wg[name], lg=(M.wgLog||{})[name];
  if(op==='status'){ const act=W&&W.svc?'active (exited)':lg&&!lg.ok?'failed (Result: exit-code)':'inactive (dead)';
    say(`${W&&W.svc?'●':lg&&!lg.ok?'×':'○'} ${u}.service - WireGuard via wg-quick(8) for ${name}\n     Loaded: loaded (/lib/systemd/system/wg-quick@.service; ${M.enabled.has(u)?'enabled':'disabled'}; vendor preset: enabled)\n     Active: ${act}${lg?' since Thu 2026-11-19 09:41:07 UTC':''}\n       Docs: man:wg-quick(8)\n             man:wg(8)\n             https://www.wireguard.com/`,act.startsWith('failed')?'e':'');
    if(lg){ say(`    Process: ${lg.pid} ExecStart=/usr/bin/wg-quick up ${name} (code=exited, status=${lg.ok?'0/SUCCESS':'1/FAILURE'})`); lg.txt.replace(/\n$/,'').split('\n').forEach(l=>say(`Nov 19 09:41:07 ${M.host} wg-quick[${lg.pid}]: ${l}`)); }
    return act.startsWith('active')?0:3; }
  if(op==='is-enabled'){ say(M.enabled.has(u)?'enabled':'disabled'); return M.enabled.has(u)?0:1; }
  if(op==='is-active'){ say(W&&W.svc?'active':lg&&!lg.ok?'failed':'inactive'); return W&&W.svc?0:3; }
  needRoot(s,`Failed to ${op} ${u}.service: Access denied\nSee system logs and 'systemctl status ${u}.service' for details.`);
  const job=()=>die(`Job for ${u}.service failed because the control process exited with error code.\nSee "systemctl status ${u}.service" and "journalctl -xeu ${u}.service" for details.`);
  if(op==='enable'||op==='disable'){ if(op==='enable'){ if(!M.enabled.has(u)) say(`Created symlink /etc/systemd/system/multi-user.target.wants/${u}.service → /lib/systemd/system/wg-quick@.service.`); M.enabled.add(u); }
      else { if(M.enabled.has(u)) say(`Removed /etc/systemd/system/multi-user.target.wants/${u}.service.`); M.enabled.delete(u); }
    if(now) return wgSvc(s,op==='enable'?'start':'stop',u); return; }
  if(op==='stop'){ if(W&&W.svc) await capRun(()=>wgDown(M,name)); return; }
  if(op==='start'){ if(W&&W.svc) return; if(!(await svcStart(M,name))) job(); return; }
  if(op==='restart'||op==='reload'){ if(W&&W.svc) await capRun(()=>wgDown(M,name)); if(!(await svcStart(M,name))) job(); return; }
  die(`systemctl: en el laboratorio: start | stop | restart | status | enable [--now] | disable`); }
C.journalctl=(s,a)=>{ const i=a.findIndex(x=>/^-\w*u$/.test(x)||x==='--unit'); const u=(i>=0?a[i+1]:'')||''; const name=u.replace(/^wg-quick@/,'').replace(/\.service$/,'');
  if(!/^wg-quick@/.test(u)){ say('-- No entries --'); return; } const lg=(s.M.wgLog||{})[name]; if(!lg){ say('-- No entries --'); return; }
  say(`Nov 19 09:41:07 ${s.M.host} systemd[1]: Starting WireGuard via wg-quick(8) for ${name}...`); lg.txt.replace(/\n$/,'').split('\n').forEach(l=>say(`Nov 19 09:41:07 ${s.M.host} wg-quick[${lg.pid}]: ${l}`));
  say(lg.ok?`Nov 19 09:41:07 ${s.M.host} systemd[1]: Finished WireGuard via wg-quick(8) for ${name}.`:`Nov 19 09:41:07 ${s.M.host} systemd[1]: wg-quick@${name}.service: Main process exited, code=exited, status=1/FAILURE\nNov 19 09:41:07 ${s.M.host} systemd[1]: Failed to start WireGuard via wg-quick(8) for ${name}.`,lg.ok?'':'e'); };

/* reinicio: se pierde todo lo que no sea persistente */
async function bootMachine(M){ for(const n of Object.keys(M.wg)){ delete M.wg[n]; } M.routes=M.routes.filter(r=>!r.wg&&!r.user); M.nat=[]; M.fwd=[]; M.wgLog={};
  M.sysctl['net.ipv4.ip_forward']='0'; for(const f of ['/etc/sysctl.conf',...Object.keys(M.f).filter(f=>/^\/etc\/sysctl\.d\/.+\.conf$/.test(f)).sort()]) for(const l of (M.f[f]||'').split('\n')){ const m=l.replace(/#.*/,'').match(/^\s*([\w.]+)\s*=\s*(\S+)/); if(m) M.sysctl[m[1]]=m[2]; }
  E.procs=E.procs.filter(p=>p.M!==M);
  for(const c of Object.values(M.ctr||{})){ const was=c.running; c.running=false; const cm=E.M[c.mach]; if(cm){ cm.wg={}; cm.routes=cm.routes.filter(r=>!r.wg); cm.nat=[]; }
    if(c.restart==='always'||(c.restart==='unless-stopped'&&!c.stopped)||(c.restart==='on-failure'&&false)) await ctrStart(M,c,true); else if(was) c.stopped=true; }
  for(const u of M.enabled) if(u.startsWith('wg-quick@')) await svcStart(M,u.slice(9)); }
C.reboot=async(s,a)=>{ needRoot(s,'Failed to set wall message, ignoring: Interactive authentication required.\nFailed to reboot system via logind: Interactive authentication required.\nFailed to open initctl fifo: Permission denied\nFailed to talk to init daemon.');
  const M=s.M; if(M===E.M.pc) die('(Simulador) No reinicies tu PC: el laboratorio se perdería. Reinicia los equipos remotos.');
  if(M.ctrOf) die('System has not been booted with systemd as init system (PID 1). Can\'t operate.');
  const i=E.stack.findIndex(x=>x.M===M); if(i>0){ const lbl=E.stack[i].label||M.host; E.stack.length=i; E.tuns=E.tuns.filter(t=>t.on!==M&&t.srv!==M); E.out.push({s:`Connection to ${lbl} closed by remote host.\nConnection to ${lbl} closed.\n`,c:''}); }
  await bootMachine(M); (E.flags.reboot||(E.flags.reboot={}))[M.name]=E.seen.length;
  E.out.push({s:`(Simulador) ${M.host} se ha reiniciado (unos 40 s en la realidad). Vuelve a entrar con ssh para comprobar qué ha arrancado solo.\n`,c:'m'}); };
C.shutdown=(s,a)=>{ if(a.includes('-r')) return C.reboot(s,a); die('(Simulador) en el laboratorio solo se permite reiniciar: sudo reboot'); };

/* ═══ Docker (imagen lscr.io/linuxserver/wireguard) ═══ */
const unq=v=>v==null?v:String(v).trim().replace(/^(["'])(.*)\1$/,'$2');
function yparse(t){ const root={}; const st=[{ind:-1,ctr:()=>root,set:()=>{}}]; let n=0;
  for(const raw of String(t).split('\n')){ n++; if(/^\s*(#.*)?$/.test(raw)) continue;
    if(raw.includes('\t')) throw new Fail(`yaml: line ${n}: found character that cannot start any token`);
    const ind=raw.search(/\S/), l=raw.trim().replace(/\s+#.*$/,'');
    for(;;){ const top=st[st.length-1]; if(st.length<2) break; if(l.startsWith('-')&&ind===top.ind&&(top.ctr()==null||Array.isArray(top.ctr()))) break; if(ind<=top.ind) st.pop(); else break; }
    const f=st[st.length-1];
    if(/^-(\s|$)/.test(l)){ let arr=f.ctr(); if(!Array.isArray(arr)){ if(arr!=null) throw new Fail(`yaml: line ${n}: did not find expected key`); arr=[]; f.set(arr); } arr.push(unq(l.replace(/^-\s*/,''))); continue; }
    const m=l.match(/^([^:]+?):(?:\s+(.*))?$/); if(!m) throw new Fail(`yaml: line ${n}: could not find expected ':'`);
    let o=f.ctr(); if(o==null){ o={}; f.set(o); } if(Array.isArray(o)) throw new Fail(`yaml: line ${n}: did not find expected '-' indicator`);
    const k=unq(m[1]); if(m[2]!=null&&m[2]!==''){ o[k]=unq(m[2]); } else { o[k]=null; st.push({ind,ctr:()=>o[k],set:v=>{ o[k]=v; }}); } }
  return root; }
const kv=x=>x==null?{}:Array.isArray(x)?Object.fromEntries(x.map(y=>{ const i=String(y).indexOf('='); return i<0?[y,'']:[y.slice(0,i),y.slice(i+1)]; })):Object.fromEntries(Object.entries(x).map(([k,v])=>[k,v==null?'':String(v)]));
function portSpec(p){ const m=String(p).match(/^(?:([\d.]+):)?(\d+):(\d+)(?:\/(udp|tcp))?$/); if(!m) throw new Fail(`invalid port specification: "${p}"`); return {host:+m[2],ctr:+m[3],proto:m[4]||'tcp'}; }
function volSpec(s,v,base){ const [h,c]=String(v).split(':'); const hp=h.startsWith('~')?s.home+h.slice(1):h.startsWith('/')?h:norm(base,h); return {host:hp,ctr:c}; }
const IMG=/^(lscr\.io\/)?linuxserver\/wireguard(:[\w.-]+)?$/;
function cw(M,p,t,mode){ const L=loc(sess(M,'root',{cwd:'/'}),p); mkdirp(L.M,dirname(L.p)); wr(L.M,L.p,t,mode); }
const cr=(M,p)=>{ const L=loc(sess(M,'root',{cwd:'/'}),p); return L.M.f[L.p]; };
const QR=`  ██▀▀▀▀▀██ ▄▀▄▀█ ██▀▀▀▀▀██\n  ██ ███ ██ █▀▄ ▀ ██ ███ ██\n  ██▄▄▄▄▄██ ▄ █ █ ██▄▄▄▄▄██\n  ▄▄ ▀▄▄▄▄▀█▀▄▀▄▄▀▄▄ ▀▄▄▄\n  ██▀▀▀▀▀██ ▀▄█▄▀ ▄█▀▀█▄▀█\n  ██▄▄▄▄▄██ █▀ ▄▀█▄ ▀▄▄▀█`;
// arranque del contenedor: genera configuración (si cambió el entorno) y levanta wg0 dentro
async function lsio(H,c,cm){ const log=[], env=c.env, L=s=>log.push(s);
  L('[migrations] started\n[migrations] no migrations found\n───────────────────────────────────────\n      ██╗     ███████╗██╗ ██████╗\n      ██║     ██╔════╝██║██╔═══██╗\n      ██║     ███████╗██║██║   ██║\n      ██║     ╚════██║██║██║   ██║\n      ███████╗███████║██║╚██████╔╝\n      ╚══════╝╚══════╝╚═╝ ╚═════╝\n   Brought to you by linuxserver.io\n───────────────────────────────────────\nUser UID:    '+(env.PUID||'911')+'\nUser GID:    '+(env.PGID||'911')+'\n───────────────────────────────────────');
  if(!env.PEERS){ L('**** Client mode selected. ****'); if(!cr(cm,'/config/wg_confs/wg0.conf')){ L('**** No client conf found. Provide your own client conf as "/config/wg_confs/wg0.conf" and restart the container. ****\n[ls.io-init] done.'); return log.join('\n'); } }
  else { const url=env.SERVERURL&&env.SERVERURL!=='auto'?env.SERVERURL:H.pub, port=env.SERVERPORT||'51820', sub=(env.INTERNAL_SUBNET||'10.13.13.0').replace(/\.\d+(\/\d+)?$/,''), allowed=env.ALLOWEDIPS||'0.0.0.0/0, ::/0', dns=env.PEERDNS&&env.PEERDNS!=='auto'?env.PEERDNS:`${sub}.1`;
    const peers=/^\d+$/.test(env.PEERS)?Array.from({length:+env.PEERS},(_,i)=>'peer'+(i+1)):env.PEERS.split(',').map(x=>x.trim()).filter(Boolean).map(x=>/^[a-zA-Z0-9]+$/.test(x)?'peer_'+x:null);
    if(peers.includes(null)){ L('**** PEERS var contains non-alphanumeric peer names: only letters and numbers are allowed ****'); return log.join('\n'); }
    L(`**** Server mode is selected ****\n**** External server address is set to ${url} ****\n**** External server port is set to ${port}. Make sure that port is properly forwarded to port 51820 inside this container ****\n**** Internal subnet is set to ${sub}.0 ****\n**** AllowedIPs for peers ${allowed} ****`);
    L(env.PEERDNS&&env.PEERDNS!=='auto'?`**** Peer DNS servers will be set to ${dns} ****`:`**** PEERDNS var is either not set or is set to "auto", setting peer DNS to ${sub}.1 to use wireguard docker host's DNS. ****`);
    const sig=JSON.stringify({url,port,sub,allowed,dns,peers});
    if(cr(cm,'/config/.donoteditthisfile')!==sig){
      L(cr(cm,'/config/wg_confs/wg0.conf')?`**** Server related environment variables changed, regenerating 1 server and ${peers.length} peer/client confs ****`:`**** No wg0.conf found (maybe an initial install), generating 1 server and ${peers.length} peer/client confs ****`);
      const key=(p,f)=>{ let k=(cr(cm,p)||'').trim(); if(!WGKEY.test(k)){ k=f(); cw(cm,p,k+'\n',0o600); } return k; };
      const spriv=key('/config/server/privatekey-server',wgGen); cw(cm,'/config/server/publickey-server',wgPub(spriv)+'\n',0o644);
      let srv=`[Interface]\nAddress = ${sub}.1\nListenPort = 51820\nPrivateKey = ${spriv}\nPostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth+ -j MASQUERADE\nPostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth+ -j MASQUERADE\n`;
      peers.forEach((p,i)=>{ const d=`/config/${p}`, ppriv=key(`${d}/privatekey-${p}`,wgGen), psk=key(`${d}/presharedkey-${p}`,wgGen); cw(cm,`${d}/publickey-${p}`,wgPub(ppriv)+'\n',0o644);
        cw(cm,`${d}/${p}.conf`,`[Interface]\nAddress = ${sub}.${i+2}\nPrivateKey = ${ppriv}\nListenPort = 51820\nDNS = ${dns}\n\n[Peer]\nPublicKey = ${wgPub(spriv)}\nPresharedKey = ${psk}\nEndpoint = ${url}:${port}\nAllowedIPs = ${allowed}\n`,0o600);
        cw(cm,`${d}/${p}.png`,'\x89PNG (código QR de la configuración)\n',0o644);
        srv+=`\n[Peer]\n# ${p}\nPublicKey = ${wgPub(ppriv)}\nPresharedKey = ${psk}\nAllowedIPs = ${sub}.${i+2}/32\n`;
        L(`PEER ${p.replace(/^peer_?/,'')} QR code (conf file is saved under /config/${p}):\n${QR}`); });
      cw(cm,'/config/wg_confs/wg0.conf',srv,0o600); cw(cm,'/config/.donoteditthisfile',sig,0o600); }
    else L('**** No changes to parameters. Existing configs are used. ****'); }
  L('[custom-init] No custom files found, skipping...\n**** Found WG conf /config/wg_confs/wg0.conf, adding to list ****\n**** Activating tunnel /config/wg_confs/wg0.conf ****');
  const r=await capRun(()=>wgUp(cm,'/config/wg_confs/wg0.conf')); L(r.txt.replace(/\n$/,''));
  L(r.ok?'**** All tunnels are now active ****\n[ls.io-init] done.':'**** Tunnel /config/wg_confs/wg0.conf failed, will stop all others! ****\n**** All tunnels are now down. Please fix the tunnel config /config/wg_confs/wg0.conf and restart the container ****\n[ls.io-init] done.');
  return log.join('\n'); }
async function ctrStart(H,c,quiet){ for(const o of Object.values(H.ctr)) if(o!==c&&o.running) for(const p of c.ports) if(o.ports.some(q=>q.host===p.host&&q.proto===p.proto)) die(`Error response from daemon: driver failed programming external connectivity on endpoint ${c.name} (${c.id.slice(0,64)}): Bind for 0.0.0.0:${p.host} failed: port is already allocated`);
  for(const p of c.ports) if(p.proto==='udp'&&Object.values(H.wg).some(w=>w.port===p.host)) die(`Error response from daemon: driver failed programming external connectivity on endpoint ${c.name}: Error starting userland proxy: listen udp4 0.0.0.0:${p.host}: bind: address already in use`);
  let cm=E.M[c.mach]; if(!cm){ cm=machine(c.mach,{host:c.id.slice(0,12),ips:[c.ip],inet:true,sshd:false,os:'Alpine Linux v3.20',users:{root:{home:'/root'}},pkgs:['wireguard-tools','iptables','curl']}); }
  cm.pub=H.pub; cm.ctrOf={H,c}; cm.sysctl['net.ipv4.ip_forward']='1'; cm.noNetAdmin=!c.caps.includes('NET_ADMIN')&&!c.priv; cm.udpFwd={}; c.ports.filter(p=>p.proto==='udp').forEach(p=>cm.udpFwd[p.host]=p.ctr);
  cm.mounts={}; c.vols.forEach(v=>{ mkdirp(H,v.host); cm.mounts[v.ctr]={M:H,rp:v.host,user:'root',label:v.host}; }); mkdirp(cm,'/config');
  c.running=true; c.stopped=false; c.t=Date.now(); c.log=(c.log?c.log+'\n':'')+await lsio(H,c,cm); }
async function ctrStop(H,c){ const cm=E.M[c.mach]; if(cm&&cm.wg.wg0) await capRun(()=>wgDown(cm,'wg0')); if(cm){ cm.wg={}; cm.nat=[]; } c.running=false; }
function newCtr(H,o){ const id=[...Array(64)].map(()=> '0123456789abcdef'[Math.floor(Math.random()*16)]).join(''); const n=Object.keys(H.ctr).length;
  return {...o,id,mach:'ctr-'+o.name,ip:`172.${o.net?18:17}.0.${2+n}`,running:false,log:''}; }
function ctrSpecCompose(s,svc,def,base,proj){ if(!def||typeof def!=='object') throw new Fail(`service "${svc}" has neither an image nor a build context specified: invalid compose project`);
  if(!def.image) throw new Fail(`service "${svc}" has neither an image nor a build context specified: invalid compose project`);
  const arr=x=>x==null?[]:Array.isArray(x)?x:typeof x==='object'?Object.entries(x).map(([k,v])=>`${k}=${v}`):[x];
  return {name:def.container_name||`${proj}-${svc}-1`,svc,image:def.image,caps:arr(def.cap_add).map(String),priv:String(def.privileged)==='true',env:kv(def.environment),ports:arr(def.ports).map(portSpec),vols:arr(def.volumes).map(v=>volSpec(s,v,base)),restart:def.restart||'no',net:true,proj}; }
const CF=['compose.yaml','compose.yml','docker-compose.yaml','docker-compose.yml'];
async function compose(s,a){ const H=s.M; let i=0, file=null; for(;i<a.length&&a[i].startsWith('-');i++){ if(a[i]==='-f'||a[i]==='--file') file=a[++i]; else if(a[i].startsWith('-f')) file=a[i].slice(2); }
  const op=a[i], rest=a.slice(i+1);
  if(!op) die('Usage:  docker compose [OPTIONS] COMMAND\n\nCommands:\n  up    Create and start containers\n  down  Stop and remove containers, networks\n  ps    List containers\n  logs  View output from containers\n  restart / stop / start');
  if(op==='version'){ say('Docker Compose version v2.27.1'); return; }
  const fp=file?norm(s.cwd,tilde(s,file)):CF.map(f=>s.cwd+'/'+f).find(f=>isFile(H,f));
  if(!fp||!isFile(H,fp)) die(file?`open ${fp}: no such file or directory`:'no configuration file provided: not found');
  const base=dirname(fp), proj=basename(base).toLowerCase().replace(/[^a-z0-9_-]/g,''); const y=yparse(readF(loc(s,fp),fp));
  if(!y.services||typeof y.services!=='object') die('no service selected');
  const specs=Object.entries(y.services).map(([k,v])=>ctrSpecCompose(s,k,v,base,proj));
  const mine=()=>Object.values(H.ctr).filter(c=>c.proj===proj);
  if(op==='up'){ const out=[];
    for(const sp of specs){ if(!IMG.test(sp.image)) die(`(Simulador) En el laboratorio solo está disponible la imagen lscr.io/linuxserver/wireguard (has puesto ${sp.image}).`);
      if(!H.images.has(sp.image.replace(/:latest$/,''))){ say(`[+] Pulling 9/9\n ✔ ${sp.svc} Pulled                                             6.4s`); H.images.add(sp.image.replace(/:latest$/,'')); }
      const old=H.ctr[sp.name]; const same=old&&JSON.stringify({...old,id:0,mach:0,ip:0,running:0,log:0,t:0,stopped:0})===JSON.stringify({...newCtr(H,sp),...{id:0,mach:0,ip:0,running:0,log:0,t:0,stopped:0}});
      if(old&&old.running&&same){ out.push(` ✔ Container ${sp.name}  Running`); continue; }
      if(old){ if(old.running) await ctrStop(H,old); if(!same){ delete H.ctr[sp.name]; } }
      const c=same?old:(H.ctr[sp.name]=newCtr(H,sp)); await ctrStart(H,c); out.push(` ✔ Container ${sp.name}  ${old?(same?'Started':'Recreated'):'Started'}`); }
    say(`[+] Running ${out.length+1}/${out.length+1}\n ✔ Network ${proj}_default  ${mine().length?'Created':'Created'}\n${out.join('\n')}`);
    if(!a.includes('-d')&&!a.includes('--detach')) say('(Simulador) Sin -d, docker compose se queda en primer plano mostrando los logs y Ctrl+C para el contenedor. Aquí sigue en marcha, pero en la realidad usa docker compose up -d.','m');
    return; }
  if(op==='down'){ const L=mine(); for(const c of L){ if(c.running) await ctrStop(H,c); delete H.ctr[c.name]; delete E.M[c.mach]; } say(`[+] Running ${L.length+1}/${L.length+1}\n${L.map(c=>` ✔ Container ${c.name}  Removed`).join('\n')}${L.length?'\n':''} ✔ Network ${proj}_default  Removed`); return; }
  if(op==='ps'){ say('NAME        IMAGE                           COMMAND   SERVICE     CREATED          STATUS          PORTS'); mine().filter(c=>c.running).forEach(c=>say(`${c.name.padEnd(11)} ${c.image.padEnd(31)} "/init"   ${c.svc.padEnd(11)} ${ago(c.t).padEnd(16)} Up ${upTxt(c.t).padEnd(12)} ${portsTxt(c)}`)); return; }
  if(op==='logs'){ mine().forEach(c=>say(c.log.split('\n').map(l=>`${c.name}  | ${l}`).join('\n'))); return; }
  if(op==='stop'||op==='start'||op==='restart'){ for(const c of mine()){ if(op!=='start'&&c.running){ await ctrStop(H,c); c.stopped=true; } if(op!=='stop') await ctrStart(H,c); say(` ✔ Container ${c.name}  ${op==='stop'?'Stopped':op==='start'?'Started':'Restarted'}`); } return; }
  if(op==='config'){ out(readF(loc(s,fp),fp)); return; }
  die(`unknown docker command: "compose ${op}"`); }
const ago=t=>{ const x=Math.max(1,Math.round((Date.now()-t)/1000)); return x<60?`${x} seconds ago`:`${Math.floor(x/60)} minutes ago`; };
const upTxt=t=>{ const x=Math.max(1,Math.round((Date.now()-t)/1000)); return x<60?`${x} seconds`:`${Math.floor(x/60)} minutes`; };
const portsTxt=c=>c.ports.map(p=>`0.0.0.0:${p.host}->${p.ctr}/${p.proto}, :::${p.host}->${p.ctr}/${p.proto}`).join(', ');
C.docker=async(s,a,stdin)=>{ const H=s.M; H.ctr=H.ctr||{}; H.images=H.images||new Set();
  if(a[0]==='--version'||a[0]==='version'){ say('Docker version 24.0.7, build 24.0.7-0ubuntu2~22.04.1'); return; }
  if(s.user!=='root'&&!s.docker) die('permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get "http://%2Fvar%2Frun%2Fdocker.sock/v1.24/containers/json": dial unix /var/run/docker.sock: connect: permission denied');
  const op=a[0], r=a.slice(1);
  if(!op) die('Usage:  docker [OPTIONS] COMMAND\n\nCommon Commands:\n  run  ps  exec  logs  stop  start  restart  rm  images  pull  compose');
  if(op==='compose'){ if(!H.pkgs.has('docker-compose-v2')) die("docker: 'compose' is not a docker command.\nSee 'docker --help'\n(Instala el plugin: sudo apt install docker-compose-v2)"); return compose(s,r); }
  const C_=n=>{ const c=H.ctr[n]||Object.values(H.ctr).find(x=>x.id.startsWith(n)&&n.length>=3); if(!c) die(`Error response from daemon: No such container: ${n}`); return c; };
  if(op==='ps'){ const all=r.includes('-a'); say('CONTAINER ID   IMAGE                           COMMAND   CREATED          STATUS                  PORTS                                           NAMES');
    Object.values(H.ctr).filter(c=>all||c.running).forEach(c=>say(`${c.id.slice(0,12)}   ${c.image.padEnd(31)} "/init"   ${ago(c.t||Date.now()).padEnd(16)} ${(c.running?'Up '+upTxt(c.t):'Exited (0) 5 seconds ago').padEnd(23)} ${(c.running?portsTxt(c):'').padEnd(47)} ${c.name}`)); return; }
  if(op==='images'){ say('REPOSITORY                      TAG       IMAGE ID       CREATED       SIZE'); [...H.images].forEach(i=>say(`${i.replace(/:.*/,'').padEnd(31)} latest    5b4b3c1e9a2f   2 weeks ago   146MB`)); return; }
  if(op==='pull'){ if(!IMG.test(r[0]||'')) die(`Error response from daemon: pull access denied for ${r[0]}, repository does not exist or may require 'docker login'\n(Simulador) En el laboratorio solo existe lscr.io/linuxserver/wireguard`); H.images.add(r[0].replace(/:latest$/,'')); say(`Using default tag: latest\nlatest: Pulling from linuxserver/wireguard\nDigest: sha256:9f1c0c9a83e1d0b2e4b8e2c7…\nStatus: Downloaded newer image for ${r[0]}:latest`); return; }
  if(op==='logs'){ const c=C_(r.filter(x=>!x.startsWith('-'))[0]||''); say(c.log||''); return; }
  if(op==='stop'||op==='start'||op==='restart'){ for(const n of r){ const c=C_(n); if(op!=='start'&&c.running){ await ctrStop(H,c); c.stopped=true; } if(op!=='stop'&&!c.running) await ctrStart(H,c); say(n); } return; }
  if(op==='rm'){ for(const n of r.filter(x=>!x.startsWith('-'))){ const c=C_(n); if(c.running&&!r.includes('-f')) die(`Error response from daemon: You cannot remove a running container ${c.id}. Stop the container before attempting removal or force remove`); if(c.running) await ctrStop(H,c); delete H.ctr[c.name]; delete E.M[c.mach]; say(n); } return; }
  if(op==='exec'){ let i=0; while(i<r.length&&r[i].startsWith('-')){ if(['-e','-u','-w','--env','--user','--workdir'].includes(r[i])) i++; i++; } const c=C_(r[i]||''); const cmd=r.slice(i+1);
    if(!c.running) die(`Error response from daemon: Container ${c.id} is not running`); if(!cmd.length) die('"docker exec" requires at least 2 arguments.');
    const cm=E.M[c.mach], cs=sess(cm,'root',{cwd:'/',ctr:true,label:c.name});
    if(['bash','sh','/bin/bash','/bin/sh'].includes(cmd[0])&&cmd.length===1){ if(!r.slice(0,i).some(x=>/^-\w*i/.test(x))) return; E.stack.push(cs); return; }
    return runCmd(cs,cmd.map(v=>({v,q:"'"})),stdin); }
  if(op==='run'){ const o={caps:[],env:{},ports:[],vols:[],restart:'no',priv:false,name:null,d:false}; let i=0; const val=x=>{ const e=x.indexOf('='); return e>0&&x.startsWith('--')?x.slice(e+1):r[++i]; };
    for(;i<r.length&&r[i].startsWith('-');i++){ const x=r[i], k=x.split('=')[0];
      if(/^-\w*d\w*$/.test(x)&&!x.startsWith('--')){ o.d=true; continue; }
      if(k==='--name') o.name=val(x); else if(k==='--cap-add') o.caps.push(val(x)); else if(k==='-e'||k==='--env'){ const v=val(x), e=v.indexOf('='); o.env[v.slice(0,e)]=v.slice(e+1); }
      else if(k==='-p'||k==='--publish') o.ports.push(portSpec(val(x))); else if(k==='-v'||k==='--volume') o.vols.push(volSpec(s,val(x),s.cwd)); else if(k==='--restart') o.restart=val(x);
      else if(k==='--sysctl') val(x); else if(k==='--privileged') o.priv=true; else if(k==='--rm'||k==='--detach') o.d=o.d||k==='--detach'; else if(k==='-it'||k==='-ti'||k==='-i'||k==='-t') ; else die(`unknown flag: ${k}\nSee 'docker run --help'.`); }
    const image=r[i]; if(!image) die('"docker run" requires at least 1 argument.');
    if(image==='hello-world'){ say('Hello from Docker!\nThis message shows that your installation appears to be working correctly.'); return; }
    if(!IMG.test(image)) die(`Unable to find image '${image}' locally\n(Simulador) En el laboratorio solo está disponible la imagen lscr.io/linuxserver/wireguard.`);
    o.name=o.name||['eager','brave','calm'][Object.keys(H.ctr).length%3]+'_wireguard'; if(H.ctr[o.name]) die(`docker: Error response from daemon: Conflict. The container name "/${o.name}" is already in use by container "${H.ctr[o.name].id}". You have to remove (or rename) that container to be able to reuse that name.`);
    if(!H.images.has(image.replace(/:latest$/,''))){ say(`Unable to find image '${image}' locally\nlatest: Pulling from linuxserver/wireguard\nStatus: Downloaded newer image for ${image}`); H.images.add(image.replace(/:latest$/,'')); }
    const c=H.ctr[o.name]=newCtr(H,{...o,image,net:false}); await ctrStart(H,c); if(o.d) say(c.id); else { say(c.log); say('(Simulador) Sin -d el contenedor ocupa la terminal; aquí queda en segundo plano.','m'); } return; }
  die(`docker: '${op}' is not a docker command.\nSee 'docker --help'`); };
C.docker.pkg='docker.io';
C['docker-compose']=()=>die("Command 'docker-compose' not found, but can be installed with:\nsudo apt install docker-compose\n(Simulador) La versión actual es el plugin: docker compose (con espacio).");
C['/app/show-peer']=(s,a)=>{ if(!s.M.ctrOf) die('bash: /app/show-peer: No such file or directory'); for(const p of a){ const d=`/config/peer_${p}`, d2=`/config/peer${p}`; const f=cr(s.M,`${d}/peer_${p}.conf`)?d:cr(s.M,`${d2}/peer${p}.conf`)?d2:null; if(!f) die(`PEER ${p} is not active`); say(`PEER ${p} QR code (conf file is saved under ${f}):\n${QR}\n(Simulador) Con la app de WireGuard del móvil escanearías este QR.`); } };

/* ── red del sistema: iptables, sysctl, ip, ss, systemctl, grupos ── */
C.iptables=(s,a)=>{ needRoot(s,'iptables v1.8.7 (nf_tables): Permission denied (you must be root)');
  const M=s.M; let t='filter', op=null, ch=null, L=false, v=false, S=false; const r={};
  for(let i=0;i<a.length;i++){ const x=a[i];
    if(x==='-t'||x==='--table') t=a[++i]; else if(['-A','-D','-I','--append','--delete','--insert'].includes(x)){ op={'-A':'A','-D':'D','-I':'I','--append':'A','--delete':'D','--insert':'I'}[x]; ch=a[++i]; if(op==='I'&&/^\d+$/.test(a[i+1]||'')) i++; }
    else if(x==='-L'||x==='--list'){ L=true; if(a[i+1]&&!a[i+1].startsWith('-')) ch=a[++i]; } else if(x==='-S'){ S=true; if(a[i+1]&&!a[i+1].startsWith('-')) ch=a[++i]; }
    else if(x==='-F'||x==='--flush'){ op='F'; if(a[i+1]&&!a[i+1].startsWith('-')) ch=a[++i]; }
    else if(/^-[nvx]+$/.test(x)){ if(x.includes('v')) v=true; }
    else if(x==='-s'||x==='--source') r.src=a[++i]; else if(x==='-d'||x==='--destination') r.dst=a[++i]; else if(x==='-o'||x==='--out-interface') r.out=a[++i]; else if(x==='-i'||x==='--in-interface') r.in=a[++i];
    else if(x==='-j'||x==='--jump') r.j=a[++i]; else if(x==='-p'||x==='-m'||x==='--dport'||x==='--state'||x==='--ctstate') { r[x]=a[++i]; }
    else die(`iptables v1.8.7 (nf_tables): unknown option "${x}"\nTry \`iptables -h' or 'iptables --help' for more information.`); }
  if(r.src&&!r.src.includes('/')) r.src+='/32'; if(r.src) r.src=cidrNet(r.src);
  const chains=t==='nat'?['PREROUTING','INPUT','OUTPUT','POSTROUTING']:['INPUT','FORWARD','OUTPUT'];
  if(!['filter','nat'].includes(t)) die(`iptables v1.8.7 (nf_tables): table '${t}' does not exist\n(Simulador) En el laboratorio: tablas filter y nat`);
  const list=c=>t==='nat'?(c==='POSTROUTING'?M.nat:[]):(c==='FORWARD'?M.fwd:[]);
  const spec=n=>`-A ${t==='nat'?'POSTROUTING':'FORWARD'}${n.src?' -s '+n.src:''}${n.in?' -i '+n.in:''}${n.out?' -o '+n.out:''} -j ${n.j||'MASQUERADE'}`;
  if(L||S){ const cs=ch?[ch]:chains; if(ch&&!chains.includes(ch)) die(`iptables: No chain/target/match by that name.`);
    if(S){ cs.forEach(c=>say(`-P ${c} ACCEPT`)); cs.forEach(c=>list(c).forEach(n=>say(spec(n)))); return; }
    say(cs.map(c=>{ const rows=list(c); const ln=[v?`Chain ${c} (policy ACCEPT 0 packets, 0 bytes)`:`Chain ${c} (policy ACCEPT)`, v?' pkts bytes target     prot opt in     out     source               destination         ':'target     prot opt source               destination         '];
      rows.forEach(n=>{ const tg=(n.j||'MASQUERADE').padEnd(10); ln.push(v?`    0     0 ${tg} all  --  ${(n.in||'*').padEnd(6)} ${(n.out||'*').padEnd(7)} ${(n.src||'0.0.0.0/0').padEnd(20)} 0.0.0.0/0           `:`${tg} all  --  ${(n.src||'anywhere').padEnd(20)} anywhere            `); });
      return ln.join('\n'); }).join('\n\n')); return; }
  if(op==='F'){ if(t==='nat') M.nat=[]; else M.fwd=[]; return; }
  if(!op) die('iptables v1.8.7 (nf_tables): no command specified\nTry `iptables -h\' or \'iptables --help\' for more information.');
  if(!chains.includes(ch)) die(`iptables: No chain/target/match by that name.`);
  if(t==='nat'&&ch!=='POSTROUTING'||t==='filter'&&ch!=='FORWARD') die(`(Simulador) En el laboratorio se simulan -t nat … POSTROUTING … -j MASQUERADE y … FORWARD … -j ACCEPT`);
  if(!r.j) die('(Simulador) Falta el objetivo de la regla: -j MASQUERADE (nat) o -j ACCEPT (FORWARD)');
  if(t==='nat'&&r.j!=='MASQUERADE'&&r.j!=='SNAT') die('(Simulador) En la tabla nat se simula -j MASQUERADE');
  const n={src:r.src||null,out:r.out||null,in:r.in||null,j:r.j}; const arr=list(ch); const same=x=>x.src===n.src&&x.out===n.out&&x.in===n.in&&(x.j||'MASQUERADE')===n.j;
  if(op==='D'){ const i=arr.findIndex(same); if(i<0) die('iptables: Bad rule (does a matching rule exist in that chain?).'); arr.splice(i,1); return; }
  if(op==='I') arr.unshift(n); else arr.push(n); };
const SYSCTL_CONF=`#
# /etc/sysctl.conf - Configuration file for setting system variables
# See /etc/sysctl.d/ for additional system variables.
# See sysctl.conf (5) for information.
#

#kernel.domainname = example.com

# Uncomment the next line to enable packet forwarding for IPv4
#net.ipv4.ip_forward=1

# Uncomment the next line to enable packet forwarding for IPv6
#  Enabling this option disables Stateless Address Autoconfiguration
#  based on Router Advertisements for this host
#net.ipv6.conf.all.forwarding=1
`;
const sysFile=(M,f)=>(M.f[f]||'').split('\n').map(l=>l.replace(/[#;].*/,'').match(/^\s*([\w.\/]+)\s*=\s*(\S+)/)).filter(Boolean).map(m=>[m[1].replace(/\//g,'.'),m[2]]);
C.sysctl=(s,a)=>{ const M=s.M, q=a.includes('-q'), set=(k,v)=>{ M.sysctl[k]=v; if(!q) say(`${k} = ${v}`); };
  if(a.includes('-p')||a.some(x=>x.startsWith('--load'))){ const f=a.filter(x=>!x.startsWith('-'))[0]||'/etc/sysctl.conf'; const L=loc(s,f);
    if(!isFile(L.M,L.p)) die(`sysctl: cannot open "${f}": No such file or directory`); const kv=sysFile(L.M,L.p);
    if(kv.length) needRoot(s,`sysctl: permission denied on key "${kv[0][0]}"`); kv.forEach(([k,v])=>set(k,v)); return; }
  if(a.includes('--system')){ needRoot(s,'sysctl: permission denied on key "kernel.printk"'); for(const f of [...Object.keys(M.f).filter(f=>/^\/etc\/sysctl\.d\/.+\.conf$/.test(f)).sort(),'/etc/sysctl.conf']){ if(!q) say(`* Applying ${f} ...`); sysFile(M,f).forEach(([k,v])=>set(k,v)); } return; }
  const kvs=a.filter(x=>!x.startsWith('-')); if(!kvs.length) die('sysctl: en el laboratorio: sysctl clave | sysctl -w clave=valor | sysctl -p [fichero] | sysctl --system');
  for(const x of kvs){ const [k,v]=x.split('='); if(v!=null){ needRoot(s,`sysctl: permission denied on key "${k}"`); set(k,v.trim()); } else say(a.includes('-n')?(M.sysctl[k]??'0'):`${k} = ${M.sysctl[k]??0}`); } };
const pfx=ip=>ip.startsWith('172.31.')?20:/^172\.(17|18)\./.test(ip)?16:24;
const devs=M=>[M.iface,...M.ips.slice(1).map((_,i)=>'eth'+(i+1)),...Object.keys(M.links),...Object.keys(M.wg)];
function ipAddr(M,only,brief){ const L=[]; let n=1;
  const add=(name,flags,body,br)=>{ n++; if(only&&only!==name) return; L.push(brief?br:`${n}: ${name}: ${flags}\n${body}`); };
  if(!only||only==='lo'){ L.push(brief?'lo               UNKNOWN        127.0.0.1/8 ::1/128':'1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever'); }
  M.ips.forEach((ip,i)=>{ const d=i?'eth'+i:M.iface, mac=`52:54:00:${(hash(M.name+d)%256).toString(16).padStart(2,'0')}:${(hash(d+M.name)%256).toString(16).padStart(2,'0')}:${(10+i).toString(16).padStart(2,'0')}`;
    add(d,'<BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000',`    link/ether ${mac} brd ff:ff:ff:ff:ff:ff\n    inet ${ip}/${pfx(ip)} brd ${n2ip(ip2n(cidrNet(ip+'/'+pfx(ip)).split('/')[0])+2**(32-pfx(ip))-1)} scope global ${d}\n       valid_lft forever preferred_lft forever`,`${d.padEnd(16)} UP             ${ip}/${pfx(ip)}`); });
  const t=M.links.tun0; if(t) add('tun0',`<POINTOPOINT,MULTICAST,NOARP${t.up?',UP,LOWER_UP':''}> mtu 1500 qdisc ${t.up?'fq_codel':'noop'} state ${t.up?'UNKNOWN':'DOWN'} group default qlen 500`,`    link/none ${t.addr?`\n    inet ${t.addr.split('/')[0]} peer ${t.peer}/${t.addr.split('/')[1]} scope global tun0`:''}`,`tun0             ${t.up?'UNKNOWN':'DOWN'}        ${t.addr||''}`);
  for(const W of Object.values(M.wg)) add(W.name,'<POINTOPOINT,NOARP,UP,LOWER_UP> mtu '+W.mtu+' qdisc noqueue state UNKNOWN group default qlen 1000',`    link/none ${W.addr.map(a=>`\n    inet ${a} scope global ${W.name}\n       valid_lft forever preferred_lft forever`).join('')}`,`${W.name.padEnd(16)} UNKNOWN        ${W.addr.join(' ')}`);
  if(only&&!L.length) die(`Device "${only}" does not exist.`); say(L.join('\n')); }
const rtLine=r=>`${r.def?'default':r.net}${r.via?' via '+r.via:''} dev ${r.dev}${r.src?' proto kernel scope link src '+r.src:r.link?' scope link':''}`;
const ipOld=C.ip;
C.ip=(s,a0)=>{ const a=[...a0]; let brief=false; while(a[0]&&a[0].startsWith('-')){ const f=a.shift(); if(/^-br/.test(f)) brief=true; else if(!/^-(c|4|6|color|d|s|o|n)/.test(f)) die(`Option "${f}" is unknown, try "ip -help".`); }
  const M=s.M, ob=a[0]||'', op=a[1]||'show';
  if(/^a/.test(ob)&&['show','s','list','ls','sh'].includes(op)){ const d=a[2]==='dev'?a[3]:a[2]; return ipAddr(M,d,brief); }
  if(/^l/.test(ob)&&['show','s','list','ls'].includes(op)&&!brief){ const ds=devs(M); say(['1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00',...ds.map((d,i)=>M.wg[d]?`${i+2}: ${d}: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n    link/none`:`${i+2}: ${d}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\n    link/ether 52:54:00:12:34:${(i+0x56).toString(16)} brd ff:ff:ff:ff:ff:ff`)].join('\n')); return; }
  if(/^l/.test(ob)&&brief){ say(['lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>',...devs(M).map(d=>`${d.padEnd(16)} ${M.wg[d]?'UNKNOWN        <POINTOPOINT,NOARP,UP,LOWER_UP>':'UP             52:54:00:12:34:56 <BROADCAST,MULTICAST,UP,LOWER_UP>'}`)].join('\n')); return; }
  if(/^ru/.test(ob)){ const F=wgFull(M); say(`0:\tfrom all lookup local${F?'\n32764:\tfrom all lookup main suppress_prefixlength 0\n32765:\tnot from all fwmark 0xca6c lookup 51820':''}\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default`); return; }
  if(/^r/.test(ob)){
    if(op==='get'){ const ip=a[2]; if(!ip||!validIp(ip)) die(`Error: inet prefix is expected rather than "${ip||''}".`);
      if(own(M,ip)){ say(`local ${ip} dev lo table local src ${ip} uid ${s.user==='root'?0:1000} \n    cache <local> `); return; }
      const r=wgRoute(M,ip); if(!r) die('RTNETLINK answers: Network is unreachable');
      say(`${ip}${r.via?' via '+r.via:''} dev ${r.dev}${r.table?' table '+r.table:''} src ${srcFor(M,r.dev)} uid ${s.user==='root'?0:1000} \n    cache `); return; }
    if(['show','list','s','ls'].includes(op)||!a[1]){ if(a.includes('table')){ const tb=a[a.indexOf('table')+1]; const F=wgFull(M); if(tb==='51820'){ if(F) say(`default dev ${F.name} scope link`); return; } if(tb!=='main'){ if(tb==='all'||tb==='local'){} else die('Error: argument "'+tb+'" is wrong: table id value is invalid'); } }
      const dev=a.includes('dev')?a[a.indexOf('dev')+1]:null; M.routes.filter(r=>!dev||r.dev===dev).forEach(r=>say(rtLine(r)));
      const t=M.links.tun0; if(!dev&&t&&t.addr&&t.up) say(`${t.peer} dev tun0 proto kernel scope link src ${t.addr.split('/')[0]}`); return; }
    if(op==='add'||op==='del'||op==='replace'){ const di=a.indexOf('dev'); if(di>0&&!devs(M).includes(a[di+1])) { needRoot(s,'RTNETLINK answers: Operation not permitted'); die(`Cannot find device "${a[di+1]}"`); }
      const vi=a.indexOf('via'); if(op!=='del'&&vi>0){ needRoot(s,'RTNETLINK answers: Operation not permitted'); const via=a[vi+1]; const W=Object.values(M.wg).find(W=>W.addr.some(x=>plen(x)<32&&inCidr(via,x)));
        if(W&&!(di>0)){ const net=a[2]==='default'?'0.0.0.0/0':a[2].includes('/')?cidrNet(a[2]):a[2]+'/32'; if(M.routes.some(r=>r.net===net)) die('RTNETLINK answers: File exists'); M.routes.push({net,via,dev:W.name}); return; } }
      if(op==='replace'){ const net=a[2]==='default'?'0.0.0.0/0':a[2].includes('/')?a[2]:a[2]+'/32'; M.routes=M.routes.filter(r=>r.net!==net); return ipOld(s,['route','add',...a.slice(2)]); }
      if(op==='add'&&a[2]&&a[2]!=='default'&&a[2].includes('/')&&cidrNet(a[2])!==a[2]) die('Error: Invalid prefix for given prefix length.');
      return ipOld(s,a); } }
  return ipOld(s,a); };
const ssOld=C.ss;
C.ss=(s,a)=>{ ssOld(s,a); const fl=a.join(''); if(!(/u/.test(fl)||!/t/.test(fl))) return; const M=s.M;
  const rows=[]; Object.values(M.wg).forEach(W=>{ rows.push(['0.0.0.0:'+W.port,''],['[::]:'+W.port,'']); });
  Object.values(M.ctr||{}).filter(c=>c.running).forEach(c=>c.ports.filter(p=>p.proto==='udp').forEach(p=>rows.push(['0.0.0.0:'+p.host,'docker-proxy'],['[::]:'+p.host,'docker-proxy'])));
  rows.forEach(r=>say(`udp   UNCONN 0      0      ${r[0].padStart(18)}  ${'0.0.0.0:*'.padStart(16)} ${s.user==='root'&&/p/.test(fl)&&r[1]?`users:(("${r[1]}",pid=${3100},fd=4))`:''}`)); };
const sysOld=C.systemctl;
C.systemctl=async(s,a)=>{ const now=a.includes('--now'), b=a.filter(x=>!x.startsWith('-')), op=b[0], u=(b[1]||'').replace(/\.service$/,'');
  if(/^wg-quick@/.test(u)) return wgSvc(s,op,u,now);
  if(u==='docker'){ if(!s.M.pkgs.has('docker.io')) die('Unit docker.service could not be found.'); if(op==='status'){ say('● docker.service - Docker Application Container Engine\n     Loaded: loaded (/lib/systemd/system/docker.service; enabled; vendor preset: enabled)\n     Active: active (running) since Thu 2026-11-19 09:41:07 UTC\n       Docs: https://docs.docker.com'); return; } if(op==='is-enabled'){ say('enabled'); return; } needRoot(s,`Failed to ${op} docker.service: Access denied`); return; }
  if(op==='list-units'||op==='list-unit-files'){ say([...s.M.enabled].map(x=>`${x}.service  enabled`).join('\n')||'0 unit files listed.'); return; }
  return sysOld(s,b.slice(0,2)); };
C.usermod=(s,a)=>{ needRoot(s,'usermod: Permission denied.\nusermod: cannot lock /etc/passwd; try again later.'); const u=a[a.length-1], gi=a.findIndex(x=>/^-a?G$/.test(x)||x==='-aG');
  if(!s.M.users[u]) die(`usermod: user '${u}' does not exist`); if(gi<0) die('(Simulador) En el laboratorio: sudo usermod -aG docker USUARIO');
  for(const g of (a[gi+1]||'').split(',')){ if(g==='docker'){ if(!s.M.pkgs.has('docker.io')) die("usermod: group 'docker' does not exist"); s.M.users[u].docker=true; } else if(g!=='sudo') die(`usermod: group '${g}' does not exist`); }
  if(s.M.users[u].docker) say('(Simulador) El grupo nuevo se aplica al iniciar una sesión nueva: sal (exit) y vuelve a entrar, o ejecuta newgrp docker.','m'); };
C.newgrp=(s,a)=>{ const U=s.M.users[s.user]; if(a[0]==='docker'&&(U.docker||s.user==='root')){ s.docker=true; return; } die(`newgrp: group '${a[0]||''}' does not exist`); };
C.groups=s=>say(s.user==='root'?'root':`${s.user} adm sudo${s.docker?' docker':''}`);
const hostOld=C.hostname; C.hostname=(s,a)=>{ if(a[0]==='-I'){ say(s.M.ips.concat(Object.values(s.M.wg).flatMap(W=>W.addr.map(x=>x.split('/')[0]))).join(' ')+' '); return; } return hostOld(s,a); };

/* ── interfaz del entorno ── */
const A={ m:n=>E.M[n], f:(n,p)=>E.M[n].f[p], mode:(n,p)=>modeOf(E.M[n],p), dir:(n,p)=>isDir(E.M[n],p), eff:(n,k)=>E.M[n].eff[k], pkg:(n,p)=>E.M[n].pkgs.has(p),
  logins:q=>E.logins.filter(l=>Object.entries(q||{}).every(([k,v])=>v instanceof RegExp?v.test(String(l[k])):typeof v==='function'?v(l[k]):l[k]===v)),
  ran:(re,m)=>E.hist.some(h=>h.ok&&re.test(h.cmd)&&(!m||h.m===m)), tried:re=>E.hist.some(h=>re.test(h.cmd)),
  tuns:q=>E.tuns.filter(t=>Object.entries(q||{}).every(([k,v])=>(k==='on'||k==='srv'||k==='cli')?t[k].name===v:t[k]===v)),
  seen:q=>E.seen.filter(x=>Object.entries(q).every(([k,v])=>v instanceof RegExp?v.test(String(x[k])):x[k]===v)),
  keyOf:(n,p)=>E.keys[tokIn(E.M[n].f[p])]||null, tok:(n,p)=>tokIn(E.M[n].f[p]), has:(n,p,t)=>!!t&&(E.M[n].f[p]||'').includes(t),
  cfg:(n,user,host)=>sshCfg(sess(E.M[n],user),host), depth:()=>E.stack.length, flags:E.flags, E, shuttle:()=>E.shuttle, procs:()=>E.procs, vpn:vpnOk,
  wg:(n,i)=>E.M[n]&&E.M[n].wg[i], wgPub, hs:(W1,W2)=>!!(W1&&W2&&W1.priv&&W2.priv&&E.wgHs[pairKey(wgPub(W1.priv),wgPub(W2.priv))]),
  conf:(n,p)=>wgParseConf(E.M[n].f[p]||''), ctrs:n=>Object.values((E.M[n]||{}).ctr||{}), files:(n,re)=>Object.keys(E.M[n].f).filter(f=>re.test(f)), sysFile:(n,f)=>sysFile(E.M[n],f) };
function setupHelpers(){ return {
  key:(n,user,file,o={})=>mkKey(E.M[n],E.M[n].users[user].home+'/.ssh/'+file,o.type||'ed25519',o.comment||`${user}@${E.M[n].host}`,o.pass||'',o.bits),
  authorize:(n,user,tok,prefix)=>{ const M=E.M[n], h=M.users[user].home; mkdirp(M,h+'/.ssh'); M.mode[h+'/.ssh']=0o700; const p=h+'/.ssh/authorized_keys'; wr(M,p,(M.f[p]||'')+(prefix||'')+pubLine(tok)+'\n',0o600); },
  known:(n,user,name,target)=>{ const M=E.M[n], p=M.users[user].home+'/.ssh/known_hosts'; mkdirp(M,dirname(p)); wr(M,p,(M.f[p]||'')+`${name} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${E.M[target].hostTok}\n`,0o644); },
  write:(n,p,t,mode)=>wr(E.M[n],p,t,mode), mkdir:(n,p)=>mkdirp(E.M[n],p), svc:(n,s)=>E.M[n].svc.push(s), pkg:(n,p)=>E.M[n].pkgs.add(p),
  sshd:(n,edit)=>{ const M=E.M[n]; M.f['/etc/ssh/sshd_config']=edit(M.f['/etc/ssh/sshd_config']); M.eff=sshdParse(M).eff; },
  pem:()=>{ const tok=newKey('rsa','labsuser','',2048); return tok; }, M:E.M, E,
  machine:(n,o)=>machine(n,o), wgKey:()=>wgGen(), wgPub,
  wgUp:(n,name)=>{ const M=E.M[n], c=wgParseConf(M.f[`/etc/wireguard/${name}.conf`]); if(c.errs.length) throw new Error(c.errs.join('; '));
    c.peers.forEach(P=>{ if(P.ep){ const r=resolveName(M,P.ep.host); P.ep.ip=r&&r.ip; } });
    const W={name,priv:c.iface.priv,port:c.iface.port||51820,addr:c.iface.addr.map(a=>a.includes('/')?a:a+'/32'),peers:c.peers,full:false,dns:c.iface.dns,mtu:1420,conf:`/etc/wireguard/${name}.conf`,post:c.iface.postdown,predown:[],svc:true};
    M.wg[name]=W; W.addr.filter(a=>plen(a)<32).forEach(a=>M.routes.push({net:cidrNet(a),dev:name,src:a.split('/')[0],wg:name}));
    c.peers.flatMap(P=>P.allowed).filter(a=>!a.includes(':')).forEach(a=>{ if(plen(a)===0) W.full=true; else if(!M.routes.some(r=>r.dev===name&&r.net===a)) M.routes.push({net:a,dev:name,link:true,wg:name}); }); return W; } }; }

function setup(spec){ E.M={}; E.keys={}; E.stack=[]; E.tuns=[]; E.procs=[]; E.logins=[]; E.otp=[]; E.shuttle=null; E.wgHs={}; E.wgTx={}; E.dns={}; E.wgWhy=null;
  machine('pc',{host:'pc-aula',ips:['192.168.8.230'],pub:NAT_AULA,gw:'192.168.8.1',sshd:false,users:{alumno:{home:'/home/alumno',pass:'alumno',sudo:true},root:{home:'/root'}},pkgs:['openssh-client','curl','netcat-openbsd','mysql-client','rsync']});
  machine('server',{host:'server',ips:[SERVER],pub:NAT_AULA,gw:'192.168.8.1',users:{alumno:{home:'/home/alumno',pass:'alumno',sudo:true},root:{home:'/root',pass:'toor'}},pkgs:['openssh-server','rsync','curl','tcpdump','gedit','netcat-openbsd'],svc:[{port:3306,bind:'127.0.0.1',name:'mysqld'}]});
  machine('bastion',{host:'bastion',ips:['192.168.8.110','10.10.0.1'],pub:NAT_AULA,gw:'192.168.8.1',users:{student:{home:'/home/student',pass:'student'},root:{home:'/root'}},pkgs:['openssh-server','netcat-openbsd','curl']});
  machine('interno',{host:'interno',ips:['10.10.0.20'],inet:false,users:{admin:{home:'/home/admin',pass:'S3cret!'},root:{home:'/root'}},pkgs:['openssh-server'],svc:[{port:80,bind:'0.0.0.0',name:'apache2',http:'<h1>Intranet · servidor interno (10.10.0.20)</h1>'}]});
  machine('aws',{host:'ip-172-31-20-10',ips:['172.31.20.10'],pub:AWS_IP,iface:'ens5',os:'Ubuntu 24.04.1 LTS',users:{ubuntu:{home:'/home/ubuntu',sudo:true,nopass:true},root:{home:'/root'}},pkgs:['openssh-server','curl','netcat-openbsd','rsync','tcpdump']});
  machine('aws2',{host:'ip-172-31-26-156',ips:['172.31.26.156'],inet:true,users:{ubuntu:{home:'/home/ubuntu'},root:{home:'/root'}},pkgs:['openssh-server']});
  wr(E.M.aws,'/etc/ssh/sshd_config.d/60-cloudimg-settings.conf','PasswordAuthentication no\n'); E.M.aws.eff=sshdParse(E.M.aws).eff;
  wr(E.M.server,'/var/log/syslog','Nov 19 09:02:11 server systemd[1]: Started OpenBSD Secure Shell server.\nNov 19 09:12:44 server sshd[1201]: Accepted password for alumno from 192.168.8.230 port 54656 ssh2\n');
  const S=setupHelpers(); const pem=S.pem(); E.pemTok=pem; S.authorize('aws','ubuntu',pem); S.authorize('aws','root',pem,'no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo \'Please login as the user \\"ubuntu\\" rather than the user \\"root\\".\';echo;sleep 10;exit 142" ');
  S.write('pc','/home/alumno/Descargas/labsuser.pem',privText(pem,true),0o644);
  E.stack=[sess(E.M.pc,'alumno')];
  try{ if(spec&&spec.setup) spec.setup(S,E); }catch(e){ return e; }
  E.hist=[]; E.out=[]; E.seen=[]; E.traffic=[]; E.flags={}; A.flags=E.flags; E.vars=(spec&&spec.vars)||{}; return null; }

async function run(line,body){ const s=cur(); const rec={cmd:line,ok:true,m:s.M.name,user:s.user,shape:SHAPE(tokenize(line).filter(t=>!t.op).map(t=>t.v))}; E.hist.push(rec);
  // un <MARCADOR> de la plantilla sin cambiar: se avisa en vez de ejecutarlo (en bash sería una redirección rara)
  const ph=(line+'\n'+(body||'')).match(/<([A-Z][A-Z0-9_]*)>/);
  if(ph){ const v=E.vars[ph[1]]; say(`(Simulador) Cambia <${ph[1]}> por tu valor${v?`: ${v[1]}; en este laboratorio, ${v[0]}`:''}. No se ha ejecutado nada${/<</.test(line)?' (el fichero no se ha escrito)':''}.`,'m'); rec.ok=false; return 1; }
  E.wgWhy=null; let code=1; try{ code=await runLine(s,line,body); } catch(e){ if(!(e instanceof Fail)) { console.error(e); say('(error interno del simulador: '+e.message+')','e'); } }
  if(code!==0&&E.wgWhy) say(`(Simulador) ${E.wgWhy}`,'m'); E.wgWhy=null;
  rec.ok=code===0; return code; }
// Tab: completa el comando o la ruta de la última palabra (shortcut: no entiende comillas ni variables)
function complete(line){ const s=cur(), m=line.match(/^(.*?)(\S*)$/), head=m[1], w=m[2], none={line,opts:[]}; if(s.sftp) return none;
  let names, dirs=new Set();
  if(/^\s*$|[|;&]\s*$|(^|[|;&]\s*)sudo(\s+-\w+)*\s+$/.test(head)&&!w.includes('/')) names=Object.keys(C).filter(k=>k!=='gedit-text'&&(!C[k].pkg||s.M.pkgs.has(C[k].pkg)));
  else { const dp=w.slice(0,w.lastIndexOf('/')+1), L=loc(s,(dp||'.').replace(/^~(?=\/|$)/,s.home));
    // con sudo delante se completa también dentro de carpetas de root (bash real no lo haría)
    if(!isDir(L.M,L.p)||(!/\bsudo\s/.test(head)&&!cdOk(s,L))) return none;
    const pre=L.p==='/'?'/':L.p+'/', kids=k=>k.startsWith(pre)&&k.length>pre.length&&!k.slice(pre.length).includes('/');
    [...L.M.d].filter(kids).forEach(k=>dirs.add(k.slice(pre.length)));
    names=[...dirs,...Object.keys(L.M.f).filter(kids).map(k=>k.slice(pre.length))].map(n=>dp+n); dirs=new Set([...dirs].map(n=>dp+n)); }
  const base=w.slice(w.lastIndexOf('/')+1), hid=base.startsWith('.');
  const ms=[...new Set(names)].filter(n=>n.startsWith(w)&&(hid||!n.slice(n.lastIndexOf('/')+1).startsWith('.'))).sort();
  if(!ms.length) return none;
  if(ms.length===1) return {line:head+ms[0]+(dirs.has(ms[0])?'/':' '),opts:[]};
  let c=ms[0]; for(const n of ms) while(!n.startsWith(c)) c=c.slice(0,-1);
  return c.length>w.length?{line:head+c,opts:[]}:{line,opts:ms.map(n=>n.slice(n.lastIndexOf('/')+1)+(dirs.has(n)?'/':''))}; }
return { E, A, run, setup, complete, prompt:()=>prompt(),
  takeOut(){ const o=E.out; E.out=[]; return o; },
  // keep: guarda sin salir del editor (Ctrl+O de nano)
  saveEdit(t,keep){ const ed=E.edit; E.edit=keep?ed:null; if(ed.ro){ say(`[ Error writing ${ed.L.p}: Permission denied ]`,'e'); return; } wr(ed.L.M,ed.L.p,t.endsWith('\n')?t:t+'\n',isFile(ed.L.M,ed.L.p)?null:0o666&~(ed.um??0o022)); ed.text=t; say(`[ Wrote ${t.split('\n').length} lines ]`,'m');
    const ph=t.match(/<([A-Z][A-Z0-9_]*)>/), v=ph&&E.vars[ph[1]]; if(ph) say(`(Simulador) Guardado, pero ${ed.L.p} aún tiene <${ph[1]}> sin cambiar${v?`: ${v[1]}; en este laboratorio, ${v[0]}`:''}.`,'m'); },
  cancelEdit(changed=true){ const ed=E.edit; E.edit=null; if(ed&&(changed||!isFile(ed.L.M,ed.L.p))) say(`(Simulador) Has salido sin guardar: ${isFile(ed.L.M,ed.L.p)?`${ed.L.p} no ha cambiado`:`${ed.L.p} no se ha creado`}. Para guardar: Ctrl+X, Y y Enter (o «Guardar y salir»).`,'m'); }, sessions:()=>E.stack };
}

/* ════════════════ ejercicios ════════════════ */
const AULA=`Host server_aula\n    HostName ${SERVER}\n    User alumno\n    Port 22\n    IdentityFile ~/.ssh/id_ed25519\n`;
const AWSCFG=`Host aws\n    HostName ${AWS_IP}\n    User ubuntu\n    Port 22\n    IdentityFile ~/.ssh/labsuser.pem\n`;
function withKey(S,o){ return S.key('pc','alumno','id_ed25519',o); }
function withAula(S,o={}){ const t=withKey(S,o); S.authorize('server','alumno',t); S.known('pc','alumno',SERVER,'server'); S.write('pc','/home/alumno/.ssh/config',AULA+(o.extra||''),0o644); return t; }
function withAws(S){ S.write('pc','/home/alumno/.ssh/labsuser.pem',S.M.pc.f['/home/alumno/Descargas/labsuser.pem'],0o400); delete S.M.pc.f['/home/alumno/Descargas/labsuser.pem']; S.known('pc','alumno',AWS_IP,'aws');
  const p='/home/alumno/.ssh/config'; S.write('pc',p,(S.M.pc.f[p]||'')+AWSCFG,0o644); }
const pcKey=A=>A.tok('pc','/home/alumno/.ssh/id_ed25519');
const cfgHas=(A,host,k,v)=>{ const c=A.cfg('pc','alumno',host); return v instanceof RegExp?v.test(c[k]||''):String(c[k]||'').toLowerCase()===String(v).toLowerCase(); };
/* ── WireGuard: mundos de los ejercicios ── */
const SRV_IP='203.0.113.10', PUB_A='198.51.100.20', PUB_B='198.51.100.70';
const WGSHOW=/(^|\s)wg(\s+show\b|\s*$)/, IPA=/(^|\s)ip (-\w+ )*a(ddr?|ddress)?\b/;
const SRVCFG=`Host servidor\n    HostName ${SRV_IP}\n    User alumno\n    IdentityFile ~/.ssh/id_ed25519\n`;
const ADMIN={alumno:{home:'/home/alumno',sudo:true,nopass:true},root:{home:'/root'}};
function withSrv(S,o={}){ S.machine('srv',{host:'servidor',ips:o.lan?[SRV_IP,'10.20.0.1']:[SRV_IP],pub:SRV_IP,gw:'203.0.113.1',pubDirect:true,users:{...ADMIN,alumno:{...ADMIN.alumno}},pkgs:['openssh-server','curl','netcat-openbsd','iptables']}); S.M.pc.host='cliente';
  const t=withKey(S); S.authorize('srv','alumno',t); S.known('pc','alumno',SRV_IP,'srv'); S.write('pc','/home/alumno/.ssh/config',SRVCFG,0o644);
  if(o.lan) S.machine('nas',{host:'nas',ips:['10.20.0.30'],gw:'10.20.0.254',inet:false,sshd:false,users:{root:{home:'/root'}},svc:[{port:80,bind:'0.0.0.0',name:'nas',http:'<h1>NAS de la empresa · 10.20.0.30</h1>\n<p>Copias de seguridad · Documentos compartidos</p>'}]}); }
function wgDir(S,n){ S.pkg(n,'wireguard'); S.pkg(n,'wireguard-tools'); S.mkdir(n,'/etc/wireguard'); S.M[n].mode['/etc/wireguard']=0o700; }
// el túnel del ejercicio de cliente-servidor, ya hecho
function withWg(S){ withSrv(S,{lan:true}); const kp=S.wgKey(), kv=S.wgKey();
  for(const [n,k] of [['pc',kp],['srv',kv]]){ wgDir(S,n); S.write(n,'/etc/wireguard/private.key',k+'\n',0o600); S.write(n,'/etc/wireguard/public.key',S.wgPub(k)+'\n',0o644); }
  S.write('srv','/etc/wireguard/wg0.conf',`[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\nPrivateKey = ${kv}\n\n# cliente1\n[Peer]\nPublicKey = ${S.wgPub(kp)}\nAllowedIPs = 10.8.0.2/32\n`,0o600);
  S.write('pc','/etc/wireguard/wg0.conf',`[Interface]\nAddress = 10.8.0.2/24\nPrivateKey = ${kp}\n\n[Peer]\nPublicKey = ${S.wgPub(kv)}\nEndpoint = ${SRV_IP}:51820\nAllowedIPs = 10.8.0.0/24\nPersistentKeepalive = 25\n`,0o600);
  S.wgUp('srv','wg0'); S.M.srv.enabled.add('wg-quick@wg0'); const W=S.wgUp('pc','wg0'); W.svc=false; W.port=41641; }
const COMPOSE=`services:
  wireguard:
    image: lscr.io/linuxserver/wireguard:latest
    container_name: wireguard
    cap_add:
      - NET_ADMIN
      - SYS_MODULE
    environment:
      - PUID=1000
      - PGID=1000
      - TZ=Europe/Madrid
      - SERVERURL=${SRV_IP}
      - SERVERPORT=51820
      - PEERS=cliente
      - PEERDNS=auto
      - INTERNAL_SUBNET=10.13.13.0
      - ALLOWEDIPS=0.0.0.0/0
    volumes:
      - ./config:/config
      - /lib/modules:/lib/modules
    ports:
      - 51820:51820/udp
    sysctls:
      - net.ipv4.conf.all.src_valid_mark=1
    restart: unless-stopped
`;
// dos sedes unidas por WireGuard (como el documento de referencia: Raspberry Pi en A, VM de Proxmox en B)
function withSites(S){ const P=S.M.pc; P.host='equipo-a'; P.ips=['192.168.1.50']; P.gw='192.168.1.1'; P.pub=PUB_A;
  P.routes=[{net:'0.0.0.0/0',via:'192.168.1.1',dev:'eth0',def:true},{net:'192.168.1.0/24',dev:'eth0',src:'192.168.1.50'}];
  S.machine('gwa',{host:'raspberrypi',ips:['192.168.1.250'],gw:'192.168.1.1',pub:PUB_A,udpFwd:{18820:51820},os:'Debian GNU/Linux 12 (bookworm)',users:{...ADMIN,alumno:{...ADMIN.alumno}},pkgs:['openssh-server','curl','iptables']});
  S.machine('gwb',{host:'wg-sedeb',ips:['172.26.44.99'],gw:'172.26.44.254',pub:PUB_B,iface:'ens18',udpFwd:{18026:51820},users:{...ADMIN,alumno:{...ADMIN.alumno}},pkgs:['openssh-server','curl','iptables']});
  S.machine('srvb',{host:'intranet-b',ips:['172.26.44.20'],gw:'172.26.44.254',pub:PUB_B,sshd:false,users:{root:{home:'/root'}},svc:[{port:80,bind:'0.0.0.0',name:'intranet-b',http:'<h1>Intranet de la sede B · 172.26.44.20</h1>'}]});
  S.E.dns['sede-a.ddns.net']=PUB_A; S.E.dns['sede-b.ddns.net']=PUB_B;
  const t=withKey(S); S.authorize('gwa','alumno',t); S.authorize('gwb','alumno',t); S.known('pc','alumno','192.168.1.250','gwa'); S.known('pc','alumno','sede-b.ddns.net','gwb');
  S.write('pc','/home/alumno/.ssh/config','Host sede-a\n    HostName 192.168.1.250\n    User alumno\n\nHost sede-b\n    HostName sede-b.ddns.net\n    User alumno\n',0o644); }
const siteConf=(me,addr,key,lanIf,peer,ep,allowed)=>`[Interface]
Address = ${addr}
ListenPort = 51820
PostUp = wg set %i private-key /etc/wireguard/${key}.key
PreUp = sysctl -w net.ipv4.ip_forward=1
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o ${lanIf} -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o ${lanIf} -j MASQUERADE

[Peer]
# ${me==='a'?'sede B':'sede A'}
PublicKey = ${peer}
Endpoint = ${ep}
AllowedIPs = ${allowed}
PersistentKeepalive = 25
`;
const SITE_A=siteConf('a','10.0.0.1/30','host-a','eth0','$(ssh sede-b "sudo cat /etc/wireguard/host-b.pub")','sede-b.ddns.net:18026','172.26.44.0/24, 10.0.0.0/30');
const SITE_B=siteConf('b','10.0.0.2/30','host-b','ens18','$(ssh sede-a "sudo cat /etc/wireguard/host-a.pub")','sede-a.ddns.net:18820','192.168.1.0/24, 10.0.0.0/30');
// plantillas del editor (botones bajo nano): mismo texto que las del enunciado de e-wg-cs
const TPL_SRV=`[Interface]
Address = <VPN_SERVIDOR>/24
ListenPort = <PUERTO>
PrivateKey = <CLAVE_PRIVADA_SERVIDOR>

[Peer]
PublicKey = <CLAVE_PUBLICA_CLIENTE>
AllowedIPs = <VPN_CLIENTE>/32`;
const TPL_CLI=`[Interface]
Address = <VPN_CLIENTE>/24
PrivateKey = <CLAVE_PRIVADA_CLIENTE>

[Peer]
PublicKey = <CLAVE_PUBLICA_SERVIDOR>
Endpoint = <IP_SERVIDOR>:<PUERTO>
AllowedIPs = <RED_VPN>
PersistentKeepalive = 25`;
// sede site-to-site para nano: la clave privada la lee PostUp del fichero .key; solo hay que pegar la pública de la otra sede
const tplSite=(me,o,addr)=>siteConf(me,addr,'host-'+me,`<LAN_${me.toUpperCase()}>`,`<CLAVE_PUBLICA_SEDE_${o.toUpperCase()}>`,`<DNS_${o.toUpperCase()}>:<PUERTO_${o.toUpperCase()}>`,`<RED_${o.toUpperCase()}>, 10.0.0.0/30`).replace(/\n$/,'');
const SPECS={
'e-primera':{ note:`Estás en tu PC (<code>alumno@pc-aula</code>). El servidor del aula es <code>${SERVER}</code>; usuario <code>alumno</code>, contraseña <code>alumno</code>.`,
  checks:[['Has iniciado sesión en el servidor con contraseña',A=>A.logins({to:'server',user:'alumno'}).length>0],
    ['known_hosts del PC guarda la clave del servidor',A=>A.has('pc','/home/alumno/.ssh/known_hosts',A.m('server').hostTok),'Acepta la huella con "yes" la primera vez.'],
    ['Has comprobado dentro del servidor dónde estás (hostname o whoami)',A=>A.ran(/^(hostname|whoami)\b/,'server')],
    ['Has vuelto a tu PC (exit)',A=>A.depth()===1&&A.logins({to:'server'}).length>0]],
  sol:['ssh alumno@192.168.8.105','hostname','whoami','exit','cat ~/.ssh/known_hosts'], ans:['yes','alumno'] },
'e-remoto':{ note:`El servidor <code>${SERVER}</code> ya está en tu known_hosts. Contraseña de <code>alumno</code>: <code>alumno</code>.`,
  setup:S=>S.known('pc','alumno',SERVER,'server'),
  checks:[['Has ejecutado df -h en el servidor sin abrir una sesión',A=>A.ran(/^ssh .*df -h/,'pc')],
    ['Has ejecutado ss -tulpn en remoto',A=>A.ran(/^ssh .*ss -tulpn/,'pc')],
    ['puertos.txt (en el PC) guarda la salida de ss',A=>/:22\b/.test(A.f('pc','/home/alumno/puertos.txt')||''),'Redirige la salida: ssh … "ss -tulpn" > puertos.txt'],
    ['No te has quedado dentro del servidor',A=>A.depth()===1]],
  sol:['ssh alumno@192.168.8.105 "df -h"','ssh alumno@192.168.8.105 "ss -tulpn"','ssh alumno@192.168.8.105 "ss -tulpn" > puertos.txt','cat puertos.txt'], ans:['alumno','alumno','alumno'] },
'e-hostkey':{ note:`Ayer se reinstaló el servidor <code>${SERVER}</code> y tiene una clave de host nueva. Tu known_hosts aún guarda la vieja. Contraseña: <code>alumno</code>.`,
  setup:(S,E)=>{ const old='H'+Math.random().toString(36).slice(2,25); E.keys[old]={type:'ed25519',comment:'root@server-viejo'}; S.write('pc','/home/alumno/.ssh/known_hosts',`${SERVER} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${old}\n`); E.oldTok=old; },
  checks:[['Has borrado la clave antigua con ssh-keygen -R',A=>A.ran(/ssh-keygen\b.*-R/,'pc')&&!A.has('pc','/home/alumno/.ssh/known_hosts',A.E.oldTok)],
    ['known_hosts tiene la clave nueva del servidor',A=>A.has('pc','/home/alumno/.ssh/known_hosts',A.m('server').hostTok)],
    ['Has vuelto a conectar al servidor',A=>A.logins({to:'server'}).length>0]],
  sol:['ssh alumno@192.168.8.105','ssh-keygen -R 192.168.8.105','ssh alumno@192.168.8.105','exit'], ans:['yes','alumno'] },
'e-keygen':{ note:'Tu PC todavía no tiene la carpeta <code>~/.ssh</code>.',
  checks:[['Existe el par ed25519 (~/.ssh/id_ed25519 y .pub)',A=>A.keyOf('pc','/home/alumno/.ssh/id_ed25519')&&A.f('pc','/home/alumno/.ssh/id_ed25519.pub')],
    ['La clave privada tiene permisos 600',A=>A.mode('pc','/home/alumno/.ssh/id_ed25519')===0o600],
    ['Existe también una clave RSA de 4096 bits',A=>{ const k=A.keyOf('pc','/home/alumno/.ssh/id_rsa'); return k&&k.bits===4096; },'ssh-keygen -t rsa -b 4096'],
    ['Has mirado la clave pública (cat …pub)',A=>A.ran(/^cat .*\.pub/)]],
  sol:['ssh-keygen -t ed25519 -C "alumno@pc-aula"','ssh-keygen -t rsa -b 4096','ls -l ~/.ssh','cat ~/.ssh/id_ed25519.pub'], ans:['','','','','',''] },
'e-copyid':{ note:`Ya tienes el par <code>~/.ssh/id_ed25519</code> (sin passphrase). El servidor <code>${SERVER}</code> está en known_hosts. Contraseña: <code>alumno</code>.`,
  setup:S=>{ withKey(S); S.known('pc','alumno',SERVER,'server'); },
  checks:[['authorized_keys del servidor contiene tu clave pública',A=>A.has('server','/home/alumno/.ssh/authorized_keys',pcKey(A))],
    ['Has entrado con la clave, sin contraseña',A=>A.logins({to:'server',meth:m=>m.includes('publickey')}).length>0],
    ['Has vuelto a tu PC',A=>A.depth()===1]],
  sol:['ssh-copy-id alumno@192.168.8.105','ssh alumno@192.168.8.105','cat ~/.ssh/authorized_keys','exit'], ans:['alumno'] },
'e-copy-win':{ note:`Simulamos el método sin <code>ssh-copy-id</code> (el de Windows) en la terminal del laboratorio. Ya tienes <code>~/.ssh/id_ed25519</code>. Contraseña: <code>alumno</code>.`,
  setup:S=>{ withKey(S); S.known('pc','alumno',SERVER,'server'); },
  checks:[['Has enviado la clave por una tubería (|) a ssh',A=>A.ran(/(cat|type) .*\.pub.*\|\s*ssh /,'pc'),'type/cat del .pub | ssh usuario@ip "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"'],
    ['authorized_keys del servidor contiene tu clave',A=>A.has('server','/home/alumno/.ssh/authorized_keys',pcKey(A))],
    ['Has entrado con la clave',A=>A.logins({to:'server',meth:m=>m.includes('publickey')}).length>0]],
  sol:['cat ~/.ssh/id_ed25519.pub | ssh alumno@192.168.8.105 "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"','ssh alumno@192.168.8.105 "hostname"'], ans:['alumno'] },
'e-config':{ note:`Tu clave ya está autorizada en el servidor y el servidor está en known_hosts. Todavía no existe <code>~/.ssh/config</code>.`,
  setup:S=>{ const t=withKey(S); S.authorize('server','alumno',t); S.known('pc','alumno',SERVER,'server'); },
  checks:[['~/.ssh/config tiene Host server_aula con HostName 192.168.8.105',A=>cfgHas(A,'server_aula','hostname',SERVER)],
    ['…con User alumno e IdentityFile',A=>cfgHas(A,'server_aula','user','alumno')&&cfgHas(A,'server_aula','identityfile',/id_ed25519$/)],
    ['Has entrado con ssh server_aula',A=>A.logins({to:'server',host:'server_aula'}).length>0],
    ['Has ejecutado un comando remoto con el atajo',A=>A.ran(/^ssh server_aula \S/,'pc')]],
  sol:[{line:'cat > ~/.ssh/config << EOF',body:AULA},'ssh server_aula','exit','ssh server_aula "hostname"'], ans:[] },
'e-agent':{ note:`Tu clave <code>id_ed25519</code> tiene passphrase: <code>clave-secreta</code>. Ya está autorizada en el servidor y existe el atajo <code>server_aula</code>.`,
  setup:S=>withAula(S,{pass:'clave-secreta'}),
  checks:[['Has arrancado el agente en esta terminal',A=>A.flags.agent],['Has cargado tu clave en el agente (ssh-add)',A=>A.flags.added],['Has listado las claves del agente (ssh-add -l)',A=>A.flags.listed],
    ['Has entrado usando el agente, sin teclear la passphrase',A=>A.logins({to:'server',meth:m=>m.includes('publickey(agente)')}).length>0]],
  sol:['eval $(ssh-agent -s)','ssh-add ~/.ssh/id_ed25519','ssh-add -l','ssh server_aula "hostname"'], ans:['clave-secreta'] },
'e-aws':{ note:`Has descargado <code>labsuser.pem</code> de AWS Academy en <code>~/Descargas</code>. La instancia EC2 tiene IP pública <code>${AWS_IP}</code> y usuario <code>ubuntu</code>.`,
  checks:[['labsuser.pem está en ~/.ssh',A=>!!A.f('pc','/home/alumno/.ssh/labsuser.pem')],['…con permisos 400 o 600',A=>[0o400,0o600].includes(A.mode('pc','/home/alumno/.ssh/labsuser.pem')),'chmod 400 ~/.ssh/labsuser.pem'],
    ['~/.ssh/config tiene Host aws (HostName, User ubuntu, IdentityFile)',A=>cfgHas(A,'aws','hostname',AWS_IP)&&cfgHas(A,'aws','user','ubuntu')&&cfgHas(A,'aws','identityfile',/labsuser\.pem$/)],
    ['Has entrado a la instancia con ssh aws',A=>A.logins({to:'aws',host:'aws'}).length>0]],
  sol:['mkdir -p ~/.ssh','mv ~/Descargas/labsuser.pem ~/.ssh/','chmod 400 ~/.ssh/labsuser.pem',{line:'cat >> ~/.ssh/config << EOF',body:AWSCFG},'ssh aws','hostname','exit'], ans:['yes'] },
'e-root':{ note:`Tu clave está autorizada y tienes el atajo <code>server_aula</code>. Contraseña de alumno (y de sudo): <code>alumno</code>. Root tiene contraseña <code>toor</code>.`,
  setup:S=>withAula(S),
  checks:[['sshd_config en uso: PermitRootLogin no',A=>A.eff('server','permitrootlogin')==='no','Edita con sudo y reinicia: sudo systemctl restart ssh'],
    ['sshd_config en uso: PasswordAuthentication no',A=>A.eff('server','passwordauthentication')==='no'],
    ['Has validado la configuración con sudo sshd -t',A=>A.ran(/sudo sshd -t|^sshd -t/,'server')],
    ['Has comprobado que sin clave ya no se puede entrar',A=>A.tried(/PubkeyAuthentication=no|root@/)&&A.E.hist.some(h=>!h.ok&&/^ssh /.test(h.cmd)&&h.m==='pc')],
    ['Sigues entrando con tu clave',A=>A.logins({to:'server',meth:m=>m.includes('publickey')}).some(l=>l.t>A.E.hist.findIndex(h=>/systemctl restart ssh/.test(h.cmd)))]],
  sol:['ssh server_aula',"sudo sed -i 's/^#PermitRootLogin prohibit-password/PermitRootLogin no/' /etc/ssh/sshd_config","sudo sed -i 's/^#PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config",'sudo sshd -t','sudo systemctl restart ssh','exit','ssh root@192.168.8.105','ssh -o PubkeyAuthentication=no alumno@192.168.8.105','ssh server_aula "hostname"'], ans:['alumno'] },
'e-puerto':{ note:`Tu clave está autorizada y tienes el atajo <code>server_aula</code>. Contraseña de sudo: <code>alumno</code>.`,
  setup:S=>withAula(S),
  checks:[['El servidor escucha en el puerto 2222',A=>A.eff('server','port')===2222],['MaxAuthTries 3 y LoginGraceTime 30s',A=>A.eff('server','maxauthtries')==='3'&&/^30s?$/.test(A.eff('server','logingracetime'))],
    ['AllowUsers incluye a alumno',A=>A.eff('server','allowusers').includes('alumno')],['DenyUsers bloquea apache y mysql',A=>['apache','mysql'].every(u=>A.eff('server','denyusers').includes(u))],
    ['El atajo server_aula usa Port 2222',A=>cfgHas(A,'server_aula','port','2222')],['Has entrado por el puerto 2222',A=>A.logins({to:'server',port:2222}).length>0]],
  sol:['ssh server_aula',{line:'sudo tee -a /etc/ssh/sshd_config << EOF',body:'Port 2222\nMaxAuthTries 3\nLoginGraceTime 30s\nAllowUsers alumno profesor\nDenyUsers apache mysql\n'},'sudo sshd -t','sudo systemctl restart ssh','ss -tln','exit',"sed -i 's/Port 22/Port 2222/' ~/.ssh/config",'ssh server_aula'], ans:['alumno','yes'] },
'e-scp':{ note:`Tienes el atajo <code>server_aula</code>. En tu PC: <code>~/practicas/config.txt</code> y la carpeta <code>~/practicas/web/</code>. En el servidor existe <code>~/proyectos/</code>.`,
  setup:S=>{ withAula(S); S.write('pc','/home/alumno/practicas/config.txt','modo=produccion\npuerto=8080\n'); S.write('pc','/home/alumno/practicas/web/index.html','<h1>Mi web</h1>\n'); S.write('pc','/home/alumno/practicas/web/css/estilo.css','h1{color:navy}\n'); S.mkdir('server','/home/alumno/proyectos'); S.E.stack[0].cwd='/home/alumno/practicas'; },
  checks:[['config.txt está en el home del servidor',A=>!!A.f('server','/home/alumno/config.txt')],['Has descargado /var/log/syslog a tu carpeta practicas',A=>/sshd/.test(A.f('pc','/home/alumno/practicas/syslog')||'')],
    ['La carpeta web (con css/) está en ~/proyectos del servidor',A=>!!A.f('server','/home/alumno/proyectos/web/css/estilo.css')]],
  sol:['scp config.txt server_aula:/home/alumno/','scp server_aula:/var/log/syslog .','scp -r web server_aula:/home/alumno/proyectos/','ssh server_aula "ls -R proyectos"'], ans:[] },
'e-sftp':{ note:`Tienes el atajo <code>server_aula</code>. En tu PC, <code>~/practicas/informe.pdf</code>; en el servidor, <code>~/notas.txt</code>.`,
  setup:S=>{ withAula(S); S.write('pc','/home/alumno/practicas/informe.pdf','%PDF-1.7 informe de prácticas\n'); S.write('server','/home/alumno/notas.txt','SRI: 8,5\n'); S.E.stack[0].cwd='/home/alumno/practicas'; },
  checks:[['Has subido informe.pdf a la carpeta entregas del servidor',A=>!!A.f('server','/home/alumno/entregas/informe.pdf')],['Has descargado notas.txt a ~/practicas',A=>!!A.f('pc','/home/alumno/practicas/notas.txt')],['Has cerrado la sesión sftp',A=>A.depth()===1&&A.ran(/^sftp /)]],
  sol:['sftp server_aula','ls','lls','mkdir entregas','cd entregas','put informe.pdf','cd ..','get notas.txt','quit'], ans:[] },
'e-rsync':{ note:`Tienes el atajo <code>server_aula</code>. En tu PC, <code>~/web/</code>. En el servidor hay una copia antigua en <code>~/backup/web/</code> (con un fichero que ya no existe en tu PC).`,
  setup:S=>{ withAula(S); S.write('pc','/home/alumno/web/index.html','<h1>Versión 2</h1>\n'); S.write('pc','/home/alumno/web/contacto.html','<p>Escríbenos</p>\n'); S.write('pc','/home/alumno/web/img/logo.svg','<svg/>\n');
    S.write('server','/home/alumno/backup/web/index.html','<h1>Versión 1</h1>\n'); S.write('server','/home/alumno/backup/web/viejo.html','<p>borrar</p>\n'); S.write('server','/home/alumno/backup/web/img/logo.svg','<svg/>\n'); },
  checks:[['La copia del servidor es idéntica a ~/web',A=>{ const P=A.m('pc'), Sv=A.m('server'); const a=Object.keys(P.f).filter(k=>k.startsWith('/home/alumno/web/')).map(k=>k.slice(17)), b=Object.keys(Sv.f).filter(k=>k.startsWith('/home/alumno/backup/web/')).map(k=>k.slice(24)); return a.length===b.length&&a.every(k=>P.f['/home/alumno/web/'+k]===Sv.f['/home/alumno/backup/web/'+k]); },'Ojo a la barra final del origen: ~/web/'],
    ['viejo.html ya no está en el servidor (--delete)',A=>!A.f('server','/home/alumno/backup/web/viejo.html')],['Has sincronizado al menos dos veces (la segunda solo envía cambios)',A=>(A.E.rsyncs||0)>=2]],
  sol:['rsync -avz --delete ~/web/ server_aula:/home/alumno/backup/web/','echo "<p>nuevo</p>" >> ~/web/contacto.html','rsync -avz --delete ~/web/ server_aula:/home/alumno/backup/web/'], ans:[] },
'e-sshfs':{ note:`Estás en Ubuntu (WSL). Tienes el atajo <code>server_aula</code>. Contraseña de sudo: <code>alumno</code>. sshfs aún no está instalado.`,
  setup:S=>withAula(S),
  checks:[['sshfs está instalado',A=>A.pkg('pc','sshfs')],['Has montado el home del servidor',A=>A.flags.mounted],['desde-pc.txt existe en el servidor',A=>/hola/.test(A.f('server','/home/alumno/desde-pc.txt')||''),'Crea el fichero dentro de la carpeta montada'],
    ['Has desmontado la carpeta al final',A=>A.flags.unmounted&&!Object.keys(A.m('pc').mounts).length]],
  sol:['sudo apt install sshfs','mkdir -p ~/server-home','sshfs server_aula:/home/alumno ~/server-home','ls ~/server-home','echo "hola desde el PC" > ~/server-home/desde-pc.txt','ssh server_aula "cat desde-pc.txt"','fusermount3 -u ~/server-home'], ans:['alumno'] },
'e-x11':{ note:`Tienes el atajo <code>server_aula</code>. El servidor tiene <code>gedit</code> instalado. Tu PC tiene servidor gráfico (WSLg o Linux con escritorio).`,
  setup:S=>withAula(S),
  checks:[['Has comprobado X11Forwarding en el servidor',A=>A.ran(/X11Forwarding/i)],['Has abierto una sesión con -X',A=>A.logins({to:'server',X:true}).length>0],['Has lanzado gedit y su ventana ha aparecido en tu PC',A=>A.flags.gui&&A.flags.gui.m==='server']],
  sol:['ssh server_aula "grep X11Forwarding /etc/ssh/sshd_config"','ssh -X server_aula','echo $DISPLAY','gedit','exit'], ans:[] },
'e-tunel-l':{ note:`El servidor remoto es <code>${SERVER}</code>: puedes escribir la IP (<code>alumno@${SERVER}</code>) o el atajo <code>server_aula</code>, que apunta a ella. En el servidor, MySQL escucha solo en <code>127.0.0.1:3306</code>. La contraseña de MySQL puede ser cualquiera.`,
  setup:S=>withAula(S),
  checks:[['Túnel local: 8080 de tu PC → localhost:3306 del servidor',A=>A.tuns({type:'L',port:8080,dPort:3306,srv:'server'}).length>0||A.ran(/ssh .*-\w*L ?8080:(localhost|127\.0\.0\.1):3306/)],
    ['Has llegado a MySQL del servidor a través del túnel',A=>A.seen({mysql:/:8080$/,from:'pc'}).length>0||A.seen({nc:/:8080$/,from:'pc',svc:'mysqld'}).length>0],
    ['Has cerrado el túnel al terminar',A=>!A.tuns({type:'L',port:8080}).length&&A.ran(/ssh .*-\w*L ?8080/)]],
  sol:['nc -vz 192.168.8.105 3306','ssh -L 8080:localhost:3306 -N -f server_aula','ss -tln','mysql -h 127.0.0.1 -P 8080 -u alumno -p','pkill -f "ssh -L 8080"'], ans:['x'] },
'e-tunel-r':{ note:`El servidor remoto es <code>${SERVER}</code>: puedes escribir la IP (<code>alumno@${SERVER}</code>) o el atajo <code>server_aula</code>, que apunta a ella. Tu portátil sirve una demo web en <code>localhost:80</code> (solo local). Contraseña de sudo: <code>alumno</code>. El servidor tiene GatewayPorts por defecto (no).`,
  setup:S=>{ withAula(S); S.svc('pc',{port:80,bind:'127.0.0.1',name:'python3',http:'<h1>Demo del portátil de alumno</h1>'}); },
  checks:[['El servidor tiene GatewayPorts yes (o clientspecified) en uso',A=>['yes','clientspecified'].includes(A.eff('server','gatewayports')),'Guardar el fichero no basta: en el servidor, sudo systemctl restart ssh (compruébalo con sudo sshd -T | grep gatewayports)'],['Túnel inverso: 9090 del servidor (0.0.0.0) → localhost:80 de tu PC',A=>A.tuns({type:'R',port:9090,bind:'0.0.0.0',on:'server'}).length>0,'El túnel se crea con la configuración de ese momento: ciérralo y vuelve a abrirlo tras reiniciar sshd. Con clientspecified indica tú la dirección: -R 0.0.0.0:9090:localhost:80'],
    ['Un equipo de la red ve tu demo en http://192.168.8.105:9090',A=>A.seen({svc:'python3',from:'pc'}).length>0&&A.tried(/curl .*192\.168\.8\.105:9090/)]],
  sol:['ssh -R 9090:localhost:80 -N -f server_aula','curl 192.168.8.105:9090','ssh server_aula "curl -s localhost:9090"','pkill -f "ssh -R 9090"','ssh server_aula',"sudo sed -i 's/^#GatewayPorts no/GatewayPorts yes/' /etc/ssh/sshd_config",'sudo systemctl restart ssh','exit','ssh -R 9090:localhost:80 -N -f server_aula','curl 192.168.8.105:9090'], ans:['alumno'] },
'e-bastion':{ note:`La intranet está en <code>10.10.0.20:80</code>, en una red privada. Solo <code>bastion</code> (192.168.8.110) llega a ella. Usuario <code>student</code>, contraseña <code>student</code>.`,
  checks:[['Has comprobado que desde tu PC no llegas a 10.10.0.20',A=>A.E.hist.some(h=>!h.ok&&/(curl|nc) .*10\.10\.0\.20/.test(h.cmd))],
    ['Túnel local por el bastión: 8081 → 10.10.0.20:80',A=>A.tuns({type:'L',port:8081,dHost:'10.10.0.20',dPort:80,srv:'bastion'}).length>0||A.tuns({type:'L',port:8081,dHost:'interno',dPort:80,srv:'bastion'}).length>0],
    ['Has visto la intranet en localhost:8081',A=>A.seen({svc:'apache2',from:'pc'}).length>0]],
  sol:['curl 10.10.0.20','ssh -L 8081:10.10.0.20:80 -N -f student@bastion','curl localhost:8081'], ans:['yes','student'] },
'e-socks':{ note:`Tienes el atajo <code>aws</code> (EC2 en Virginia, ${AWS_IP}). Tu PC sale a Internet por la IP del instituto.`,
  setup:S=>withAws(S),
  checks:[['Has visto tu IP pública sin proxy',A=>A.seen({ip:NAT_AULA,from:'pc'}).length>0],['Proxy SOCKS: puerto 1080 a través de aws',A=>A.ran(/ssh .*-\w*D ?1080.* aws|ssh .*aws.*-\w*D ?1080/)],
    ['Con el proxy, Internet te ve con la IP de AWS',A=>A.seen({ip:AWS_IP,from:'pc'}).length>0],['Has cerrado el proxy al terminar',A=>!A.tuns({type:'D',port:1080}).length]],
  sol:['curl ifconfig.me','ssh -D 1080 -N -f aws','ss -tln','curl --socks5-hostname localhost:1080 ifconfig.me','curl --socks5-hostname localhost:1080 ipinfo.io','pkill -f "ssh -D 1080"'], ans:[] },
'e-tsocks':{ note:`Tienes el atajo <code>aws</code>. En la VPC de AWS hay otra instancia privada, <code>172.31.26.156</code>, sin IP pública. Contraseña de sudo: <code>alumno</code>.`,
  setup:S=>withAws(S),
  checks:[['tsocks instalado y configurado (server 127.0.0.1, tipo 5, puerto 1080)',A=>{ const c=A.f('pc','/etc/tsocks.conf')||''; return /^\s*server\s*=\s*127\.0\.0\.1/m.test(c)&&/^\s*server_type\s*=\s*5/m.test(c)&&/^\s*server_port\s*=\s*1080/m.test(c); }],
    ['tsocks curl ifconfig.me muestra la IP de AWS',A=>A.seen({ip:AWS_IP,from:'pc'}).length>0&&A.ran(/^tsocks curl/)],
    ['Has llegado al puerto 22 de la instancia privada 172.31.26.156',A=>A.seen({nc:'172.31.26.156:22',via:'aws'}).length>0]],
  sol:['sudo apt install tsocks',{line:'sudo tee /etc/tsocks.conf << EOF',body:'local = 192.168.8.0/255.255.255.0\nserver = 127.0.0.1\nserver_type = 5\nserver_port = 1080\n'},'ssh -D 1080 -N -f aws','tsocks curl ifconfig.me','nc -vz -w 3 172.31.26.156 22','tsocks nc -vz 172.31.26.156 22'], ans:['alumno'] },
'e-jump':{ note:`<code>interno</code> (10.10.0.20) solo es accesible desde <code>bastion</code>. El administrador ya autorizó tu clave <code>~/.ssh/id_ed25519</code> en <code>student@bastion</code> y en <code>admin@interno</code>.`,
  setup:S=>{ const t=withKey(S); S.authorize('bastion','student',t); S.authorize('interno','admin',t); },
  checks:[['Has entrado en interno saltando por el bastión (-J)',A=>A.logins({to:'interno',user:'admin',jump:true}).length>0],
    ['~/.ssh/config: Host interno con ProxyJump',A=>cfgHas(A,'interno','proxyjump',/bastion/)],['Has usado el atajo: ssh interno',A=>A.logins({to:'interno',host:'interno',jump:true}).length>0&&A.ran(/^ssh interno\b/)]],
  sol:['ssh admin@interno','ssh -J student@bastion admin@interno','hostname','exit',{line:'cat >> ~/.ssh/config << EOF',body:'Host bastion\n    User student\n\nHost interno\n    HostName 10.10.0.20\n    User admin\n    ProxyJump bastion\n'},'ssh interno "hostname"'], ans:['yes','yes','yes'] },
'e-2fa':{ note:`Tu clave está autorizada y tienes el atajo <code>server_aula</code>. Contraseña de alumno y de sudo: <code>alumno</code>. <b>No cierres la sesión</b> del servidor hasta comprobar que puedes volver a entrar.`,
  setup:S=>withAula(S),
  checks:[['libpam-google-authenticator instalado y google-authenticator configurado',A=>A.pkg('server','libpam-google-authenticator')&&!!A.f('server','/home/alumno/.google_authenticator')],
    ['/etc/pam.d/sshd carga pam_google_authenticator.so',A=>/^auth\s+required\s+pam_google_authenticator\.so/m.test(A.f('server','/etc/pam.d/sshd')||'')],
    ['sshd en uso: KbdInteractiveAuthentication yes',A=>A.eff('server','kbdinteractiveauthentication')==='yes','La línea "KbdInteractiveAuthentication no" ya existe: cámbiala (en sshd_config gana el primer valor)'],
    ['sshd en uso: AuthenticationMethods publickey,keyboard-interactive',A=>A.eff('server','authenticationmethods')==='publickey,keyboard-interactive'],
    ['Has entrado con clave + código del móvil',A=>A.logins({to:'server',meth:m=>m.join()==='publickey,keyboard-interactive'}).length>0]],
  sol:['ssh server_aula','sudo apt install libpam-google-authenticator','google-authenticator',"sudo sed -i '1i auth required pam_google_authenticator.so nullok' /etc/pam.d/sshd","sudo sed -i 's/^KbdInteractiveAuthentication no/KbdInteractiveAuthentication yes/' /etc/ssh/sshd_config",'echo "AuthenticationMethods publickey,keyboard-interactive" | sudo tee -a /etc/ssh/sshd_config','sudo sshd -t','sudo systemctl restart ssh','exit','movil','ssh server_aula'], ans:['alumno','n','y','y','y','@code','alumno'] },
'e-sshuttle':{ note:`Tienes el atajo <code>aws</code> (${AWS_IP}). sshuttle no está instalado. Contraseña de sudo: <code>alumno</code>.`,
  setup:S=>withAws(S),
  checks:[['sshuttle instalado',A=>A.pkg('pc','sshuttle')],['VPN completa por aws excluyendo la IP del servidor',A=>A.ran(/^(sudo )?sshuttle .*0\.0\.0\.0\/0.*-x 54\.234\.203\.133|^(sudo )?sshuttle .*-x 54\.234\.203\.133.*0\.0\.0\.0\/0/)],
    ['Con la VPN, Internet te ve con la IP de AWS',A=>A.seen({ip:AWS_IP,from:'pc'}).length>0],['Llegas a la instancia privada 172.31.26.156:22',A=>A.seen({nc:'172.31.26.156:22',from:'pc'}).length>0],['Has cerrado la VPN',A=>!A.shuttle()&&A.ran(/sshuttle/)]],
  sol:['sudo apt install sshuttle','curl ifconfig.me','sshuttle --dns -r aws 0.0.0.0/0 -x 54.234.203.133','curl ifconfig.me','curl ipinfo.io','nc -vz 172.31.26.156 22','sudo killall sshuttle','curl ifconfig.me'], ans:['alumno'] },
'e-vpn-tun':{ note:`Tienes el atajo <code>aws</code> (usuario ubuntu, sudo sin contraseña). En tu PC la contraseña de sudo es <code>alumno</code> y tu puerta de enlace es <code>192.168.8.1</code>. La interfaz de red de la EC2 se llama <code>ens5</code>.`,
  setup:S=>withAws(S),
  checks:[['aws: PermitTunnel yes y root solo con clave',A=>A.eff('aws','permittunnel')==='yes'&&['prohibit-password','yes'].includes(A.eff('aws','permitrootlogin'))],
    ['tun0 con IP y levantada en los dos extremos',A=>{ const a=A.m('pc').links.tun0, b=A.m('aws').links.tun0; return a&&b&&a.addr&&b.addr&&a.up&&b.up; },'Falta "ip link set tun0 up" (no está en las diapositivas)'],
    ['aws reenvía paquetes y enmascara 10.10.10.0/24 por ens5',A=>A.m('aws').sysctl['net.ipv4.ip_forward']==='1'&&A.m('aws').nat.some(n=>n.out==='ens5'),'La interfaz de una EC2 actual es ens5, no eth0 (mírala con ip a)'],
    ['Rutas en el PC: /32 al servidor + 0.0.0.0/1 + 128.0.0.0/1 por tun0',A=>{ const r=A.m('pc').routes; return r.some(x=>x.net==='0.0.0.0/1'&&x.dev==='tun0')&&r.some(x=>x.net==='128.0.0.0/1'&&x.dev==='tun0')&&r.some(x=>x.net===AWS_IP+'/32'); }],
    ['curl ifconfig.me sale por la IP de AWS (sin proxy ni sshuttle)',A=>A.seen({ip:AWS_IP,from:'pc'}).length>0&&!A.shuttle()]],
  sol:['ssh aws',"sudo sed -i 's/^#PermitTunnel no/PermitTunnel yes/' /etc/ssh/sshd_config","sudo sed -i 's/^#PermitRootLogin prohibit-password/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config",'sudo cp ~/.ssh/authorized_keys /root/.ssh/authorized_keys','sudo systemctl restart ssh','sudo sysctl -w net.ipv4.ip_forward=1','sudo iptables -t nat -A POSTROUTING -s 10.10.10.0/24 -o ens5 -j MASQUERADE','exit',
    'sudo ssh -i ~/.ssh/labsuser.pem -w any:any -fN root@54.234.203.133','sudo ip addr add 10.10.10.2/24 peer 10.10.10.1 dev tun0','sudo ip link set tun0 up','ssh aws "sudo ip addr add 10.10.10.1/24 peer 10.10.10.2 dev tun0 && sudo ip link set tun0 up"','ping -c 2 10.10.10.1',
    'sudo ip route add 54.234.203.133/32 via 192.168.8.1','sudo ip route add 0.0.0.0/1 via 10.10.10.1 dev tun0','sudo ip route add 128.0.0.0/1 via 10.10.10.1 dev tun0','curl ifconfig.me'], ans:['alumno','yes'] },
'e-wg-cs':{ note:`Trabajas en el cliente (<code>cliente</code>, 192.168.8.230), que sale a Internet por el NAT del instituto. En Internet está el servidor, <code>servidor</code> (<code>${SRV_IP}</code>), con el atajo <code>ssh servidor</code> (usuario alumno, sudo sin contraseña). En el cliente la contraseña de sudo es <code>alumno</code>. Ninguno de los dos tiene WireGuard instalado.`,
  setup:S=>withSrv(S),
  checks:[['WireGuard instalado en el cliente y en el servidor',A=>A.pkg('pc','wireguard-tools')&&A.pkg('srv','wireguard-tools')],
    ['Claves privadas y wg0.conf solo legibles por root (600) en los dos equipos',A=>['pc','srv'].every(n=>{ const W=A.wg(n,'wg0'); if(!W||!W.priv) return false; const fs=A.files(n,/^\/etc\/wireguard\//).filter(f=>f.endsWith('.conf')||(A.f(n,f)||'').includes(W.priv)); return fs.length>1&&fs.every(f=>!(A.mode(n,f)&0o077)); }),'wg genkey | sudo tee fichero crea el fichero con permisos 644: después, sudo chmod 600 (o umask 077 antes de generarla)'],
    ['Servidor: wg0 activa con 10.8.0.1/24, ListenPort 51820 y arranque automático',A=>{ const W=A.wg('srv','wg0'); return W&&W.addr.includes('10.8.0.1/24')&&W.port===51820&&W.svc&&A.m('srv').enabled.has('wg-quick@wg0'); },'sudo systemctl enable --now wg-quick@wg0 (enable = al arrancar; --now = y ahora)'],
    ['Servidor: el [Peer] del cliente lleva su clave pública y AllowedIPs = 10.8.0.2/32',A=>{ const W=A.wg('srv','wg0'), P=A.wg('pc','wg0'); return W&&P&&P.priv&&W.peers.some(p=>p.pub===A.wgPub(P.priv)&&p.allowed.join()==='10.8.0.2/32'); },'En el servidor, cada cliente es un [Peer] con SU IP del túnel en /32'],
    ['Cliente: wg0 con 10.8.0.2/24 y Endpoint 203.0.113.10:51820',A=>{ const W=A.wg('pc','wg0'); return W&&W.addr.includes('10.8.0.2/24')&&W.peers.some(p=>p.ep&&p.ep.ip===SRV_IP&&p.ep.port===51820); }],
    ['Cliente: peer con la pública del servidor, AllowedIPs = 10.8.0.0/24 y PersistentKeepalive = 25',A=>{ const W=A.wg('pc','wg0'), S=A.wg('srv','wg0'); return W&&S&&S.priv&&W.peers.some(p=>p.pub===A.wgPub(S.priv)&&p.allowed.join()==='10.8.0.0/24'&&p.ka===25); },'En el cliente, pega la clave pública del servidor y revisa AllowedIPs y PersistentKeepalive'],
    ['Handshake hecho y comprobado con wg show en los dos extremos',A=>A.hs(A.wg('pc','wg0'),A.wg('srv','wg0'))&&A.ran(WGSHOW,'pc')&&(A.ran(WGSHOW,'srv')||A.ran(/^ssh .*\bwg\b/,'pc')),'wg show necesita root: sudo wg show. Busca "latest handshake"'],
    ['IP del túnel comprobada con ip a en el cliente y en el servidor',A=>A.ran(IPA,'pc')&&(A.ran(IPA,'srv')||A.ran(/^ssh .*\bip (-\w+ )*a/,'pc'))],
    ['ping por el túnel en los dos sentidos (10.8.0.1 ⇄ 10.8.0.2)',A=>A.seen({ping:'10.8.0.1',from:'pc'}).length>0&&A.seen({ping:'10.8.0.2',from:'srv'}).length>0]],
  sol:['sudo apt install wireguard','wg genkey | sudo tee /etc/wireguard/private.key | wg pubkey | sudo tee /etc/wireguard/public.key','sudo chmod 600 /etc/wireguard/private.key',
    'sudo cat /etc/wireguard/public.key | ssh servidor "cat > cliente.pub"','ssh servidor','sudo apt install wireguard','wg genkey | sudo tee /etc/wireguard/private.key | wg pubkey | sudo tee /etc/wireguard/public.key','sudo chmod 600 /etc/wireguard/private.key',
    {line:'sudo tee /etc/wireguard/wg0.conf << EOF',body:'[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\nPrivateKey = $(sudo cat /etc/wireguard/private.key)\n\n# cliente1\n[Peer]\nPublicKey = $(cat cliente.pub)\nAllowedIPs = 10.8.0.2/32\n'},
    'sudo chmod 600 /etc/wireguard/wg0.conf','sudo systemctl enable --now wg-quick@wg0','sudo wg show','ip a show wg0','exit',
    {line:'sudo tee /etc/wireguard/wg0.conf << EOF',body:'[Interface]\nAddress = 10.8.0.2/24\nPrivateKey = $(sudo cat /etc/wireguard/private.key)\n\n[Peer]\nPublicKey = $(ssh servidor "sudo cat /etc/wireguard/public.key")\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 10.8.0.0/24\nPersistentKeepalive = 25\n'},
    'sudo chmod 600 /etc/wireguard/wg0.conf','sudo wg-quick up wg0','sudo wg show','ip a show wg0','ping -c 3 10.8.0.1','ssh servidor "ping -c 3 10.8.0.2"','ssh servidor "sudo wg show"'], ans:['alumno'],
  tpl:[['wg0.conf del servidor',TPL_SRV],['wg0.conf del cliente',TPL_CLI]],
  vars:{IP_SERVIDOR:[SRV_IP,'IP pública (o DNS) del servidor'],PUERTO:['51820','puerto UDP de WireGuard en el servidor'],VPN_SERVIDOR:['10.8.0.1','IP del servidor dentro de la VPN'],
    VPN_CLIENTE:['10.8.0.2','IP del cliente dentro de la VPN'],RED_VPN:['10.8.0.0/24','red de la VPN: lo que el cliente manda por el túnel'],
    // claves: [cómo verla, qué es, dónde está (para las pruebas)]
    CLAVE_PRIVADA_SERVIDOR:['cat private.key (servidor, como root)','clave privada del servidor',['srv','/etc/wireguard/private.key']],
    CLAVE_PUBLICA_CLIENTE:['cat /home/alumno/cliente.pub (servidor)','clave pública del cliente',['srv','/home/alumno/cliente.pub']],
    CLAVE_PUBLICA_SERVIDOR:['cat public.key (servidor, como root)','clave pública del servidor',['srv','/etc/wireguard/public.key']],
    CLAVE_PRIVADA_CLIENTE:['cat private.key (cliente, como root)','clave privada del cliente',['pc','/etc/wireguard/private.key']]} },
'e-wg-split':{ note:`El túnel del lab 1 ya funciona: cliente <code>10.8.0.2</code> ⇄ servidor <code>10.8.0.1</code> (wg0 en los dos; en el servidor arranca con el sistema). Detrás del servidor, en su segunda tarjeta (<code>eth1</code>, <code>10.20.0.1</code>), está la red privada de la empresa <code>10.20.0.0/24</code> con un NAS web en <code>10.20.0.30</code>. La puerta de enlace de esa red es el router de la empresa (<code>10.20.0.254</code>), no el servidor. Sudo del cliente: <code>alumno</code>; en el servidor, sin contraseña.`,
  setup:S=>withWg(S),
  checks:[['Has comprobado por dónde sale cada destino (ip route get)',A=>A.ran(/\bip (-\w+ )*r\w* get\b/,'pc')],
    ['Servidor: reenvío de paquetes activado y persistente',A=>A.m('srv').sysctl['net.ipv4.ip_forward']==='1'&&[...A.files('srv',/^\/etc\/sysctl\.d\/.+\.conf$/),'/etc/sysctl.conf'].some(f=>A.sysFile('srv',f).some(([k,v])=>k==='net.ipv4.ip_forward'&&v==='1')),'sysctl -w se pierde al reiniciar: guárdalo en /etc/sysctl.d/99-wireguard.conf y aplícalo con sudo sysctl -p ese_fichero'],
    ['Servidor: NAT hacia la red de la empresa (MASQUERADE por eth1 en PostUp/PostDown)',A=>{ const c=A.conf('srv','/etc/wireguard/wg0.conf'), m=x=>/MASQUERADE/.test(x)&&/-o eth1\b/.test(x); return c.iface.post.some(m)&&c.iface.postdown.some(m)&&A.m('srv').nat.some(n=>n.out==='eth1'); },'El NAS responde a su puerta de enlace (10.20.0.254), que no conoce 10.8.0.0/24. Con MASQUERADE por eth1 el NAS ve llegar los paquetes desde 10.20.0.1 y responde al servidor'],
    ['Split tunnel: llegas al NAS 10.20.0.30 a través de la VPN',A=>A.seen({svc:'nas',from:'pc'}).length>0],
    ['Split tunnel: Internet te sigue viendo con la IP del aula',A=>A.seen({ip:NAT_AULA,from:'pc',wg:true,full:false}).length>0],
    ['Túnel completo: Internet te ve con la IP del servidor',A=>A.seen({ip:SRV_IP,from:'pc',full:true}).length>0,'Con AllowedIPs = 0.0.0.0/0 el servidor reenvía hacia Internet: necesita MASQUERADE de 10.8.0.0/24 por eth0'],
    ['Servidor: NAT hacia Internet (MASQUERADE por eth0 en PostUp/PostDown)',A=>{ const c=A.conf('srv','/etc/wireguard/wg0.conf'), m=x=>/MASQUERADE/.test(x)&&/-o eth0\b/.test(x); return c.iface.post.some(m)&&c.iface.postdown.some(m)&&A.m('srv').nat.some(n=>n.out==='eth0'); }],
    ['Terminas en split tunnel: AllowedIPs = 10.8.0.0/24, 10.20.0.0/24 en el cliente',A=>{ const W=A.wg('pc','wg0'); return W&&!W.full&&W.peers.some(p=>p.allowed.includes('10.20.0.0/24')&&p.allowed.includes('10.8.0.0/24')); }],
    ['El servidor mantiene AllowedIPs = 10.8.0.2/32 para el cliente',A=>{ const W=A.wg('srv','wg0'); return W&&W.peers.some(p=>p.allowed.join()==='10.8.0.2/32'); },'En el servidor, AllowedIPs del peer dice qué IP de origen acepta de ese cliente: no cambia con split ni con full']],
  sol:['ip route get 10.20.0.30','curl 10.20.0.30',"sudo sed -i 's|^AllowedIPs = .*|AllowedIPs = 10.8.0.0/24, 10.20.0.0/24|' /etc/wireguard/wg0.conf",'sudo wg-quick down wg0','sudo wg-quick up wg0','ip route get 10.20.0.30','curl 10.20.0.30',
    'ssh servidor',"echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-wireguard.conf",'sudo sysctl -p /etc/sysctl.d/99-wireguard.conf','exit','curl 10.20.0.30',
    'ssh servidor',"sudo sed -i '5i PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE' /etc/wireguard/wg0.conf","sudo sed -i '6i PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth1 -j MASQUERADE' /etc/wireguard/wg0.conf",
    'sudo systemctl restart wg-quick@wg0','exit','curl 10.20.0.30','curl ifconfig.me',
    "sudo sed -i 's|^AllowedIPs = .*|AllowedIPs = 0.0.0.0/0|' /etc/wireguard/wg0.conf",'sudo wg-quick down wg0','sudo wg-quick up wg0','ip route get 8.8.8.8','curl ifconfig.me',
    'ssh servidor',"sudo sed -i '7i PostUp = iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE' /etc/wireguard/wg0.conf","sudo sed -i '8i PostDown = iptables -t nat -D POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE' /etc/wireguard/wg0.conf",
    'sudo systemctl restart wg-quick@wg0','sudo iptables -t nat -L POSTROUTING -n -v','exit','curl ifconfig.me',
    "sudo sed -i 's|^AllowedIPs = .*|AllowedIPs = 10.8.0.0/24, 10.20.0.0/24|' /etc/wireguard/wg0.conf",'sudo wg-quick down wg0','sudo wg-quick up wg0','curl ifconfig.me','curl 10.20.0.30'], ans:['alumno'],
  vars:{IP_NAS:['10.20.0.30','equipo de la red remota (el NAS)'],RED_VPN:['10.8.0.0/24','red de la VPN'],RED_REMOTA:['10.20.0.0/24','red de la empresa, detrás del servidor'],
    LAN_SERVIDOR:['eth1','interfaz del servidor hacia la red de la empresa (ip -c a)'],WAN_SERVIDOR:['eth0','interfaz del servidor hacia Internet'],VPN_CLIENTE:['10.8.0.2','IP del cliente dentro de la VPN']},
  tpl:[['Cliente: AllowedIPs split','AllowedIPs = 10.8.0.0/24, 10.20.0.0/24'],['Cliente: AllowedIPs completo','AllowedIPs = 0.0.0.0/0'],
    ['Servidor: NAT a la red (eth1)','PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE\nPostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth1 -j MASQUERADE'],
    ['Servidor: NAT a Internet (eth0)','PostUp = iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE\nPostDown = iptables -t nat -D POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE'],
    ['Servidor: ip_forward persistente','net.ipv4.ip_forward=1']] },
'e-wg-docker':{ note:`Mismo servidor (<code>ssh servidor</code>, ${SRV_IP}, sudo sin contraseña), pero esta vez sin WireGuard instalado: montarás el servidor con Docker y la imagen <code>lscr.io/linuxserver/wireguard</code>. El cliente ya tiene <code>wireguard-tools</code>; sudo: <code>alumno</code>.`,
  setup:S=>{ withSrv(S); S.pkg('pc','wireguard'); S.pkg('pc','wireguard-tools'); S.mkdir('pc','/etc/wireguard'); S.M.pc.mode['/etc/wireguard']=0o700; },
  checks:[['Docker y el plugin compose instalados en el servidor',A=>A.pkg('srv','docker.io')&&A.pkg('srv','docker-compose-v2')],
    ['Contenedor wireguard en marcha con NET_ADMIN y 51820/udp publicado',A=>A.ctrs('srv').some(c=>c.running&&(c.caps.includes('NET_ADMIN')||c.priv)&&c.ports.some(p=>p.proto==='udp'&&p.host===51820&&p.ctr===51820)),'El puerto de WireGuard es UDP: "51820:51820/udp" (sin /udp, Docker publica TCP)'],
    ['El contenedor ha generado la configuración del cliente (peer_cliente/peer_cliente.conf)',A=>A.files('srv',/\/peer_cliente\/peer_cliente\.conf$/).length>0,'PEERS=cliente crea /config/peer_cliente/peer_cliente.conf (en el servidor: ./config/peer_cliente/)'],
    ['Cliente: wg0 levantada con esa configuración (DNS incluido: hace falta openresolv)',A=>{ const W=A.wg('pc','wg0'); return W&&W.dns.length>0&&A.ctrs('srv').some(c=>{ const S=(A.m(c.mach)||{wg:{}}).wg.wg0; return S&&S.priv&&W.peers.some(p=>p.pub===A.wgPub(S.priv)); }); }],
    ['Has mirado el handshake dentro del contenedor (docker exec … wg show)',A=>A.ran(/docker exec .*\bwg\b/)&&A.ctrs('srv').some(c=>A.hs(A.wg('pc','wg0'),(A.m(c.mach)||{wg:{}}).wg.wg0))],
    ['ping a 10.13.13.1, el servidor dentro del contenedor',A=>A.seen({ping:'10.13.13.1',from:'pc'}).length>0],
    ['Internet te ve con la IP del servidor',A=>A.seen({ip:SRV_IP,from:'pc',full:true}).length>0]],
  sol:['ssh servidor','sudo apt install docker.io docker-compose-v2','mkdir ~/wireguard','cd ~/wireguard',{line:"cat > compose.yaml << 'EOF'",body:COMPOSE},
    'sudo docker compose up -d','sudo docker compose ps','sudo docker compose logs','ls config','sudo docker exec wireguard wg show','exit',
    'ssh servidor "cat wireguard/config/peer_cliente/peer_cliente.conf" | sudo tee /etc/wireguard/wg0.conf','sudo chmod 600 /etc/wireguard/wg0.conf','sudo wg-quick up wg0','sudo apt install openresolv','sudo wg-quick up wg0',
    'ping -c 3 10.13.13.1','curl ifconfig.me','ssh servidor "sudo docker exec wireguard wg show"'], ans:['alumno'],
  tpl:[['compose.yaml',COMPOSE]],
  vars:{IP_SERVIDOR:[SRV_IP,'IP pública (o DNS) del servidor'],NOMBRE_PEER:['cliente','nombre del cliente en PEERS']} },
'e-wg-s2s':{ note:`Estás en un equipo de la <b>sede A</b> (<code>192.168.1.50</code>). Pasarelas: sede A, una Raspberry Pi (<code>ssh sede-a</code>, 192.168.1.250, interfaz eth0); sede B, una VM Ubuntu (<code>ssh sede-b</code>, 172.26.44.99, entra por DDNS). Las dos con usuario alumno y sudo sin contraseña. Los routers ya redirigen <code>sede-a.ddns.net:18820/udp → 192.168.1.250:51820</code> y <code>sede-b.ddns.net:18026/udp → 172.26.44.99:51820</code>. En la sede B hay una intranet en <code>172.26.44.20</code>. Sudo de tu equipo: <code>alumno</code>.`,
  setup:S=>withSites(S),
  checks:[['Claves de cada sede generadas y protegidas (host-a.key / host-b.key, 600)',A=>[['gwa','host-a'],['gwb','host-b']].every(([n,k])=>A.f(n,`/etc/wireguard/${k}.key`)&&!(A.mode(n,`/etc/wireguard/${k}.key`)&0o077))],
    ['Sede A: wgA 10.0.0.1/30; su peer (B) con AllowedIPs 172.26.44.0/24, 10.0.0.0/30 y Endpoint sede-b.ddns.net:18026',A=>{ const W=A.wg('gwa','wgA'), B=A.wg('gwb','wgB'); return W&&B&&B.priv&&W.addr.includes('10.0.0.1/30')&&W.peers.some(p=>p.pub===A.wgPub(B.priv)&&p.allowed.includes('172.26.44.0/24')&&p.allowed.includes('10.0.0.0/30')&&p.ep&&p.ep.ip===PUB_B&&p.ep.port===18026); },'El Endpoint es el puerto EXTERNO del router de la otra sede (18026), no el 51820'],
    ['Sede B: wgB 10.0.0.2/30; su peer (A) con AllowedIPs 192.168.1.0/24, 10.0.0.0/30 y Endpoint sede-a.ddns.net:18820',A=>{ const W=A.wg('gwb','wgB'), B=A.wg('gwa','wgA'); return W&&B&&B.priv&&W.addr.includes('10.0.0.2/30')&&W.peers.some(p=>p.pub===A.wgPub(B.priv)&&p.allowed.includes('192.168.1.0/24')&&p.allowed.includes('10.0.0.0/30')&&p.ep&&p.ep.ip===PUB_A&&p.ep.port===18820); }],
    ['Las dos pasarelas reenvían (ip_forward) y enmascaran por su interfaz LAN',A=>A.m('gwa').sysctl['net.ipv4.ip_forward']==='1'&&A.m('gwb').sysctl['net.ipv4.ip_forward']==='1'&&A.m('gwa').nat.some(n=>n.out==='eth0')&&A.m('gwb').nat.some(n=>n.out==='ens18'),'La sede B es una VM de Proxmox: su interfaz es ens18 (ip -c a), no eth0'],
    ['wg-quick@wgA y wg-quick@wgB habilitados y en marcha',A=>A.m('gwa').enabled.has('wg-quick@wgA')&&A.m('gwb').enabled.has('wg-quick@wgB')&&(A.wg('gwa','wgA')||{}).svc&&(A.wg('gwb','wgB')||{}).svc],
    ['Handshake entre sedes comprobado con wg show',A=>A.hs(A.wg('gwa','wgA'),A.wg('gwb','wgB'))&&A.tried(/(^|\s|")(sudo )?wg( show\b|\s*"?$)/)],
    ['Equipo de la sede A: ruta a 172.26.44.0/24 por la Raspberry y la intranet de B responde',A=>A.m('pc').routes.some(r=>r.net==='172.26.44.0/24'&&r.via==='192.168.1.250')&&A.seen({svc:'intranet-b',from:'pc'}).length>0,'Tu equipo no sabe que 172.26.44.0/24 está tras la Raspberry: sudo ip route add 172.26.44.0/24 via 192.168.1.250'],
    ['Desde la sede B llegas a un equipo de la sede A (ping 192.168.1.50)',A=>A.seen({ping:'192.168.1.50',from:'gwb'}).length>0],
    ['Internet sigue saliendo por cada sede (sin 0.0.0.0/0)',A=>{ const i=A.E.seen.findIndex(x=>x.svc==='intranet-b'); return i>=0&&A.E.seen.slice(i).some(x=>x.ip===PUB_A&&x.from==='pc')&&!['gwa','gwb'].some(n=>Object.values(A.m(n).wg).some(W=>W.full)); },'Después de montar el túnel, curl ifconfig.me desde tu equipo debe seguir dando la IP de la sede A'],
    ['Tras reiniciar una pasarela, el túnel vuelve solo',A=>Object.values(A.flags.reboot||{}).some(i=>A.E.seen.slice(i).some(x=>x.svc==='intranet-b'&&x.from==='pc')),'sudo reboot en una pasarela y vuelve a probar curl 172.26.44.20 desde tu equipo']],
  sol:['ssh sede-a "ip -c a"','ssh sede-b "ip -c a"','ssh sede-a "sudo apt install -y wireguard"','ssh sede-b "sudo apt install -y wireguard"',
    'ssh sede-a "wg genkey | sudo tee /etc/wireguard/host-a.key | wg pubkey | sudo tee /etc/wireguard/host-a.pub"','ssh sede-b "wg genkey | sudo tee /etc/wireguard/host-b.key | wg pubkey | sudo tee /etc/wireguard/host-b.pub"',
    'ssh sede-a "sudo chmod 600 /etc/wireguard/host-a.key"','ssh sede-b "sudo chmod 600 /etc/wireguard/host-b.key"',
    {line:'ssh sede-a "sudo tee /etc/wireguard/wgA.conf" << EOF',body:SITE_A},{line:'ssh sede-b "sudo tee /etc/wireguard/wgB.conf" << EOF',body:SITE_B},
    'ssh sede-a "sudo chmod 600 /etc/wireguard/wgA.conf && sudo systemctl enable --now wg-quick@wgA"','ssh sede-b "sudo chmod 600 /etc/wireguard/wgB.conf && sudo systemctl enable --now wg-quick@wgB"',
    'ssh sede-a "sudo wg show"','ssh sede-b "sudo wg show"','ssh sede-b "ip r get 192.168.1.50"','ssh sede-b "ping -c 3 192.168.1.50"',
    'curl 172.26.44.20','sudo ip route add 172.26.44.0/24 via 192.168.1.250','ip route get 172.26.44.20','curl 172.26.44.20','curl ifconfig.me',
    'ssh sede-b "sudo reboot"','ssh sede-b "sudo wg show"','curl 172.26.44.20'], ans:['alumno'],
  vars:{LAN_A:['eth0','interfaz LAN de la pasarela A'],LAN_B:['ens18','interfaz LAN de la pasarela B'],DNS_A:['sede-a.ddns.net','DNS dinámico de la sede A'],DNS_B:['sede-b.ddns.net','DNS dinámico de la sede B'],
    PUERTO_A:['18820','puerto UDP externo del router de A'],PUERTO_B:['18026','puerto UDP externo del router de B'],RED_A:['192.168.1.0/24','LAN de la sede A'],RED_B:['172.26.44.0/24','LAN de la sede B'],
    IP_PASARELA_A:['192.168.1.250','IP LAN de la pasarela A (la Raspberry)'],IP_EQUIPO_A:['192.168.1.50','tu equipo en la sede A'],IP_INTRANET_B:['172.26.44.20','servidor de la intranet de B'],
    CLAVE_PUBLICA_SEDE_A:['ssh sede-a "sudo cat /etc/wireguard/host-a.pub"','clave pública de la sede A',['gwa','/etc/wireguard/host-a.pub']],
    CLAVE_PUBLICA_SEDE_B:['ssh sede-b "sudo cat /etc/wireguard/host-b.pub"','clave pública de la sede B',['gwb','/etc/wireguard/host-b.pub']]},
  tpl:[['wgA.conf (sede A)',tplSite('a','b','10.0.0.1/30')],['wgB.conf (sede B)',tplSite('b','a','10.0.0.2/30')]] }
};

SPECS['e-wg-entrega']={
  note:`Estás en el cliente. El servidor <code>servidor</code> (203.0.113.10) tiene SSH disponible y sudo sin contraseña. Contraseña de sudo en el cliente: <code>alumno</code>.`,
  setup:S=>withSrv(S),
  checks:[
    ['El servidor preparó las claves y la configuración en ~/cliente1 y el cliente recibió la carpeta por scp',A=>{
      const files=['private.key','public.key','wg0.conf'];
      return files.every(f=>A.f('srv','/home/alumno/cliente1/'+f)&&A.f('pc','/home/alumno/cliente1/'+f)===A.f('srv','/home/alumno/cliente1/'+f)&&A.f('pc','/etc/wireguard/'+f)===A.f('pc','/home/alumno/cliente1/'+f))&&A.ran(/^scp -r servidor:cliente1/,'pc')&&['srv','pc'].every(n=>!(A.mode(n,'/home/alumno/cliente1')&0o077)&&['private.key','wg0.conf'].every(f=>!(A.mode(n,'/home/alumno/cliente1/'+f)&0o077)));
    }],
    ...SPECS['e-wg-cs'].checks
  ],
  sol:['ssh servidor','sudo apt install wireguard','mkdir ~/cliente1','chmod 700 ~/cliente1',
    'wg genkey | tee ~/cliente1/private.key | wg pubkey > ~/cliente1/public.key','chmod 600 ~/cliente1/private.key',
    'wg genkey | sudo tee /etc/wireguard/private.key | wg pubkey | sudo tee /etc/wireguard/public.key','sudo chmod 600 /etc/wireguard/private.key',
    {line:'sudo tee /etc/wireguard/wg0.conf << EOF',body:'[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\nPrivateKey = $(sudo cat /etc/wireguard/private.key)\n\n[Peer]\nPublicKey = $(cat ~/cliente1/public.key)\nAllowedIPs = 10.8.0.2/32\n'},
    'sudo chmod 600 /etc/wireguard/wg0.conf','sudo systemctl enable --now wg-quick@wg0','ip a show wg0',
    {line:'cat > ~/cliente1/wg0.conf << EOF',body:'[Interface]\nAddress = 10.8.0.2/24\nPrivateKey = $(cat ~/cliente1/private.key)\n\n[Peer]\nPublicKey = $(sudo cat /etc/wireguard/public.key)\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 10.8.0.0/24\nPersistentKeepalive = 25\n'},
    'chmod 600 ~/cliente1/wg0.conf','exit','scp -r servidor:cliente1 ~/cliente1','chmod 700 ~/cliente1','chmod 600 ~/cliente1/private.key ~/cliente1/wg0.conf',
    'sudo apt install wireguard','sudo cp ~/cliente1/private.key /etc/wireguard/private.key','sudo cp ~/cliente1/public.key /etc/wireguard/public.key','sudo cp ~/cliente1/wg0.conf /etc/wireguard/wg0.conf',
    'sudo chmod 600 /etc/wireguard/private.key /etc/wireguard/wg0.conf','sudo wg-quick up wg0','ip a show wg0','ping -c 3 10.8.0.1','sudo wg show','ssh servidor "ping -c 3 10.8.0.2"','ssh servidor "sudo wg show"'],
  ans:['alumno']
};

if(typeof module!=='undefined') module.exports={Env,SPECS,tokenize,parse,inCidr,splitScript,copyText};
if(typeof document!=='undefined') initUI();

/* ════════════════ interfaz ════════════════ */
function initUI(){
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
const EX=$$('section.ex').filter(s=>SPECS[s.id]); if(!EX.length) return;
EX.forEach(s=>{ const v=SPECS[s.id].vars, g=s.querySelector('details.guia > p'); if(!v||!g) return;
  g.insertAdjacentHTML('afterend',`<table class="vars"><thead><tr><th>Marcador</th><th>Qué es</th><th>En este laboratorio</th></tr></thead><tbody>${Object.entries(v).map(([k,[val,d]])=>`<tr><td><code>&lt;${k}&gt;</code></td><td>${esc(d)}</td><td><code>${esc(val)}</code></td></tr>`).join('')}</tbody></table>`); });
const LV={1:['básico','ok'],2:['medio','warn'],3:['avanzado','bad']};
const envs={}; let cur=-1, env=null, here=null, hpos=0, busy=false, pend=null;
document.body.insertAdjacentHTML('beforeend',`
<div id="lab" class="lab" hidden role="dialog" aria-modal="true" aria-labelledby="labTitle">
 <div class="lab-top">
  <button class="btn small" id="labPrev" type="button" aria-label="Ejercicio anterior">←</button>
  <div class="lab-title" id="labTitle"></div>
  <button class="btn small" id="labNext" type="button" aria-label="Ejercicio siguiente">→</button>
  <span class="sp"></span>
  <button class="btn small" id="labReset" type="button" title="Vuelve al punto de partida">↺ <span class="hide-s">Reiniciar</span></button>
  <button class="btn small" id="labCheck" type="button" title="Corrige sin enseñar la solución">✔ Comprobar</button>
  <button class="btn small primary" id="labSol" type="button">Solución</button>
  <button class="btn small" id="labClose" type="button" aria-label="Cerrar el laboratorio (Esc)">✕</button>
 </div>
 <div class="lab-body">
  <div class="lab-ex" id="labEx"></div>
  <div class="lab-tw">
   <div class="lab-note" id="labNote"></div>
   <div class="lab-term" id="labTerm"><div id="labOut" aria-live="polite"></div><label class="lab-in"><span id="labPs" class="ps"></span><input id="labIn" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Comando"></label></div>
   <div class="lab-ed" id="labEd" hidden><div class="lab-ed-h"><b id="labEdT"></b><span>^X salir (Y, Enter = guardar) · ^O guardar · Esc salir sin guardar</span></div><textarea id="labEdTa" spellcheck="false" aria-label="Editor"></textarea><div class="lab-ed-q" id="labEdQ" role="status" hidden></div><div class="lab-ed-b"><button class="btn small primary" id="labEdSave" type="button">Guardar y salir</button><button class="btn small" id="labEdCancel" type="button">Cancelar</button><span id="labEdTpl"></span></div></div>
  </div>
 </div>
</div>`);
const In=$('#labIn'), Out=$('#labOut'), Term=$('#labTerm');
EX.forEach((s,i)=>{ const b=document.createElement('button'); b.type='button'; b.className='btn lab-open'; b.innerHTML='🧪 Practicar en el laboratorio'; b.addEventListener('click',()=>open(i)); s.insertBefore(b,s.querySelector('details.sol')); });
const tb=document.createElement('button'); tb.type='button'; tb.className='btn'; tb.title='Un ejercicio por página con terminal para practicar'; tb.innerHTML='🧪 <span class="hide-s">Laboratorio</span>'; tb.setAttribute('aria-label','Laboratorio');
tb.addEventListener('click',()=>{ let k=0, bd=1e9; EX.forEach((s,i)=>{ const d=Math.abs(s.getBoundingClientRect().top); if(d<bd){ bd=d; k=i; } }); open(k); });
$('#solBtn').before(tb);

function fresh(id){ const e=Env(); const err=e.setup(SPECS[id]); e.ih=[]; e.res='';
  e.E.asker=(t,hidden)=>new Promise(res=>{ flush(); pend={res,hidden,env:e}; In.type=hidden?'password':'text'; $('#labPs').innerHTML=''; In.focus(); });
  const w=`<span class="m"># Laboratorio: escribe los comandos como en una terminal real. "help" muestra lo disponible. Las contraseñas no se ven al escribirlas (como en Linux).\n</span>`;
  e.html=err?w+`<span class="e">Error al preparar el ejercicio: ${esc(err.message)}\n</span>`:w; if(err) console.error(err); return e; }
function prompt(){ const p=env.prompt(); if(p.sftp) return '<span class="ps">sftp&gt;</span> '; return `<span class="${p.remote?'ps rm':'ps'}">${esc(p.user)}@${esc(p.host)}:<b>${esc(p.path)}</b>${p.root?'#':'$'}</span> `; }
let shown=null, shownLen=0; // qué terminal y cuánto HTML hay ya en #labOut
function flush(){ for(const o of env.takeOut()) env.html+=o.c?`<span class="${o.c}">${esc(o.s)}</span>`:esc(o.s);
  if(env.E.clearReq){ env.html=''; env.E.clearReq=false; }
  // solo se añade lo nuevo: reescribirlo todo haría que el lector de pantalla (aria-live) releyera el historial
  if(shown===env&&env.html.length>=shownLen) Out.insertAdjacentHTML('beforeend',env.html.slice(shownLen)); else Out.innerHTML=env.html;
  shown=env; shownLen=env.html.length; Term.scrollTop=Term.scrollHeight; }
function setPs(){ $('#labPs').innerHTML=here?'<span class="ps">&gt;</span> ':busy?'':prompt(); }
function open(i){ if(pasteEd) closeEd(false); if(pend){ const p=pend; pend=null; In.type='text'; p.res(null); }
  cur=(i+EX.length)%EX.length; const s=EX[cur], id=s.id, spec=SPECS[id]||{};
  env=envs[id]||(envs[id]=fresh(id)); here=null; hpos=env.ih.length;
  const lv=LV[s.dataset.level]||LV[1];
  $('#labTitle').innerHTML=`<b>Ejercicio ${s.dataset.n}</b> · ${esc((s.dataset.title||'').replace(/^Ej \d+ · /,''))} <span class="pill ${lv[1]}">${lv[0]}</span>`;
  const c=s.cloneNode(true); c.querySelectorAll('details.sol,.lab-open,.kicker').forEach(x=>x.remove()); c.querySelectorAll('[id]').forEach(x=>x.removeAttribute('id'));
  const st=document.createElement('div'); st.className='ex lab-st'; st.append(...c.childNodes);
  const res=document.createElement('div'); res.id='labRes'; res.innerHTML=env.res;
  $('#labEx').replaceChildren(st,res); $('#labEx').scrollTop=0;
  $('#labNote').innerHTML=spec.note?'<b>Punto de partida.</b> '+spec.note:'';
  flush(); setPs();
  setInert(true); document.body.classList.add('lab-on'); $('#lab').hidden=false; history.replaceState(null,'','#lab-'+id);
  if(env.E.edit) showEd(); else In.focus(); pump(); }
// mientras el laboratorio está abierto, la página de debajo no recibe foco (Tab no se escapa)
function setInert(on){ for(const el of document.body.children) if(el.id!=='lab') el.inert=on; }
function close(){ if(cur<0) return; setInert(false); $('#lab').hidden=true; document.body.classList.remove('lab-on'); const s=EX[cur]; history.replaceState(null,'','#'+s.id); s.scrollIntoView({block:'start'});
  const b=s.querySelector('.lab-open'); if(b) b.focus({preventScroll:true}); }
async function exec(line,body){ const e=env; busy=true; setPs(); try{ await e.run(line,body); } finally{ busy=false; }
  if(e!==env) return; flush(); setPs(); if(env.E.edit) showEd(); else In.focus(); pump(); }
// órdenes pegadas de varias líneas: se ejecutan de una en una; se paran en contraseñas y en el editor, y Ctrl+C vacía la cola
function pump(){ const e=env; if(busy||pend||here||e.E.edit||!(e.q&&e.q.length)) return; const c=e.q.shift();
  e.html+=prompt()+esc(c.line)+'\n'+(c.tag?c.body.split('\n').slice(0,-1).concat(c.tag).map(l=>`<span class="ps">&gt;</span> ${esc(l)}\n`).join(''):'');
  e.ih.push(c.line); hpos=e.ih.length; exec(c.line,c.body); }
In.addEventListener('paste',e=>{ const t=(e.clipboardData||window.clipboardData).getData('text'); if(pend||here||!/\n/.test(t.trim())) return;
  e.preventDefault(); if(/<[A-Z][A-Z0-9_]*>/.test(t)){ showPaste(In.value+t); In.value=''; return; } env.q=(env.q||[]).concat(splitScript(In.value+t)); In.value=''; pump(); });
function showEd(){ const ed=env.E.edit; $('#labEdT').textContent=ed.title; $('#labEdTa').value=ed.text; $('#labEd').hidden=false; In.disabled=true; $('#labEdTa').focus(); $('#labEdTa').setSelectionRange(0,0); $('#labEdTa').scrollTop=0;
  const tp=(SPECS[EX[cur].id]||{}).tpl||[];
  // un fichero nuevo se abre vacío: sin esta pista parece que el editor no funciona
  nanoQ(null);
  $('#labEdTa').placeholder=ed.ro?'':`Fichero ${ed.text?'':'nuevo y vacío'}: escribe o pega aquí la plantilla${tp.length?' (o pulsa un botón de «Insertar plantilla», abajo)':''} y cambia los <MARCADORES>.\nPara salir guardando, como en nano: Ctrl+X, Y y Enter. Ctrl+O guarda sin salir; Esc sale sin guardar.`;
  $('#labEdTpl').innerHTML=tp.length?'<span class="mut">Insertar plantilla:</span> '+tp.map((t,i)=>`<button class="btn small" type="button" data-i="${i}">${esc(t[0])}</button>`).join(''):''; }
// la plantilla se inserta donde está el cursor; los textos en MAYÚSCULAS se sustituyen por las claves
$('#labEdTpl').addEventListener('click',e=>{ const b=e.target.closest('button'); if(!b) return; const ta=$('#labEdTa'), t=SPECS[EX[cur].id].tpl[+b.dataset.i][1]; ta.setRangeText(t.endsWith('\n')?t:t+'\n',ta.selectionStart,ta.selectionEnd,'end'); ta.focus(); });
let pasteEd=false;
function showPaste(t){ pasteEd=true; const ta=$('#labEdTa'), v=(SPECS[EX[cur].id]||{}).vars||{};
  $('#labEdT').textContent='Adapta los <MARCADORES> y pulsa Ejecutar (Ctrl+S) · Esc cancela'; ta.value=t; ta.placeholder=''; $('#labEd').hidden=false; In.disabled=true; $('#labEdSave').textContent='Ejecutar';
  $('#labEdTpl').innerHTML=Object.keys(v).length?'<span class="mut">En este laboratorio: '+Object.entries(v).map(([k,x])=>`<code>&lt;${k}&gt;</code> = <code>${esc(x[0])}</code>`).join(' · ')+'</span>':'';
  const i=t.search(/<[A-Z]/); ta.focus(); ta.setSelectionRange(i,t.indexOf('>',i)+1); }
// preguntas de nano en la barra inferior: 'save' (¿guardar?), 'exit' / 'stay' (nombre del fichero, y luego salir o seguir)
let edQ=null;
function nanoQ(q,msg){ edQ=q; const b=$('#labEdQ'), p=env.E.edit?env.E.edit.L.p:''; b.hidden=!q&&!msg;
  b.innerHTML=q==='save'?'<b>Save modified buffer?</b> (¿guardar los cambios?) &nbsp; <kbd>Y</kbd> sí · <kbd>N</kbd> no · <kbd>Ctrl+C</kbd> cancelar'
    :q?`<b>File Name to Write:</b> ${esc(p)} &nbsp; <kbd>Enter</kbd> escribir · <kbd>Ctrl+C</kbd> cancelar`:esc(msg||''); }
function closeEd(save){ const v=$('#labEdTa').value; nanoQ(null);
  if(pasteEd){ pasteEd=false; $('#labEd').hidden=true; In.disabled=false; $('#labEdSave').textContent='Guardar y salir'; if(save) env.q=(env.q||[]).concat(splitScript(v)); In.focus(); pump(); return; }
  const changed=!env.E.edit||v!==env.E.edit.text;
  $('#labEd').hidden=true; In.disabled=false; if(save) env.saveEdit(v); else env.cancelEdit(changed); flush(); setPs(); In.focus(); pump(); }
In.addEventListener('keydown',e=>{
  if(pend&&(e.key==='Enter'||(e.key==='c'&&e.ctrlKey))){ e.preventDefault(); const v=e.key==='Enter'?In.value:null; In.value=''; In.type='text'; const p=pend; pend=null; if(p.env===env){ env.html+=(p.hidden||v==null?'':esc(v))+(v==null?'':'\n'); flush(); } p.res(v); return; }
  if(pend) return;
  if(e.key==='Enter'){ e.preventDefault(); if(busy) return; const v=In.value; In.value='';
    if(here){ env.html+=`<span class="ps">&gt;</span> ${esc(v)}\n`; if(v.trim()===here.tag){ const h=here; here=null; exec(h.line,h.lines.join('\n')+(h.lines.length?'\n':'')); } else { here.lines.push(v); flush(); } setPs(); return; }
    env.html+=prompt()+esc(v)+'\n'; if(!v.trim()){ flush(); return; }
    env.ih.push(v); hpos=env.ih.length;
    const m=v.match(/<<-?\s*['"]?(\w+)['"]?/); if(m){ here={tag:m[1],line:v,lines:[]}; flush(); setPs(); return; }
    exec(v); return; }
  if(e.key==='Tab'&&!e.shiftKey){ e.preventDefault(); if(here||busy) return; const r=env.complete(In.value);
    if(r.opts.length){ env.html+=prompt()+esc(In.value)+'\n'+esc(r.opts.join('  '))+'\n'; flush(); } In.value=r.line; return; }
  if(e.key==='ArrowUp'||e.key==='ArrowDown'){ e.preventDefault(); hpos=Math.max(0,Math.min(env.ih.length,hpos+(e.key==='ArrowUp'?-1:1))); In.value=env.ih[hpos]||''; return; }
  if(e.key==='l'&&e.ctrlKey){ e.preventDefault(); env.html=''; flush(); return; }
  if(e.key==='c'&&e.ctrlKey&&In.selectionStart===In.selectionEnd){ e.preventDefault(); env.html+=(here?'> ':prompt())+esc(In.value)+'^C\n'; In.value=''; here=null; env.q=[]; flush(); setPs(); return; }
  if(e.key==='Escape'&&!In.value) close(); });
Term.addEventListener('click',()=>{ if(!getSelection().toString()) In.focus(); });
$('#labEdTa').addEventListener('keydown',e=>{ const k=e.key.toLowerCase(), ctl=e.ctrlKey||e.metaKey, ta=e.target; if(!pasteEd&&!env.E.edit) return;
  if(edQ){ e.preventDefault(); // mientras nano pregunta, las teclas responden a la pregunta y no escriben en el fichero
    if((ctl&&k==='c')||k==='escape') nanoQ(null);
    else if(edQ==='save'){ if(k==='y'||k==='s') nanoQ('exit'); else if(k==='n') closeEd(false); }
    else if(k==='enter'){ if(edQ==='exit') closeEd(true); else { env.saveEdit(ta.value,true); flush(); nanoQ(null,`[ Wrote ${ta.value.split('\n').length} lines ]`); } }
    return; }
  if(ctl&&k==='x'){ e.preventDefault(); if(pasteEd||!env.E.edit||ta.value===env.E.edit.text) closeEd(false); else nanoQ('save'); }
  else if(ctl&&k==='o'){ e.preventDefault(); if(!pasteEd) nanoQ('stay'); }
  else if(e.key==='s'&&ctl){ e.preventDefault(); closeEd(true); } else if(e.key==='Escape'){ e.preventDefault(); closeEd(false); }
  else if(e.key==='Tab'){ e.preventDefault(); const t=e.target, p=t.selectionStart; t.value=t.value.slice(0,p)+'    '+t.value.slice(t.selectionEnd); t.selectionStart=t.selectionEnd=p+4; } });
$('#labEx').addEventListener('click',async e=>{ const b=e.target.closest('.copy'); if(!b) return; const c=b.parentElement.querySelector('code'), t=copyText(c.dataset.raw||c.textContent);
  try{ await navigator.clipboard.writeText(t); b.textContent='Copiado ✓'; }catch(x){ b.textContent='Selecciona y copia'; } setTimeout(()=>b.textContent='Copiar',1600); });
$('#labEdSave').addEventListener('click',()=>closeEd(true)); $('#labEdCancel').addEventListener('click',()=>closeEd(false));
$('#labPrev').addEventListener('click',()=>open(cur-1)); $('#labNext').addEventListener('click',()=>open(cur+1)); $('#labClose').addEventListener('click',close);
const rb=$('#labReset'), rbHtml=rb.innerHTML; let rbArm=0; // confirm() está bloqueado en la web publicada: se confirma pulsando dos veces
rb.addEventListener('click',()=>{ if(env.ih.length&&Date.now()-rbArm>4000){ rbArm=Date.now(); rb.textContent='¿Seguro? Pulsa otra vez'; setTimeout(()=>rb.innerHTML=rbHtml,4000); return; } rbArm=0; rb.innerHTML=rbHtml; delete envs[EX[cur].id]; busy=false; open(cur); });
$('#labCheck').addEventListener('click',()=>evaluate(false)); $('#labSol').addEventListener('click',()=>evaluate(true));
document.addEventListener('keydown',e=>{ if($('#lab').hidden||e.target===In||e.target.tagName==='TEXTAREA') return; if(e.key==='Escape') close(); },true);
function solCmds(sol){ const outc=[]; for(const c of sol.querySelectorAll('pre.sh code')) for(const l of (c.dataset.raw||c.textContent).split('\n')){ if(/^│/.test(l)||/^\s*#/.test(l)||!l.trim()) continue;
    for(const g of parse(l.replace(/\s{2,}#\s.*$/,''))) for(const p of g.pipe){ const a=p.argv.map(t=>t.v); const sh=SHAPE(a); if(/^(ssh|scp|sftp|rsync|sshfs|sshuttle|tsocks|curl|nc|sudo|ssh-\w+|eval|google-authenticator|fusermount3|mysql|ip|systemctl|wg|wg-quick|docker|ping|iptables|sysctl|pkill|pgrep|ps)/.test(a[0])&&!outc.some(o=>o.shape===sh)) outc.push({shape:sh,cmd:a.map(x=>/\s/.test(x)?`"${x}"`:x).join(' ')}); } }
  return outc; }
function evaluate(showSol){ const s=EX[cur], spec=SPECS[s.id]||{}, A=env.A;
  const rs=(spec.checks||[]).map(([t,fn,h])=>{ let ok=false; try{ ok=!!fn(A); }catch(e){} return {t,ok,h}; });
  const n=rs.filter(r=>r.ok).length, errs=env.E.hist.filter(h=>!h.ok);
  let h=`<div class="lab-res${n===rs.length?' all':''}"><h3>${n===rs.length?'✓ ¡Todo correcto!':`${n} de ${rs.length} comprobaciones`}</h3>
   <ul class="lab-chk">${rs.map(r=>`<li class="${r.ok?'ok':'bad'}"><span aria-hidden="true">${r.ok?'✓':'✗'}</span><div>${esc(r.t)}${!r.ok&&r.h?`<small>${esc(r.h)}</small>`:''}</div><span class="sr">${r.ok?'correcto':'pendiente'}</span></li>`).join('')}</ul>`;
  if(errs.length) h+=`<h4>Comandos que fallaron (${errs.length})</h4><p class="mut">Algunos fallan a propósito (comprobar que algo NO funciona). Si no, lee el mensaje en la terminal: casi siempre dice qué falta.</p><div class="lab-cmds">${errs.slice(-12).map(e=>`<code class="err">${esc(e.cmd)}</code>`).join('')}</div>`;
  if(showSol){ const sol=s.querySelector('details.sol'), sc=solCmds(sol), mine=new Set(env.E.hist.map(x=>x.shape)), used=sc.filter(c=>mine.has(c.shape)).length;
    if(sc.length) h+=`<h4>Comandos de la solución: has usado ${used} de ${sc.length}</h4><p class="mut">Verde = lo has usado (los argumentos pueden ser otros). No todos son obligatorios: algunos son comprobaciones.</p><div class="lab-cmds">${sc.map(c=>`<code class="${mine.has(c.shape)?'ok':''}">${esc(c.cmd)}</code>`).join('')}</div>`;
    h+='</div>'; const d=sol.cloneNode(true); d.open=true; d.querySelectorAll('.copy').forEach(x=>x.remove()); h+=d.outerHTML; }
  else h+=(n<rs.length?`<p class="mut" style="margin:.6em 0 0">¿Atascado? <b>Solución</b> muestra los pasos y qué te falta.</p>`:'')+'</div>';
  env.res=h; const res=$('#labRes'); res.innerHTML=h; res.scrollIntoView({block:'start',behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth'}); }
const m=location.hash.match(/^#lab-(e-.+)$/); if(m){ const k=EX.findIndex(s=>s.id===m[1]); if(k>=0) open(k); }
}
})();
