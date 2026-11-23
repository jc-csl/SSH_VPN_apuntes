// node lab.test.js — ejecuta la solución modelo de cada ejercicio y exige que pasen todas las comprobaciones,
// y que sin hacer nada no pasen todas.
const {Env,SPECS}=require('./lab.js');
let bad=0;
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
// casos sueltos: comando → texto que debe aparecer en la salida
const e=Env(); e.setup(SPECS['e-tunel-l']); e.E.answers=[];
for(const [cmd,want] of [['ssh -p22 server_aula hostname','server'],['ssh -lalumno -i~/.ssh/id_ed25519 192.168.8.105 hostname','server'],['ssh -oStrictHostKeyChecking=yes server_aula hostname','server'],
  ['rm -r /tmp','Permission denied'],['curl http://','No host part'],['ssh -J user@[::1] x','Could not resolve'],
  ['ssh -L 8080 alumno@192.168.8.105','Bad forwarding'],['ssh -L a:b:c server_aula','Bad forwarding'],['ssh -D abc server_aula','Bad dynamic']]){
  await e.run(cmd); const o=e.takeOut().map(x=>x.s).join('');
  if(!o.includes(want)||/error interno/.test(o)){ bad++; console.log('✗',cmd,'\n   │ '+o.trim()); } else console.log('✓',cmd); }
console.log(bad?`\n${bad} ejercicio(s) con fallos`:'\nTodo correcto'); process.exit(bad?1:0);
})();
