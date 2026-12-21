'use strict';
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
var COMMON=/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+([^"\s]+)(?:\s+[^"]*)?"\s+(\d{3})\s+(\S+)/;
function parseLine(raw,idx){
  var m=raw.match(COMMON);
  if(m){
    var hour=null,hm=m[2].match(/:(\d{2}):\d{2}:\d{2}/);
    if(hm)hour=parseInt(hm[1],10);
    return{line:idx+1,raw:raw,ip:m[1],time:m[2],hour:hour,method:m[3],path:m[4],status:parseInt(m[5],10),size:m[6]};
  }
  var ip=(raw.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)||['unknown'])[0];
  var st=raw.match(/\b([1-5]\d{2})\b/);
  var path=(raw.match(/\s(\/[^\s"]*)/)||[])[1]||'-';
  var meth=(raw.match(/\b(GET|POST|PUT|DELETE|HEAD|PATCH)\b/)||[])[1]||'-';
  var hr=raw.match(/\b([01]\d|2[0-3]):\d{2}:\d{2}\b/);
  if(ip==='unknown'&&!st&&path==='-')return null;
  return{line:idx+1,raw:raw,ip:ip,time:'',hour:hr?parseInt(hr[1],10):null,method:meth,path:path,status:st?parseInt(st[1],10):0,size:'-'};
}
function decodeSafe(s){try{return decodeURIComponent(String(s).replace(/\+/g,' '));}catch(e){return String(s);}}
function detectPatterns(entry){
  var hay=decodeSafe(entry.raw).toLowerCase(),found=[];
  if(/union\s+select|or\s+1\s*=\s*1|'or'|drop\s+table|information_schema|sleep\s*\(|benchmark\s*\(/.test(hay))found.push('SQL injection');
  if(/<script|onerror\s*=|onload\s*=|javascript:|<svg|<iframe|alert\s*\(/.test(hay))found.push('XSS attempt');
  if(/\.\.\/|\.\.\\|\/etc\/passwd|\/etc\/shadow|boot\.ini/.test(hay))found.push('Path traversal');
  return found;
}
function analyze(text){
  var lines=String(text||'').split(/\r?\n/).filter(function(l){return l.trim();});
  var entries=[],skipped=0;
  lines.forEach(function(raw,i){var e=parseLine(raw,i);if(e)entries.push(e);else skipped++;});
  var byIp={},byStatus={},byPath={},hours=new Array(24).fill(0),errors=0;
  entries.forEach(function(e){
    byIp[e.ip]=(byIp[e.ip]||0)+1;
    if(e.status)byStatus[e.status]=(byStatus[e.status]||0)+1;
    byPath[e.path]=(byPath[e.path]||0)+1;
    if(e.hour!=null)hours[e.hour]++;
    if(e.status>=400)errors++;
    e.patterns=detectPatterns(e);
  });
  var notFound={},loginFail={};
  entries.forEach(function(e){
    if(e.status===404)notFound[e.ip]=(notFound[e.ip]||0)+1;
    if(/login|signin|auth/i.test(e.path)&&(e.status===401||e.status===403))loginFail[e.ip]=(loginFail[e.ip]||0)+1;
  });
  entries.forEach(function(e){
    if(e.status===404&&(notFound[e.ip]||0)>=5)e.patterns.push('404 scan');
    if(/login|signin|auth/i.test(e.path)&&(e.status===401||e.status===403)&&(loginFail[e.ip]||0)>=5)e.patterns.push('Brute-force login');
  });
  var flagged=entries.filter(function(e){return e.patterns.length;});
  function top(obj,n){return Object.keys(obj).map(function(k){return{key:k,count:obj[k]};}).sort(function(a,b){return b.count-a.count||a.key.localeCompare(b.key);}).slice(0,n||8);}
  return{entries:entries,skipped:skipped,total:entries.length,uniqueIps:Object.keys(byIp).length,errors:errors,
    topIps:top(byIp),statusCodes:top(byStatus,12),topPaths:top(byPath),hours:hours,flagged:flagged,
    notFound:notFound,loginFail:loginFail};
}
function sampleLog(){
  var out=[],paths=['/index.html','/about.html','/products','/style.css','/app.js','/contact','/blog/post-1','/images/logo.png'];
  var ips=['203.0.113.10','198.51.100.23','192.0.2.45','203.0.113.77'];
  for(var i=0;i<48;i++){
    var h=8+(i%10),min=(i*7)%60,sec=(i*13)%60;
    out.push(ips[i%4]+' - - [13/Dec/2026:'+pad(h)+':'+pad(min)+':'+pad(sec)+' +0530] "GET '+paths[i%paths.length]+' HTTP/1.1" '+(i%11===0?404:200)+' '+(800+i*37)+' "-" "Mozilla/5.0"');
  }
  for(var j=0;j<7;j++)out.push('198.51.100.99 - - [13/Dec/2026:14:0'+j+':11 +0530] "POST /login HTTP/1.1" 401 312 "-" "curl/8.0"');
  for(var k=0;k<6;k++)out.push('192.0.2.200 - - [13/Dec/2026:15:1'+k+':02 +0530] "GET /probe-'+k+'.php HTTP/1.1" 404 153 "-" "scanner"');
  out.push('203.0.113.200 - - [13/Dec/2026:16:20:01 +0530] "GET /search?q=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 200 900 "-" "Mozilla/5.0"');
  out.push('203.0.113.201 - - [13/Dec/2026:16:21:01 +0530] "GET /comment?x=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 700 "-" "Mozilla/5.0"');
  out.push('203.0.113.202 - - [13/Dec/2026:16:22:01 +0530] "GET /files/../../etc/passwd HTTP/1.1" 403 220 "-" "Mozilla/5.0"');
  return out.join('\n');
  function pad(n){return(n<10?'0':'')+n;}
}
var last=null;
function bars(el,rows){
  var max=rows.length?rows[0].count:1;
  el.innerHTML=rows.length?rows.map(function(r){
    return '<div class="barRow"><span>'+esc(r.key)+'</span><b>'+r.count+'</b><span class="bar"><i style="width:'+Math.round(r.count/max*100)+'%"></i></span></div>';
  }).join(''):'<p class="note">No data.</p>';
}
function renderChart(hours){
  var max=Math.max.apply(null,hours.concat([1])),w=960,h=220,bw=w/24,svg='';
  hours.forEach(function(v,i){
    var bh=Math.round(v/max*160);
    svg+='<rect x="'+(i*bw+4)+'" y="'+(180-bh)+'" width="'+(bw-8)+'" height="'+bh+'" fill="#2dd4bf" rx="3"><title>'+i+':00 - '+v+' requests</title></rect>';
    svg+='<text x="'+(i*bw+bw/2)+'" y="200" fill="#8fb5af" font-size="11" text-anchor="middle">'+i+'</text>';
    if(v)svg+='<text x="'+(i*bw+bw/2)+'" y="'+(172-bh)+'" fill="#d7f0ec" font-size="11" text-anchor="middle">'+v+'</text>';
  });
  document.getElementById('chart').innerHTML='<svg viewBox="0 0 '+w+' '+h+'" role="img" aria-label="Requests by hour chart">'+svg+'</svg>';
}
function renderFlagged(){
  if(!last)return;
  var q=document.getElementById('search').value.toLowerCase();
  var pf=document.getElementById('patternFilter').value;
  var rows=last.flagged.filter(function(e){
    if(pf&&e.patterns.indexOf(pf)<0)return false;
    if(q&&(e.raw+' '+e.patterns.join(' ')).toLowerCase().indexOf(q)<0)return false;
    return true;
  });
  document.getElementById('flagSummary').textContent='Showing '+rows.length+' of '+last.flagged.length+' flagged lines.';
  document.getElementById('flagBody').innerHTML=rows.map(function(e){
    return '<tr><td>'+e.line+'</td><td>'+esc(e.ip)+'</td><td>'+esc(e.method+' '+e.path)+'</td><td>'+(e.status||'-')+'</td><td>'+e.patterns.map(function(p){return '<span class="tag">'+esc(p)+'</span>';}).join(' ')+'</td></tr>';
  }).join('')||'<tr><td colspan="5">No flagged lines match.</td></tr>';
}
function run(){
  var text=document.getElementById('input').value,msg=document.getElementById('msg');
  if(!text.trim()){msg.textContent='Paste log lines first, or generate the sample log.';return;}
  last=analyze(text);
  if(!last.total){msg.textContent='No recognizable log lines found. Check the format and try again.';return;}
  msg.textContent='Parsed '+last.total+' lines'+(last.skipped?', skipped '+last.skipped+' unrecognized lines.':'.');
  ['statsGrid','detailCols','chartCard','flagCard'].forEach(function(id){document.getElementById(id).hidden=false;});
  document.getElementById('stTotal').textContent=last.total;
  document.getElementById('stIps').textContent=last.uniqueIps;
  document.getElementById('stErrors').textContent=last.errors;
  document.getElementById('stFlagged').textContent=last.flagged.length;
  bars(document.getElementById('topIps'),last.topIps);
  bars(document.getElementById('statusCodes'),last.statusCodes);
  bars(document.getElementById('topPaths'),last.topPaths);
  renderChart(last.hours);renderFlagged();
  try{localStorage.setItem('logAnalyzerLastCount',String(last.total));}catch(e){}
}
function exportReport(){
  if(!last){document.getElementById('msg').textContent='Analyze a log first, then export.';return;}
  var lines=['Log Analyzer Report','Built by MITHAIGHAR TOUFIQ','',
    'Total parsed: '+last.total,'Unique IPs: '+last.uniqueIps,'Errors (4xx+5xx): '+last.errors,'Flagged: '+last.flagged.length,'','Top IPs:'];
  last.topIps.forEach(function(r){lines.push('  '+r.key+'  '+r.count);});
  lines.push('','Status codes:');
  last.statusCodes.forEach(function(r){lines.push('  '+r.key+'  '+r.count);});
  lines.push('','Flagged lines:');
  last.flagged.forEach(function(e){lines.push('  Line '+e.line+' ['+e.patterns.join(', ')+'] '+e.raw);});
  var blob=new Blob([lines.join('\n')],{type:'text/plain'});
  var a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='log-analysis-report.txt';
  document.body.appendChild(a);a.click();a.remove();
  setTimeout(function(){URL.revokeObjectURL(a.href);},500);
}
document.getElementById('analyzeBtn').addEventListener('click',run);
document.getElementById('sampleBtn').addEventListener('click',function(){
  document.getElementById('input').value=sampleLog();run();
});
document.getElementById('clearBtn').addEventListener('click',function(){
  document.getElementById('input').value='';last=null;
  ['statsGrid','detailCols','chartCard','flagCard'].forEach(function(id){document.getElementById(id).hidden=true;});
  document.getElementById('msg').textContent='';
});
document.getElementById('search').addEventListener('input',renderFlagged);
document.getElementById('patternFilter').addEventListener('change',renderFlagged);
document.getElementById('exportBtn').addEventListener('click',exportReport);
document.getElementById('fileInput').addEventListener('change',function(ev){
  var f=ev.target.files[0];if(!f)return;
  if(f.size>5*1024*1024){document.getElementById('msg').textContent='File is over 5 MB. Paste a smaller section instead.';return;}
  var r=new FileReader();
  r.onload=function(){document.getElementById('input').value=String(r.result||'');run();};
  r.onerror=function(){document.getElementById('msg').textContent='Could not read that file.';};
  r.readAsText(f);
});
window.__test={analyze:analyze,parseLine:parseLine,detectPatterns:detectPatterns,sampleLog:sampleLog};
