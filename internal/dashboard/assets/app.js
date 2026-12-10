'use strict';
const nav=document.querySelector('nav'), view=document.querySelector('#view'), statusLine=document.querySelector('#status');
const tabs=['Overview','Findings','Dependencies','Root causes','Timeline','Incident replay','Baselines','Resources','Configuration','Export'];
let selected=tabs[0], state, replayIndex=0;
function el(tag,text,parent=view){const n=document.createElement(tag);n.textContent=text;parent.append(n);return n}
function rows(items,fn,empty){if(!items?.length){el('p',empty);return}for(const item of items)fn(item,el('section',''))}
function draw(){if(!state)return;view.replaceChildren();el('h2',selected);for(const b of nav.children)b.setAttribute('aria-pressed',String(b.textContent===selected));const r=state.report;
switch(selected){
case 'Overview':{
 el('p',r.complete?'Sampling cycle complete':'Sampling cycle incomplete');
 const cards=el('div','');cards.className='counts';
 for(const [key,style] of [['failed','fail'],['warnings','warn'],['passed','pass'],['skipped','skip']]){const cell=el('div','',cards);el('strong',String(r.summary[key]||0),cell).className=style;el('span',key,cell)}
 el('h3','Findings requiring attention').className='subtitle';
 rows(r.findings?.filter(f=>['warn','fail'].includes(f.severity)),(f,n)=>{el('small',f.code+' / '+f.severity,n).className=f.severity;el('h3',f.title,n);el('p',f.evidence.join(' '),n)},'No warnings or failures in this sample.');
 break}
case 'Findings':rows(r.findings,(f,n)=>{el('h3',f.code+' · '+f.title,n);el('strong',f.severity,n).className=f.severity;el('p',f.evidence.join(' '),n)},'No observations.');break;
case 'Dependencies':rows(state.graph.nodes,(x,n)=>{const b=el('button',x.id,n);b.onclick=()=>{const links=state.graph.edges.filter(e=>e.from===x.id||e.to===x.id);n.replaceChildren();el('h3',x.id,n);el('p',links.map(e=>e.from+' → '+e.to).join(' · ')||'No declared dependencies.',n)}},'No supported declarations found.');break;
case 'Root causes':rows(state.hypotheses,(h,n)=>{el('h3',h.id+' · '+h.suspected_root_cause,n);el('p',h.confidence+' · '+h.verification,n)},'No supported hypotheses.');break;
case 'Timeline':rows(state.timeline,(x,n)=>{el('h3',x.at+' · '+x.count+' state changes',n);for(const c of x.changes)el('p',c.key+' · '+c.state,n)},'Awaiting samples.');break;
case 'Incident replay':{
 const points=state.replay||[];if(!points.length){el('p','No recorded samples in this project store.');break}
 replayIndex=Math.min(replayIndex,points.length-1);const x=points[replayIndex];
 el('p','Historical sample '+(replayIndex+1)+' of '+points.length);
 el('h3',x.at);el('p',x.id+' · '+(x.complete?'complete scan':'partial scan'));
 for(const [key,count] of Object.entries(x.summary))el('p',key+' · '+count);
 for(const [label,direction] of [['Previous',-1],['Next',1]]){const b=el('button',label);b.disabled=replayIndex+direction<0||replayIndex+direction>=points.length;b.onclick=()=>{replayIndex+=direction;draw()}}break}
case 'Baselines':rows(state.baselines,(x,n)=>{el('h3',x.name,n);el('p',x.changes.length+' differences from current state',n);for(const c of x.changes)el('p',c.key+' · '+c.state,n)},'No saved baselines for this project.');break;
case 'Resources':rows(state.resources,(x,n)=>el('p',x.at+' · '+x.metric+' · '+x.mib+' MiB',n),'No resource samples available.');break;
case 'Configuration':rows(state.issues,(x,n)=>el('p',x.source+' · '+x.message,n),'No issues in the inspected manifests.');break;
case 'Export':{const a=el('a','Download current investigation');a.href='/api/snapshot';a.download='deploydoctor-investigation.json';break}
}}
for(const tab of tabs){const b=el('button',tab,nav);b.onclick=()=>{selected=tab;draw()}}
const events=new EventSource('/events');events.onmessage=async()=>{try{const res=await fetch('/api/snapshot');if(!res.ok)throw Error();state=await res.json();statusLine.textContent='Updated '+new Date(state.at).toLocaleTimeString();draw()}catch{statusLine.textContent='Waiting for first sample'}};events.onerror=()=>{statusLine.textContent='Reconnecting'};
