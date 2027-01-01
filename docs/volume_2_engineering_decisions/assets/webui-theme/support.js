window.DCLogic=class{setState(u){const n=typeof u==='function'?u(this.state):u;this.state={...this.state,...n};draw()}};
let inst,tpl,out;const get=(sc,p)=>p.trim().split('.').reduce((o,k)=>o==null?undefined:o[k],sc);
function build(n,sc,par){if(n.nodeType===3){par.append(n.data.replace(/\{\{(.+?)\}\}/g,(_,p)=>{const v=get(sc,p);if(v===undefined)console.error('hole',p);return v??''}));return}
if(n.nodeType!==1)return;const t=n.localName,h=a=>get(sc,n.getAttribute(a).replace(/[{}]/g,''));
if(t==='sc-if'){if(h('value'))n.childNodes.forEach(c=>build(c,sc,par));return}
if(t==='sc-for'){for(const i of h('list'))n.childNodes.forEach(c=>build(c,{...sc,[n.getAttribute('as')]:i},par));return}
const e=document.createElementNS(n.namespaceURI,t);for(const a of n.attributes){const m=a.value.match(/^\{\{(.+?)\}\}$/),v=m?get(sc,m[1]):a.value.replace(/\{\{(.+?)\}\}/g,(_,p)=>get(sc,p));if(m&&v===undefined)console.error('hole',a.value);
if(/^onclick$/.test(a.name))e.onclick=v;else if(a.name==='onchange')e[e.type==='checkbox'?'onchange':'oninput']=v;else if(a.name==='style'&&typeof v==='object')for(const k in v)k.startsWith('--')?e.style.setProperty(k,v[k]):e.style[k]=v[k];else if(a.name==='checked')e.checked=v;else if(a.name==='disabled')e.disabled=!!v;else if(t==='select'&&a.name==='value')e._v=v;else e.setAttribute(a.name,v)}
n.childNodes.forEach(c=>build(c,sc,e));if(e._v!==undefined)e.value=e._v;/*FIXSEL*/par.append(e)}
function draw(){const sc=document.querySelector('.dbody')?.scrollTop;out.replaceChildren();const v=inst.renderVals();tpl.forEach(c=>build(c,v,out));if(sc)document.querySelector('.dbody').scrollTop=sc}
addEventListener('DOMContentLoaded',()=>{const x=document.querySelector('x-dc'),h=x.querySelector('helmet');document.head.append(...h.children);h.remove();tpl=[...x.childNodes];out=document.createElement('div');x.replaceWith(out);
const C=new Function('DCLogic',document.querySelector('[data-dc-script]').textContent+';return Component')(DCLogic);inst=window.inst=new C();draw();inst.componentDidMount?.()});
