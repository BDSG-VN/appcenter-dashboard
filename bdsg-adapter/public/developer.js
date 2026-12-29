'use strict';
const el=id=>document.getElementById(id);
const text=(node,value)=>{node.textContent=value??'';return node;};
const mk=(tag,value,cls)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(value!=null)n.textContent=value;return n;};
const key=()=>crypto.randomUUID();let csrf=null;
function message(value){const n=el('message');if(n)n.textContent=value;}
async function api(path,{method='GET',data,body,mime,idempotency=false}={}){
  const headers={};if(data!==undefined){headers['Content-Type']='application/json';body=JSON.stringify(data);}if(mime)headers['Content-Type']=mime;
  if(idempotency)headers['Idempotency-Key']=key();if(csrf&&!['GET','HEAD'].includes(method))headers['X-BDSG-CSRF']=csrf;
  const response=await fetch(path,{method,headers,body,credentials:'same-origin',cache:'no-store'});
  const result=await response.json().catch(()=>({error:'invalid_response'}));
  if(!response.ok)throw new Error(result.message||result.error||('HTTP '+response.status));
  return result;
}
function installLogout(session){
  if(session.mode!=='oidc-gated')return;
  const link=document.querySelector('header a[href="/auth/login"]');
  if(!link)return;
  const b=mk('button','\u0110\u0103ng xu\u1ea5t','button outline');b.type='button';
  b.addEventListener('click',async()=>{b.disabled=true;try{await api('/auth/logout',{method:'POST'});csrf=null;location.assign('/');}catch(e){message(e.message);b.disabled=false;}});
  link.replaceWith(b);
}
function setEnabled(form,enabled){if(!form)return;for(const n of form.elements)n.disabled=!enabled;}
let currentApp=null;
async function loadReleases(id){
  currentApp=id;const list=el('release-list');list.replaceChildren();
  if(!id)return;
  const {releases}=await api('/api/v1/developer/apps/'+id+'/releases');
  if(!releases.length)list.append(mk('p','Chưa có phiên bản.'));
  for(const r of releases){
    const row=mk('article',null,'app-row');row.append(mk('h3',r.version+' · '+r.platform),mk('span',r.state,'badge'),mk('p','SHA-256: '+r.sha256),mk('p','Dung lượng: '+r.bytes+' byte · Quét: '+r.scan_status));
    if(r.state==='QUARANTINED'){
      const b=mk('button','Gửi kiểm duyệt','button primary');b.type='button';b.onclick=async()=>{b.disabled=true;try{await api('/api/v1/developer/releases/'+r.id+'/submit',{method:'POST',idempotency:true});message('Đã gửi bản mẫu. Chờ máy quét QA riêng.');await loadReleases(id);}catch(e){message('Không thể gửi: '+e.message);b.disabled=false;}};row.append(b);
    }
    list.append(row);
  }
}
async function loadApps(){
  const {apps}=await api('/api/v1/developer/apps'),list=el('app-list'),choice=el('app-choice');list.replaceChildren();choice.replaceChildren();
  if(!apps.length){list.append(mk('p','Chưa có hồ sơ. Tạo bản nháp đầu tiên.'));currentApp=null;return;}
  for(const a of apps){
    const o=mk('option',a.name+' · '+a.slug);o.value=a.id;choice.append(o);
    const row=mk('article',null,'app-row');row.append(mk('h3',a.name),mk('span',a.status,'badge'),mk('p',a.summary),mk('p',a.slug));
    const b=mk('button','Xem phiên bản','button outline');b.type='button';b.onclick=()=>{choice.value=a.id;loadReleases(a.id).catch(e=>message(e.message));};row.append(b);list.append(row);
  }
  const id=apps.some(a=>a.id===currentApp)?currentApp:apps[0].id;choice.value=id;await loadReleases(id);
}
async function dashboard(){
  const f=el('app-form'),rf=el('release-form');setEnabled(f,false);setEnabled(rf,false);
  try{
    const session=await api('/api/v1/developer/session');
    if(session.role!=='publisher')throw new Error('Yêu cầu vai trò nhà phát triển');
    text(el('authnotice'),session.display_name+' · Tài khoản giả lập độc lập, không dùng dữ liệu thật.');
    csrf=session.csrf||null;installLogout(session);if(session.mode==='oidc-gated'){text(el('authnotice'),'BDSG ID: \u0111\u00e3 x\u00e1c minh. T\u1ea3i t\u1ec7p th\u1eadt v\u00e0 ph\u00e1t h\u00e0nh ch\u01b0a b\u1eadt.');setEnabled(f,session.draft_writes===true);setEnabled(rf,false);}else{setEnabled(f,true);setEnabled(rf,true);}await loadApps();
  }catch(e){text(el('authnotice'),'Chưa có quyền nhà phát triển: '+e.message);return;}
  f.addEventListener('submit',async e=>{
    e.preventDefault();const values=new FormData(f);
    const data={name:String(values.get('name')),slug:String(values.get('slug')),summary:String(values.get('summary')),source_url:values.get('source_url')||null,license_spdx:values.get('license_spdx')||null};
    try{setEnabled(f,false);const result=await api('/api/v1/developer/apps',{method:'POST',data,idempotency:true});currentApp=result.id;f.reset();message('Đã lưu hồ sơ nháp. Chưa hiển thị trên Store.');await loadApps();}catch(e){message('Không thể tạo: '+e.message);}finally{setEnabled(f,true);}
  });
  el('app-choice').addEventListener('change',e=>loadReleases(e.target.value).catch(x=>message(x.message)));
  rf.addEventListener('submit',async e=>{
    e.preventDefault();const values=new FormData(rf),file=values.get('artifact');const appId=String(values.get('app_id'));
    try{
      if(!(file instanceof File)||file.size<1||file.size>1024)throw new Error('QA chỉ nhận tệp mẫu vô hại tối đa 1024 byte.');
      const bytes=await file.arrayBuffer(),plain=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
      if(!plain.startsWith('BDSG-QA-INERT\n'))throw new Error('Tệp mẫu phải bắt đầu bằng BDSG-QA-INERT.');
      const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),x=>x.toString(16).padStart(2,'0')).join('');
      setEnabled(rf,false);
      const data={version:String(values.get('version')),platform:String(values.get('platform')),architecture:values.get('architecture')||null,release_notes:String(values.get('release_notes')||''),sha256:digest,bytes:file.size,mime:'application/vnd.bdsg.qa-fixture'};
      const r=await api('/api/v1/developer/apps/'+appId+'/releases',{method:'POST',data,idempotency:true});
      await api('/api/v1/developer/releases/'+r.id+'/artifact',{method:'PUT',body:bytes,mime:data.mime});
      message('Đã cách ly tệp mẫu, xác minh SHA-256. Chưa công bố.');await loadReleases(appId);
    }catch(e){message('Không thể tạo phiên bản: '+e.message);}finally{setEnabled(rf,true);}
  });
}
async function review(){
  const list=el('review-list');
  async function render(){
    list.replaceChildren();
    const {releases}=await api('/api/v1/reviewer/releases');
    if(!releases.length)list.append(mk('p','Chưa có bản mẫu cần duyệt.'));
    for(const r of releases){
      const row=mk('article',null,'app-row');row.append(mk('h3',r.app_name+' · '+r.version+' · '+r.platform),mk('span',r.state,'badge'),mk('p','SHA-256: '+r.sha256),mk('p','Dung lượng: '+r.bytes+' byte · Máy quét: '+r.scan_status));
      const actions=mk('div',null,'row-actions');
      if(r.state==='SCANNED'&&r.scan_status==='CLEAN'){
        for(const [decision,label,cls]of [['approve','Phê duyệt','button primary'],['reject','Từ chối','button outline']]){
          const b=mk('button',label,cls);b.type='button';b.onclick=async()=>{b.disabled=true;try{await api('/api/v1/reviewer/releases/'+r.id+'/decision',{method:'POST',data:{decision,sha256:r.sha256},idempotency:true});message('Đã ghi quyết định '+label.toLowerCase()+'.');await render();}catch(e){message(e.message);b.disabled=false;}};actions.append(b);
        }
      }
      if(r.state==='APPROVED'){
        const b=mk('button','Phát hành tệp mẫu','button primary');b.type='button';b.onclick=async()=>{b.disabled=true;try{await api('/api/v1/reviewer/releases/'+r.id+'/publish',{method:'POST',idempotency:true});message('Đã phát hành tệp mẫu. Store có thể đọc qua API.');await render();}catch(e){message(e.message);b.disabled=false;}};actions.append(b);
      }
      row.append(actions);list.append(row);
    }
  }
  try{const s=await api('/api/v1/developer/session');csrf=s.csrf||null;installLogout(s);if(s.role!=='reviewer')throw new Error('Yêu cầu vai trò kiểm duyệt độc lập');await render();}
  catch(e){list.replaceChildren(mk('p','Chưa có quyền kiểm duyệt: '+e.message));}
}
async function main(){
  try{const h=await api('/_health');text(el('mode'),h.mode==='synthetic-staging'?'QA · dữ liệu giả lập · không chạy tệp':'Khóa · SSO chưa cấu hình');}catch{if(el('mode'))text(el('mode'),'Dịch vụ chưa sẵn sàng');}
  const p=document.body.dataset.page;
  if(p==='dashboard')await dashboard();
  if(p==='review')await review();
}
main().catch(()=>message('Không thể tải trang thử nghiệm.'));
