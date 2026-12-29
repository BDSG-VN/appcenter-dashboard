import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, writeFileSync, readFileSync, lstatSync, unlinkSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { randomUUID, createHash } from 'node:crypto';

export const PLATFORMS = ['android','ios','windows','macos','linux','web','zalo','bdsg-os'];
export const FIXTURE_MIME = 'application/vnd.bdsg.qa-fixture';
export const sha = value => createHash('sha256').update(value).digest('hex');
export class HttpError extends Error { constructor(status, code, message=code){super(message);this.status=status;this.code=code;} }
export const fail = (status,code,message) => {throw new HttpError(status,code,message);};
const assert = (v,code='invalid_input') => {if(!v) fail(400,code);};
export const uuid = v => typeof v==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(v);
const slugOK = v => typeof v==='string' && /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(v);
const digestOK = v => typeof v==='string' && /^[0-9a-f]{64}$/.test(v);
const text = (v,max,empty=false) => {assert(typeof v==='string' && v.length<=max && (empty||v.trim().length>0) && !/[\u0000-\u001f\u007f]/.test(v));return v.trim();};
const keys = (o,allowed) => {assert(o && typeof o==='object' && !Array.isArray(o) && Object.keys(o).every(k=>allowed.includes(k)));};
const source = v => {if(v==null)return null;assert(typeof v==='string' && /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(v) && !v.endsWith('/.') && !v.endsWith('/..'));return v;};
const spdx = v => {if(v==null)return null;assert(typeof v==='string'&&/^[A-Za-z0-9.+-]{1,80}$/.test(v));return v;};
const now = () => new Date().toISOString();

export function openStore({stateDir,publicOrigin,qa=false}){
  const dir=resolve(stateDir);mkdirSync(dir,{recursive:true,mode:0o700});
  const artifacts=join(dir,'quarantine');mkdirSync(artifacts,{mode:0o700,recursive:true});
  if(lstatSync(dir).isSymbolicLink()||lstatSync(artifacts).isSymbolicLink())throw new Error('Unsafe state root');
  const db=new DatabaseSync(join(dir,'developer.sqlite'));
  db.exec("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;");
  db.exec("CREATE TABLE IF NOT EXISTS store_metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)");
  const mode=qa?'synthetic-staging':'locked';
  const priorMode=db.prepare("SELECT value FROM store_metadata WHERE key='mode'").get();
  if(priorMode && priorMode.value!==mode){db.close();throw new Error('State mode mismatch: synthetic data cannot enter locked service');}
  if(!priorMode)db.prepare("INSERT INTO store_metadata VALUES('mode',?)").run(mode);
  db.exec(`
    CREATE TABLE IF NOT EXISTS apps(
      id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, summary TEXT NOT NULL,
      developer_name TEXT NOT NULL, owner_id TEXT NOT NULL, source_url TEXT, source_key TEXT UNIQUE,
      license_spdx TEXT, status TEXT NOT NULL CHECK(status IN ('DRAFT','RELEASED')),
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS releases(
      id TEXT PRIMARY KEY, app_id TEXT NOT NULL REFERENCES apps(id), version TEXT NOT NULL,
      platform TEXT NOT NULL, architecture TEXT NOT NULL DEFAULT '', release_notes TEXT NOT NULL DEFAULT '',
      expected_sha TEXT NOT NULL, expected_bytes INTEGER NOT NULL CHECK(expected_bytes>0), mime TEXT NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('DRAFT','QUARANTINED','SUBMITTED','SCANNED','APPROVED','REJECTED','RELEASED')),
      scan_status TEXT NOT NULL CHECK(scan_status IN ('PENDING','CLEAN','REJECTED')),
      reviewer_id TEXT, artifact_key TEXT UNIQUE, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,published_at TEXT,
      UNIQUE(app_id,version,platform,architecture)
    );
    CREATE TABLE IF NOT EXISTS idem(actor TEXT NOT NULL, action TEXT NOT NULL, key TEXT NOT NULL,digest TEXT NOT NULL,result TEXT NOT NULL, PRIMARY KEY(actor,action,key));
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor TEXT NOT NULL,event TEXT NOT NULL,object_id TEXT NOT NULL,at TEXT NOT NULL);
  `);
  const get = (q,...v)=>db.prepare(q).get(...v);
  const all = (q,...v)=>db.prepare(q).all(...v);
  const run = (q,...v)=>db.prepare(q).run(...v);
  const transaction = fn=>{db.exec('BEGIN IMMEDIATE');try{let r=fn();db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}};
  const audit=(actor,event,id)=>run('INSERT INTO audit(actor,event,object_id,at) VALUES(?,?,?,?)',actor.id,event,id,now());
  const role=(actor,r)=>{if(!actor||actor.role!==r)fail(403,'forbidden')};
  const appById=id=>{if(!uuid(id))fail(404,'not_found');let a=get('SELECT * FROM apps WHERE id=?',id);if(!a)fail(404,'not_found');return a};
  const relById=id=>{if(!uuid(id))fail(404,'not_found');let r=get('SELECT * FROM releases WHERE id=?',id);if(!r)fail(404,'not_found');return r};
  const own=(actor,a)=>{role(actor,'publisher');if(a.owner_id!==actor.id)fail(404,'not_found')};
  const relOwner=(actor,r)=>own(actor,appById(r.app_id));
  const expectedState=(r,s)=>{if(r.state!==s)fail(409,'invalid_state')};
  const keyOK=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{8,100}$/.test(v);
  const once=(actor,action,key,payload,fn)=>{
    if(!keyOK(key))fail(400,'idempotency_required');
    const digest=sha(JSON.stringify(payload));
    return transaction(()=>{
      const old=get('SELECT digest,result FROM idem WHERE actor=? AND action=? AND key=?',actor.id,action,key);
      if(old){if(old.digest!==digest)fail(409,'idempotency_conflict');return JSON.parse(old.result);}
      const result=fn();
      run('INSERT INTO idem VALUES(?,?,?,?,?)',actor.id,action,key,digest,JSON.stringify(result));
      return result;
    });
  };
  const artifactPath=r=>{if(!uuid(r.artifact_key))fail(409,'artifact_missing');return join(artifacts,r.artifact_key+'.bin')};
  const privateBytes=r=>{
    let f=artifactPath(r),st;try{st=lstatSync(f)}catch{fail(409,'artifact_missing')}
    if(!st.isFile()||st.isSymbolicLink()||st.size!==r.expected_bytes)fail(409,'artifact_integrity');
    const b=readFileSync(f);if(sha(b)!==r.expected_sha)fail(409,'artifact_integrity');return b;
  };
  const ownApp=a=>({id:a.id,slug:a.slug,name:a.name,summary:a.summary,source_url:a.source_url,license_spdx:a.license_spdx,status:a.status,created_at:a.created_at,updated_at:a.updated_at});
  const ownRel=r=>({id:r.id,app_id:r.app_id,version:r.version,platform:r.platform,architecture:r.architecture||null,release_notes:r.release_notes,sha256:r.expected_sha,bytes:r.expected_bytes,mime:r.mime,state:r.state,scan_status:r.scan_status,updated_at:r.updated_at});
  const reviewable=r=>({...ownRel(r),app_slug:appById(r.app_id).slug,app_name:appById(r.app_id).name});
  const publicApp=a=>({id:a.id,slug:a.slug,name:a.name,summary:a.summary,developer_name:a.developer_name,platforms:all("SELECT DISTINCT platform FROM releases WHERE app_id=? AND state='RELEASED' ORDER BY platform",a.id).map(x=>x.platform),icon_url:null,source_url:a.source_url,license_spdx:a.license_spdx,status:'RELEASED',updated_at:a.updated_at});
  const publicRel=r=>({id:r.id,version:r.version,platform:r.platform,architecture:r.architecture||null,download_url:publicOrigin+'/api/v1/artifacts/'+r.id+'/download',sha256:r.expected_sha,bytes:r.expected_bytes,release_notes:r.release_notes,published_at:r.published_at,status:'RELEASED'});
  return {
    close:()=>db.close(),
    health:()=>({ok:true,schema:'bdsg.apps.v1',mode:qa?'synthetic-staging':'locked',auth:qa?'fixture-only':'not-configured',upload:qa?'inert-fixture-only':'disabled'}),
    createApp(actor,input,key){
      role(actor,'publisher');keys(input,['slug','name','summary','source_url','license_spdx']);
      assert(slugOK(input.slug));const normalized={slug:input.slug,name:text(input.name,120),summary:text(input.summary,512,true),source_url:source(input.source_url),license_spdx:spdx(input.license_spdx)};
      return once(actor,'create-app',key,normalized,()=>{
        if(get('SELECT id FROM apps WHERE slug=? OR (source_key IS NOT NULL AND source_key=?)',normalized.slug,normalized.source_url?.toLowerCase()||null))fail(409,'app_exists');
        const id=randomUUID(),ts=now();
        run('INSERT INTO apps VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',id,normalized.slug,normalized.name,normalized.summary,text(actor.display,80),actor.id,normalized.source_url,normalized.source_url?.toLowerCase()||null,normalized.license_spdx,'DRAFT',ts,ts);
        audit(actor,'APP_CREATED',id);return ownApp(appById(id));
      });
    },
    ownApps(actor){role(actor,'publisher');return all('SELECT * FROM apps WHERE owner_id=? ORDER BY slug',actor.id).map(ownApp)},
    ownReleases(actor,id){own(actor,appById(id));return all('SELECT * FROM releases WHERE app_id=? ORDER BY created_at DESC',id).map(ownRel)},
    createRelease(actor,id,input,key){
      own(actor,appById(id));keys(input,['version','platform','architecture','release_notes','sha256','bytes','mime']);
      assert(typeof input.version==='string'&&/^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?$/.test(input.version)&&input.version.length<=64);
      assert(PLATFORMS.includes(input.platform));const arch=input.architecture==null?'':text(input.architecture,32,true);assert(/^[A-Za-z0-9_.-]*$/.test(arch));
      assert(digestOK(input.sha256)&&Number.isSafeInteger(input.bytes)&&input.bytes>0&&input.bytes<=65536);
      if(!qa)fail(503,'upload_disabled');assert(input.mime===FIXTURE_MIME,'mime_not_allowed');
      const n={version:input.version,platform:input.platform,architecture:arch,release_notes:text(input.release_notes??'',2000,true),sha256:input.sha256,bytes:input.bytes,mime:input.mime};
      return once(actor,'create-release:'+id,key,n,()=>{
        if(get('SELECT id FROM releases WHERE app_id=? AND version=? AND platform=? AND architecture=?',id,n.version,n.platform,n.architecture))fail(409,'release_exists');
        const rid=randomUUID(),ts=now();
        run('INSERT INTO releases(id,app_id,version,platform,architecture,release_notes,expected_sha,expected_bytes,mime,state,scan_status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',rid,id,n.version,n.platform,n.architecture,n.release_notes,n.sha256,n.bytes,n.mime,'DRAFT','PENDING',ts,ts);
        audit(actor,'RELEASE_CREATED',rid);return ownRel(relById(rid));
      });
    },
    upload(actor,id,body,mime){
      if(!qa)fail(503,'upload_disabled');const r=relById(id);relOwner(actor,r);
      if(mime!==r.mime||mime!==FIXTURE_MIME)fail(415,'mime_not_allowed');
      if(body.length!==r.expected_bytes||sha(body)!==r.expected_sha)fail(422,'artifact_hash_or_size_mismatch');
      if(r.state==='QUARANTINED'){privateBytes(r);return ownRel(r);}
      expectedState(r,'DRAFT');
      const artifact_key=randomUUID(),path=join(artifacts,artifact_key+'.bin');
      writeFileSync(path,body,{flag:'wx',mode:0o600});
      try{return transaction(()=>{const rr=relById(id);expectedState(rr,'DRAFT');run("UPDATE releases SET artifact_key=?,state='QUARANTINED',updated_at=? WHERE id=?",artifact_key,now(),id);audit(actor,'ARTIFACT_QUARANTINED',id);return ownRel(relById(id));});}
      catch(e){unlinkSync(path);throw e;}
    },
    submit(actor,id,key){
      const r=relById(id);relOwner(actor,r);
      return once(actor,'submit:'+id,key,{},()=>{const rr=relById(id);expectedState(rr,'QUARANTINED');privateBytes(rr);run("UPDATE releases SET state='SUBMITTED',updated_at=? WHERE id=?",now(),id);audit(actor,'SUBMITTED',id);return ownRel(relById(id));});
    },
    scanFixture(actor,id,key){
      role(actor,'scanner');if(!qa)fail(503,'scanner_unavailable');
      return once(actor,'scan:'+id,key,{},()=>{const r=relById(id);expectedState(r,'SUBMITTED');
        const b=privateBytes(r),s=b.toString('utf8');
        const inert=b.length<=1024 && /^BDSG-QA-INERT\n[\x20-\x7e\n]*$/.test(s) && !/[<>]/.test(s) && !s.toLowerCase().includes('javascript:');
        run("UPDATE releases SET state=?,scan_status=?,updated_at=? WHERE id=?",inert?'SCANNED':'REJECTED',inert?'CLEAN':'REJECTED',now(),id);
        audit(actor,inert?'FIXTURE_SCAN_CLEAN':'FIXTURE_SCAN_REJECTED',id);return ownRel(relById(id));});
    },
    reviewQueue(actor){role(actor,'reviewer');return all("SELECT * FROM releases WHERE state IN ('SUBMITTED','SCANNED','APPROVED','REJECTED') ORDER BY updated_at DESC").map(reviewable)},
    review(actor,id,input,key){
      role(actor,'reviewer');keys(input,['decision','sha256']);assert(['approve','reject'].includes(input.decision)&&digestOK(input.sha256));
      const r=relById(id);if(appById(r.app_id).owner_id===actor.id)fail(403,'self_review_forbidden');
      return once(actor,'review:'+id,key,{decision:input.decision,sha256:input.sha256},()=>{
        const rr=relById(id);expectedState(rr,'SCANNED');if(rr.scan_status!=='CLEAN'||input.sha256!==rr.expected_sha)fail(409,'scan_or_digest_mismatch');privateBytes(rr);
        run('UPDATE releases SET state=?,reviewer_id=?,updated_at=? WHERE id=?',input.decision==='approve'?'APPROVED':'REJECTED',actor.id,now(),id);audit(actor,'REVIEW_'+input.decision.toUpperCase(),id);return reviewable(relById(id));
      });
    },
    publish(actor,id,key){
      role(actor,'reviewer');const r=relById(id);if(appById(r.app_id).owner_id===actor.id)fail(403,'self_review_forbidden');
      return once(actor,'publish:'+id,key,{},()=>{const rr=relById(id);expectedState(rr,'APPROVED');if(rr.scan_status!=='CLEAN'||!rr.reviewer_id)fail(409,'not_approved');privateBytes(rr);
        const ts=now();run("UPDATE releases SET state='RELEASED',published_at=?,updated_at=? WHERE id=?",ts,ts,id);run("UPDATE apps SET status='RELEASED',updated_at=? WHERE id=?",ts,rr.app_id);audit(actor,'PUBLISHED',id);return publicRel(relById(id));
      });
    },
    publicSearch(input){
      const q=input.q??'',platform=input.platform??'',limit=input.limit??24;assert(typeof q==='string'&&q.length<=160&&(!platform||PLATFORMS.includes(platform))&&Number.isSafeInteger(limit)&&limit>=1&&limit<=100);
      const key=sha(q+'|'+platform).slice(0,16);let after='';
      if(input.cursor){try{assert(typeof input.cursor==='string'&&/^[A-Za-z0-9_-]{1,200}$/.test(input.cursor));const c=JSON.parse(Buffer.from(input.cursor,'base64url').toString('utf8'));assert(c.k===key&&slugOK(c.after));after=c.after;}catch{fail(400,'bad_cursor')}}
      const qlike='%'+q.replace(/[\\%_]/g,v=>'\\'+v)+'%';
      const result=all("SELECT a.* FROM apps a WHERE a.status='RELEASED' AND a.slug>? AND (a.name LIKE ? ESCAPE '\\' OR a.summary LIKE ? ESCAPE '\\') AND EXISTS (SELECT 1 FROM releases r WHERE r.app_id=a.id AND r.state='RELEASED' AND (?='' OR r.platform=?)) ORDER BY a.slug LIMIT ?",after,qlike,qlike,platform,platform,limit+1);
      const rows=result.slice(0,limit);return {schema:'bdsg.apps.v1',apps:rows.map(publicApp),next_cursor:result.length>limit?Buffer.from(JSON.stringify({k:key,after:rows.at(-1).slug})).toString('base64url'):null};
    },
    publicReleases(slug){
      if(!slugOK(slug))fail(404,'not_found');const app=get("SELECT * FROM apps WHERE slug=? AND status='RELEASED'",slug);if(!app)fail(404,'not_found');
      const releases=all("SELECT * FROM releases WHERE app_id=? AND state='RELEASED' ORDER BY published_at DESC,id",app.id).map(publicRel);if(!releases.length)fail(404,'not_found');return {schema:'bdsg.apps.v1',app_id:app.id,slug:app.slug,releases};
    },
    download(id){const r=relById(id);if(r.state!=='RELEASED'||appById(r.app_id).status!=='RELEASED')fail(404,'not_found');return {body:privateBytes(r),sha256:r.expected_sha,filename:r.id+'.bdsgfixture'}},
    importDrafts(records){
      if(!Array.isArray(records)||records.length>2000)throw new Error('bad catalog');
      return transaction(()=>{let created=0,skipped=0;
        for(const row of records){assert(slugOK(row.slug));const url=source(row.source_url);assert(url);const key=url.toLowerCase();const existing=get('SELECT id,source_key,slug FROM apps WHERE source_key=? OR slug=?',key,row.slug);
          if(existing){if(existing.source_key!==key||existing.slug!==row.slug)fail(409,'draft_identity_conflict');skipped++;continue;}
          const id=randomUUID(),ts=now();run('INSERT INTO apps VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',id,row.slug,text(row.name,120),text(row.summary,512,true),'Danh mục nguồn BDSG','catalog-import',url,key,spdx(row.license_spdx),'DRAFT',ts,ts);audit({id:'catalog-import'},'DRAFT_IMPORTED',id);created++;
        }return {created,skipped};});
    }
  };
}
