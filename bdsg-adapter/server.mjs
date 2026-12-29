import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { timingSafeEqual } from 'node:crypto';
import { openStore, HttpError, fail, FIXTURE_MIME } from './store.mjs';
import { buildAuth, settings as oidcSettings } from './auth.mjs';

const UUID_SEG='([0-9a-f-]{36})';
const STATIC = {
  '/':['index.html','text/html; charset=utf-8'],
  '/dashboard':['dashboard.html','text/html; charset=utf-8'],
  '/review':['review.html','text/html; charset=utf-8'],
  '/assets/developer.css':['developer.css','text/css; charset=utf-8'],
  '/assets/developer.js':['developer.js','text/javascript; charset=utf-8'],
  '/assets/bdsg-wordmark.svg':['bdsg-wordmark.svg','image/svg+xml']
};
const actors={
  owner:{id:'qa-owner',role:'publisher',display:'Nhà phát triển thử nghiệm'},
  other:{id:'qa-other',role:'publisher',display:'Nhà phát triển thử nghiệm khác'},
  reviewer:{id:'qa-reviewer',role:'reviewer',display:'Kiểm duyệt thử nghiệm'},
  scanner:{id:'qa-scanner',role:'scanner',display:'Máy quét mẫu thử'}
};
const header=(req,name)=>{const val=req.headers[name];if(typeof val!=='string'||val.length>4096)return null;return val};
function secure(res){res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'");res.setHeader('Cache-Control','no-store');}
function reply(res,status,data){secure(res);res.statusCode=status;res.setHeader('Content-Type','application/json; charset=utf-8');res.end(JSON.stringify(data));}
async function readBody(req,max){
  const declared=header(req,'content-length');
  if(declared!==null&&(!/^\d{1,8}$/.test(declared)||Number(declared)>max))fail(413,'body_too_large');
  const chunks=[];let size=0;
  for await(const part of req){size+=part.length;if(size>max){req.destroy();fail(413,'body_too_large')}chunks.push(part);}
  if(declared!==null&&size!==Number(declared))fail(400,'length_mismatch');
  return Buffer.concat(chunks,size);
}
async function json(req,max=8192){
  if(!/^application\/json(?:;\s*charset=utf-8)?$/i.test(header(req,'content-type')||''))fail(415,'json_required');
  try{return JSON.parse((await readBody(req,max)).toString('utf8'))}catch(e){if(e instanceof HttpError)throw e;fail(400,'invalid_json')}
}
function queryKeys(url,allowed){for(const k of url.searchParams.keys())if(!allowed.includes(k)||url.searchParams.getAll(k).length!==1)fail(400,'invalid_query')}
function safeEqual(a,b){const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y);}
export async function start({stateDir,port=0,host='127.0.0.1',publicOrigin,qaTokens,qa=false,oidcConfig=null,allowDraftWrites=false}={}){
  if(!stateDir)throw new Error('Explicit stateDir required');
  if(qa){
    if(host!=='127.0.0.1')throw new Error('Synthetic mode requires loopback');
    if(!qaTokens||Object.keys(actors).some(k=>typeof qaTokens[k]!=='string'||! /^[0-9a-f]{64}$/.test(qaTokens[k])))throw new Error('Synthetic fixture auth requires four ephemeral tokens');
    if(new Set(Object.values(qaTokens)).size!==4)throw new Error('Synthetic identities must have distinct tokens');
  }
  if(oidcConfig&&(qa||publicOrigin!==oidcConfig.origin))throw new Error('OIDC config requires non-QA exact origin');
  const realAuth=await buildAuth(oidcConfig);
  let store,origin;
  const counters=new Map();
  const limit=(key,max)=>{const t=Date.now(),r=counters.get(key);if(!r||t-r.time>=60000){counters.set(key,{time:t,count:1});return;}if(++r.count>max)fail(429,'rate_limited');};
  const auth=req=>{
    if(realAuth){const actor=realAuth.authorize(req);limit(actor.id,100);return actor;}
    if(!qa)fail(503,'developer_auth_not_configured','BDSG ID client is not configured. Developer operations are locked.');
    const token=header(req,'authorization');
    if(!token||!/^Bearer [0-9a-f]{64}$/.test(token))fail(401,'authentication_required');
    for(const k of Object.keys(actors))if(safeEqual(token.slice(7),qaTokens[k])){limit(actors[k].id,200);return actors[k];}
    fail(401,'authentication_required');
  };
  const key=req=>header(req,'idempotency-key');
  const srv=createServer({requestTimeout:15000,headersTimeout:10000,maxHeaderSize:8192},async(req,res)=>{
    try{
      if(!store)fail(503,'starting');
      if(typeof req.url!=='string'||!req.url.startsWith('/')||req.url.startsWith('//')||req.url.length>2048)fail(400,'invalid_url');
      const url=new URL(req.url,origin),path=url.pathname,method=req.method;
      if(url.origin!==origin||/%[0-9a-f]{2}/i.test(path))fail(400,'invalid_path');
      if(path.startsWith('/api/v1/apps/')||path.startsWith('/api/v1/artifacts/'))limit('public',1000);
      if(method==='GET'&&path==='/_health')return reply(res,200,{...store.health(),...(realAuth?{mode:'oidc-gated',auth:'configured',draft_writes:allowDraftWrites}:{} )});
      if(method==='GET'&&path==='/api/v1/apps/search'){
        queryKeys(url,['q','platform','limit','cursor']);const raw=url.searchParams.get('limit');if(raw!==null&&!/^\d{1,3}$/.test(raw))fail(400,'invalid_limit');
        return reply(res,200,store.publicSearch({q:url.searchParams.get('q')??'',platform:url.searchParams.get('platform')??'',limit:raw===null?24:Number(raw),cursor:url.searchParams.get('cursor')??undefined}));
      }
      let m=path.match(/^\/api\/v1\/apps\/([a-z0-9-]+)\/releases$/);
      if(method==='GET'&&m){queryKeys(url,[]);return reply(res,200,store.publicReleases(m[1]));}
      m=path.match(new RegExp('^/api/v1/artifacts/'+UUID_SEG+'/download$'));
      if((method==='GET'||method==='HEAD')&&m){queryKeys(url,[]);const a=store.download(m[1]);secure(res);res.statusCode=200;res.setHeader('Content-Type','application/octet-stream');res.setHeader('Content-Disposition','attachment; filename="'+a.filename+'"');res.setHeader('Content-Length',a.body.length);res.setHeader('X-Artifact-SHA256',a.sha256);return res.end(method==='HEAD'?undefined:a.body);}
      if(method==='GET'&&path==='/api/v1/developer/session'){const actor=auth(req);return reply(res,200,{role:actor.role,display_name:actor.display,mode:realAuth?'oidc-gated':'synthetic-staging',...(realAuth?{csrf:actor.csrf,draft_writes:allowDraftWrites}:{} )});}
      if(method==='GET'&&path==='/api/v1/developer/apps')return reply(res,200,{apps:store.ownApps(auth(req))});
      if(realAuth&&!['GET','HEAD'].includes(method)&&(path.startsWith('/api/v1/developer/')||path.startsWith('/api/v1/reviewer/')||path.startsWith('/api/v1/scanner/'))){auth(req);if(!allowDraftWrites||path!=='/api/v1/developer/apps'||method!=='POST')fail(503,'release_writes_disabled');}
      if(method==='POST'&&path==='/api/v1/developer/apps'){const actor=auth(req);return reply(res,201,store.createApp(actor,await json(req),key(req)));}
      m=path.match(new RegExp('^/api/v1/developer/apps/'+UUID_SEG+'/releases$'));
      if(method==='GET'&&m)return reply(res,200,{releases:store.ownReleases(auth(req),m[1])});
      if(method==='POST'&&m){const actor=auth(req);return reply(res,201,store.createRelease(actor,m[1],await json(req),key(req)));}
      m=path.match(new RegExp('^/api/v1/developer/releases/'+UUID_SEG+'/artifact$'));
      if(method==='PUT'&&m){const actor=auth(req);if(actor.role!=='publisher')fail(403,'forbidden');const mime=header(req,'content-type');if(mime!==FIXTURE_MIME)fail(415,'mime_not_allowed');return reply(res,200,store.upload(actor,m[1],await readBody(req,65536),mime));}
      m=path.match(new RegExp('^/api/v1/developer/releases/'+UUID_SEG+'/submit$'));
      if(method==='POST'&&m){return reply(res,200,store.submit(auth(req),m[1],key(req)));}
      m=path.match(new RegExp('^/api/v1/scanner/releases/'+UUID_SEG+'/scan-fixture$'));
      if(method==='POST'&&m){return reply(res,200,store.scanFixture(auth(req),m[1],key(req)));}
      if(method==='GET'&&path==='/api/v1/reviewer/releases')return reply(res,200,{releases:store.reviewQueue(auth(req))});
      m=path.match(new RegExp('^/api/v1/reviewer/releases/'+UUID_SEG+'/decision$'));
      if(method==='POST'&&m){const actor=auth(req);return reply(res,200,store.review(actor,m[1],await json(req),key(req)));}
      m=path.match(new RegExp('^/api/v1/reviewer/releases/'+UUID_SEG+'/publish$'));
      if(method==='POST'&&m)return reply(res,200,store.publish(auth(req),m[1],key(req)));
      if(realAuth&&method==='GET'&&path==='/auth/login'){queryKeys(url,[]);limit('oidc-start',60);const f=await realAuth.login();secure(res);res.statusCode=302;res.setHeader('Location',f.location);res.setHeader('Set-Cookie',f.cookie);return res.end();}
      if(realAuth&&method==='GET'&&path==='/auth/callback'){limit('oidc-callback',60);const f=await realAuth.callback(req,url);secure(res);res.statusCode=303;res.setHeader('Location',f.location);res.setHeader('Set-Cookie',f.cookies);return res.end();}
      if(realAuth&&method==='POST'&&path==='/auth/logout'){queryKeys(url,[]);const c=realAuth.logout(req);secure(res);res.setHeader('Set-Cookie',c);return reply(res,200,{ok:true});}
      if(method==='GET'&&path==='/auth/login')return reply(res,503,{error:'oidc_not_configured',message:'BDSG ID đăng nhập chưa bật tại môi trường thử nghiệm.'});
      if((method==='GET'||method==='HEAD')&&Object.hasOwn(STATIC,path)){
        const [file,mime]=STATIC[path],body=readFileSync(new URL('./public/'+file,import.meta.url));secure(res);res.statusCode=200;res.setHeader('Content-Type',mime);res.setHeader('Content-Length',body.length);return res.end(method==='HEAD'?undefined:body);
      }
      fail(404,'not_found');
    }catch(e){
      if(res.destroyed)return;
      if(e instanceof HttpError)return reply(res,e.status,{error:e.code,message:e.message});
      // Never include request, token, filename, uploaded body, or private user values in logs.
      console.error('Developer request failed:',e?.constructor?.name??'Error');
      return reply(res,500,{error:'internal_error'});
    }
  });
  await new Promise((ok,err)=>{srv.once('error',err);srv.listen(port,host,ok)});
  const bound=srv.address();
  try{
    origin=publicOrigin||'http://127.0.0.1:'+bound.port;
    const u=new URL(origin);
    if(u.origin!==origin||u.username||u.password||(!qa&&u.protocol!=='https:'&&u.hostname!=='127.0.0.1')||(qa&&(u.protocol!=='http:'||u.hostname!=='127.0.0.1'||Number(u.port)!==bound.port)))throw new Error('Invalid explicit public origin');
    store=openStore({stateDir,publicOrigin:origin,qa});
  }catch(e){srv.close();throw e;}
  return {origin,store,close:async()=>{await new Promise(ok=>srv.close(ok));store.close();}};
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
  // No fixture or developer auth enabled from default CLI. Explicit state and bind only.
  const args=process.env;
  if(!args.BDSG_DEVELOPER_STATE)throw new Error('BDSG_DEVELOPER_STATE required');
  const h=await start({stateDir:args.BDSG_DEVELOPER_STATE,port:Number(args.BDSG_DEVELOPER_PORT||4177),host:args.BDSG_ALLOW_LOCKED_CONTAINER_BIND==='1'?'0.0.0.0':'127.0.0.1',publicOrigin:args.BDSG_DEVELOPER_ORIGIN,qa:false,oidcConfig:oidcSettings(args),allowDraftWrites:args.BDSG_DEVELOPER_DRAFT_WRITES==='1'});
  console.log('BDSG Developer locked mode; auth not configured');
  process.on('SIGTERM',()=>h.close().then(()=>process.exit(0)));
}
