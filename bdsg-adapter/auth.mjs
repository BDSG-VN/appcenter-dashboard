import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {fail} from './store.mjs';
const ISSUER='https://id.bdsg.vn/realms/bdsg';
const FLOW='__Host-bdsg-developer-flow',SESSION='__Host-bdsg-developer-session';
const token=()=>randomBytes(32).toString('base64url');
const digest=v=>createHash('sha256').update(v).digest('hex');
const eq=(a,b)=>{if(typeof a!=='string'||typeof b!=='string')return false;const aa=Buffer.from(a),bb=Buffer.from(b);return aa.length===bb.length&&timingSafeEqual(aa,bb);};
const cookie=(name,value,maxAge)=>name+'='+value+'; Path=/; Max-Age='+maxAge+'; Secure; HttpOnly; SameSite=Lax';
const readCookie=(req,name)=>{
 const h=req.headers.cookie;if(typeof h!=='string'||h.length>8192)return null;
 const vals=h.split(';').map(s=>s.trim()).filter(s=>s.startsWith(name+'=')).map(s=>s.slice(name.length+1));
 return vals.length===1&&/^[A-Za-z0-9_-]{43}$/.test(vals[0])?vals[0]:null;
};
export function settings(env=process.env){
 if(env.BDSG_DEVELOPER_OIDC_ENABLED!=='1')return null;
 const origin=env.BDSG_DEVELOPER_ORIGIN,clientId=env.BDSG_DEVELOPER_OIDC_CLIENT_ID;
 if(origin!=='https://developer-appcenter-stg.paas.bdsg.vn')throw new Error('Exact Developer HTTPS origin required');
 if(clientId!=='bdsg-developer-stg')throw new Error('Exact Developer client required');
 return {origin,clientId};
}
export function verifiedActor(claims,config,now=Math.floor(Date.now()/1000)){
 // Only call after openid-client verified ID token signature, nonce, issuer, audience.
 if(!claims||claims.iss!==ISSUER||typeof claims.sub!=='string'||!/^[A-Za-z0-9._:-]{1,160}$/.test(claims.sub)||!Number.isInteger(claims.exp)||claims.exp<=now||
 !(claims.aud===config.clientId||(Array.isArray(claims.aud)&&claims.aud.includes(config.clientId))) ||
 (claims.azp!=null&&claims.azp!==config.clientId))fail(401,'invalid_identity');
 const roles=claims.resource_access?.[config.clientId]?.roles;
 const selected=Array.isArray(roles)?['publisher','reviewer'].filter(r=>roles.includes(r)):[];
 // Avoid ambiguous privilege and prohibit broad realm/default roles.
 if(selected.length!==1)fail(403,'developer_role_required');
 return {id:'oidc:'+digest(claims.sub),role:selected[0],display:'BDSG Developer',exp:Math.min(claims.exp,now+900)};
}
export async function buildAuth(config,{clock=()=>Math.floor(Date.now()/1000),provider}={}){
 if(!config)return null;
 const flows=new Map(),sessions=new Map();
 let oidc=null,cached=null;
 const getProvider=async()=>{
  if(provider)return provider;
  if(!oidc)oidc=await import('openid-client');
  if(!cached)cached=oidc.discovery(new URL(ISSUER),config.clientId,undefined,oidc.None()).then(c=>{
    const m=c.serverMetadata();
    if(m.issuer!==ISSUER||!m.code_challenge_methods_supported?.includes('S256')||
       m.authorization_endpoint!==ISSUER+'/protocol/openid-connect/auth'||
       m.token_endpoint!==ISSUER+'/protocol/openid-connect/token'||
       m.jwks_uri!==ISSUER+'/protocol/openid-connect/certs')throw new Error('Unexpected issuer metadata');
    oidc.enableNonRepudiationChecks(c);return c;
  }).catch(e=>{cached=null;throw e;});
  const c=await cached;
  return {
   async start(){const verifier=oidc.randomPKCECodeVerifier(),state=oidc.randomState(),nonce=oidc.randomNonce();
    const url=oidc.buildAuthorizationUrl(c,{redirect_uri:config.origin+'/auth/callback',scope:'openid',response_type:'code',code_challenge:await oidc.calculatePKCECodeChallenge(verifier),code_challenge_method:'S256',state,nonce});
    return {verifier,state,nonce,url:url.href};},
   async exchange(url,flow){const t=await oidc.authorizationCodeGrant(c,url,{pkceCodeVerifier:flow.verifier,expectedState:flow.state,expectedNonce:flow.nonce,idTokenExpected:true});return t.claims();}
  };
 };
 function prune(){const n=clock();for(const [k,v] of flows)if(v.exp<=n)flows.delete(k);for(const [k,v] of sessions)if(v.exp<=n)sessions.delete(k);}
 return {
  async login(){
   prune();if(flows.size>=128)fail(429,'auth_busy');
   const p=await getProvider(),flow=await p.start(),id=token();
   if(flows.size>=128)fail(429,'auth_busy');flows.set(digest(id),{...flow,exp:clock()+300});
   return {location:flow.url,cookie:cookie(FLOW,id,300)};
  },
  async callback(req,url){
   prune();const id=readCookie(req,FLOW),flow=id?flows.get(digest(id)):null;
   if(id)flows.delete(digest(id)); // consume before any exchange: fail closed
   if(!flow||!eq(url.searchParams.get('state'),flow.state)||!url.searchParams.get('code'))fail(401,'authorization_expired');
   const allowed=['code','state','session_state','iss'];
   for(const k of url.searchParams.keys())if(!allowed.includes(k)||url.searchParams.getAll(k).length!==1)fail(400,'invalid_callback');
   if(url.searchParams.has('iss')&&url.searchParams.get('iss')!==ISSUER)fail(401,'invalid_issuer');
   const p=await getProvider(),claims=await p.exchange(url,flow),actor=verifiedActor(claims,config,clock());
   prune();if(sessions.size>=512)fail(429,'auth_busy');
   const sid=token(),csrf=token();sessions.set(digest(sid),{...actor,csrf});
   return {location:actor.role==='reviewer'?'/review':'/dashboard',cookies:[cookie(FLOW,'',0),cookie(SESSION,sid,actor.exp-clock())]};
  },
  session(req){
   prune();const id=readCookie(req,SESSION),s=id?sessions.get(digest(id)):null;
   if(!s)fail(401,'authentication_required');
   return s;
  },
  authorize(req){
   const s=this.session(req);
   if(!['GET','HEAD'].includes(req.method)&&(!eq(req.headers.origin,config.origin)||!eq(req.headers['x-bdsg-csrf'],s.csrf)))fail(403,'csrf_required');
   return s;
  },
  logout(req){
   this.authorize(req);const id=readCookie(req,SESSION);if(id)sessions.delete(digest(id));
   return cookie(SESSION,'',0);
  }
 };
}