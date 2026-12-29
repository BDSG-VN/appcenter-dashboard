use axum::{extract::{State,RawQuery},http::{HeaderMap,HeaderValue,StatusCode,header},response::{IntoResponse,Response},routing::{get,post},Json,Router};
use openidconnect::{AdditionalClaims,AsyncHttpClient,AccessTokenHash,AuthorizationCode,ClientId,CsrfToken,IssuerUrl,Nonce,PkceCodeChallenge,PkceCodeVerifier,RedirectUrl,TokenResponse,OAuth2TokenResponse,IdToken,core::{CoreClient,CoreProviderMetadata,CoreAuthenticationFlow,CoreGenderClaim,CoreJweContentEncryptionAlgorithm,CoreJwsSigningAlgorithm},reqwest};
use serde::{Serialize,Deserialize};
use serde_json::json;
use sha2::{Digest,Sha256};
use subtle::ConstantTimeEq;
use std::{collections::{HashMap,BTreeMap},sync::{Arc,Mutex},time::{SystemTime,UNIX_EPOCH,Duration},io};

const ISSUER:&str="https://id.bdsg.vn/realms/bdsg";
const AUTH:&str="https://id.bdsg.vn/realms/bdsg/protocol/openid-connect/auth";
const TOKEN:&str="https://id.bdsg.vn/realms/bdsg/protocol/openid-connect/token";
const JWKS:&str="https://id.bdsg.vn/realms/bdsg/protocol/openid-connect/certs";
const DISCOVERY:&str="https://id.bdsg.vn/realms/bdsg/.well-known/openid-configuration";
type ErrCode=(StatusCode,&'static str);
fn bad(code:&'static str)->ErrCode{(StatusCode::BAD_REQUEST,code)}
fn unauthorized()->ErrCode{(StatusCode::UNAUTHORIZED,"authentication_required")}
fn unavailable()->ErrCode{(StatusCode::SERVICE_UNAVAILABLE,"auth_unavailable")}
fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()}
fn hash(s:&str)->String{format!("{:x}",Sha256::digest(s.as_bytes()))}
fn eq(a:&str,b:&str)->bool{a.as_bytes().ct_eq(b.as_bytes()).into()}
fn opaque()->String{format!("{}{}",CsrfToken::new_random().secret(),Nonce::new_random().secret())}
fn valid_opaque(s:&str)->bool{(40..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
#[derive(Clone,Copy,PartialEq,Eq,Debug)]
enum App{Store,Developer}
impl App{
 fn parse(s:&str)->Option<Self>{match s{"store"=>Some(Self::Store),"developer"=>Some(Self::Developer),_=>None}}
 fn host(self)->&'static str{match self{Self::Store=>"apps.bdsg.vn",Self::Developer=>"developer.bdsg.vn"}}
 fn origin(self)->&'static str{match self{Self::Store=>"https://apps.bdsg.vn",Self::Developer=>"https://developer.bdsg.vn"}}
 fn client(self)->&'static str{match self{Self::Store=>"bdsg-appstore",Self::Developer=>"bdsg-developer"}}
 fn callback(self)->&'static str{match self{Self::Store=>"https://apps.bdsg.vn/api/auth/callback",Self::Developer=>"https://developer.bdsg.vn/auth/callback"}}
 fn flow_cookie(self)->&'static str{match self{Self::Store=>"__Host-bdsg-store-flow",Self::Developer=>"__Host-bdsg-developer-flow"}}
 fn session_cookie(self)->&'static str{match self{Self::Store=>"__Host-bdsg-store-session",Self::Developer=>"__Host-bdsg-developer-session"}}
}
#[derive(Clone,Deserialize,Serialize,Debug)]
struct Roles{roles:Vec<String>}
#[derive(Clone,Deserialize,Serialize,Debug)]
struct Extra{#[serde(default)]resource_access:BTreeMap<String,Roles>}
impl AdditionalClaims for Extra{}
type KcToken=IdToken<Extra,CoreGenderClaim,CoreJweContentEncryptionAlgorithm,CoreJwsSigningAlgorithm>;
fn role(app:App,extra:&Extra)->Result<&'static str,ErrCode>{
 if app==App::Store{return Ok("consumer")}
 let rr=extra.resource_access.get(app.client()).map(|r|&r.roles);
 let publisher=rr.is_some_and(|r|r.iter().any(|x|x=="publisher"));
 let reviewer=rr.is_some_and(|r|r.iter().any(|x|x=="reviewer"));
 match(publisher,reviewer){(true,false)=>Ok("publisher"),(false,true)=>Ok("reviewer"),_=>
 Err((StatusCode::FORBIDDEN,"developer_role_required"))}
}
struct Flow{state:CsrfToken,nonce:Nonce,verifier:PkceCodeVerifier,exp:u64}
#[derive(Clone)]
struct Session{actor:String,role:&'static str,csrf:String,exp:u64}
#[derive(Default)]
struct Registry{flows:HashMap<String,Flow>,sessions:HashMap<String,Session>}
impl Registry{
 fn prune(&mut self,t:u64){self.flows.retain(|_,v|v.exp>t);self.sessions.retain(|_,v|v.exp>t);}
 fn take_flow(&mut self,id:&str,t:u64)->Result<Flow,ErrCode>{self.prune(t);self.flows.remove(&hash(id)).ok_or_else(unauthorized)}
 fn get_session(&mut self,id:&str,t:u64)->Result<Session,ErrCode>{self.prune(t);self.sessions.get(&hash(id)).cloned().ok_or_else(unauthorized)}
}
#[derive(Clone)]
struct Config{app:App,enabled:bool,http:reqwest::Client,state:Arc<Mutex<Registry>>}
fn get_header<'a>(h:&'a HeaderMap,key:&str)->Option<&'a str>{let mut vals=h.get_all(key).iter();let v=vals.next()?.to_str().ok()?;if vals.next().is_some(){return None}Some(v)}
fn cookie_read(h:&HeaderMap,name:&str)->Option<String>{
 let raw=get_header(h,"cookie")?;if raw.len()>8192{return None}
 let mut vs=raw.split(';').map(str::trim).filter_map(|s|s.strip_prefix(name).and_then(|x|x.strip_prefix('=')));
 let v=vs.next()?;if vs.next().is_some()||!valid_opaque(v){return None}Some(v.to_owned())
}
fn cookie(name:&str,value:&str,seconds:u64)->HeaderValue{HeaderValue::from_str(&format!("{name}={value}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Lax")).expect("static cookie fields")}
fn host_gate(c:&Config,h:&HeaderMap)->Result<(),ErrCode>{
 if get_header(h,"host")!=Some(c.app.host()){return Err((StatusCode::MISDIRECTED_REQUEST,"invalid_host"))}Ok(())
}
fn queried(raw:Option<&str>)->Result<HashMap<String,String>,ErrCode>{
 let s=raw.ok_or_else(||bad("invalid_callback"))?;
 if s.len()>4096{return Err(bad("invalid_callback"))}
 let mut m=HashMap::new();
 for(k,v)in openidconnect::url::form_urlencoded::parse(s.as_bytes()){
  if !["code","state","session_state","iss","error","error_description"].contains(&k.as_ref())||m.insert(k.into_owned(),v.into_owned()).is_some(){return Err(bad("invalid_callback"))}
 }Ok(m)
}
fn safe_response(status:StatusCode,value:serde_json::Value)->Response{
 let mut r=(status,Json(value)).into_response();let h=r.headers_mut();h.insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));h.insert(header::REFERRER_POLICY,HeaderValue::from_static("no-referrer"));h.insert(header::X_CONTENT_TYPE_OPTIONS,HeaderValue::from_static("nosniff"));r
}
fn error(e:ErrCode)->Response{safe_response(e.0,json!({"error":e.1}))}
fn redirect(location:&str,cookies:Vec<HeaderValue>)->Response{
 let Ok(loc)=HeaderValue::from_str(location)else{return error(unavailable())};
 let mut r=safe_response(StatusCode::SEE_OTHER,json!({}));r.headers_mut().insert(header::LOCATION,loc);
 for v in cookies{r.headers_mut().append(header::SET_COOKIE,v);}r
}
// Exact allowlist: standard library transport, no redirects, never proxy arbitrary issuer metadata URLs.
fn allowed_http(req:&openidconnect::HttpRequest)->bool{
 let u=req.uri().to_string();let m=req.method().as_str();
 matches!((m,u.as_str()),("GET",DISCOVERY)|("GET",JWKS)|("POST",TOKEN))
}
async fn provider(c:&Config)->Result<CoreProviderMetadata,ErrCode>{
 let guarded=|request:openidconnect::HttpRequest|{let http=c.http.clone();async move{
  if !allowed_http(&request){return Err(io::Error::other("disallowed issuer endpoint"))}
  AsyncHttpClient::call(&http,request).await.map_err(|_|io::Error::other("issuer request failed"))
 }};
 let md=CoreProviderMetadata::discover_async(IssuerUrl::new(ISSUER.to_owned()).map_err(|_|unavailable())?,&guarded).await.map_err(|_|unavailable())?;
 if md.issuer().as_str()!=ISSUER||md.authorization_endpoint().as_str()!=AUTH||md.token_endpoint().map(|u|u.as_str())!=Some(TOKEN)||md.jwks_uri().as_str()!=JWKS{return Err(unavailable())}
 Ok(md)
}
async fn login_impl(c:Config,h:HeaderMap,q:Option<String>)->Result<Response,ErrCode>{
 host_gate(&c,&h)?;if !c.enabled{return Err(unavailable())}if q.is_some_and(|v|!v.is_empty()){return Err(bad("invalid_query"))}
 {let mut g=c.state.lock().map_err(|_|unavailable())?;g.prune(now());if g.flows.len()>=128{return Err((StatusCode::TOO_MANY_REQUESTS,"auth_busy"))}}
 let md=provider(&c).await?;
 let client=CoreClient::from_provider_metadata(md,ClientId::new(c.app.client().to_owned()),None)
 .set_redirect_uri(RedirectUrl::new(c.app.callback().to_owned()).map_err(|_|unavailable())?);
 let(challenge,verifier)=PkceCodeChallenge::new_random_sha256();
 let(url,state,nonce)=client.authorize_url(CoreAuthenticationFlow::AuthorizationCode,CsrfToken::new_random,Nonce::new_random).set_pkce_challenge(challenge).url();
 if url.as_str().split('?').next()!=Some(AUTH){return Err(unavailable())}
 let id=opaque();let t=now();let mut g=c.state.lock().map_err(|_|unavailable())?;g.prune(t);
 if g.flows.len()>=128{return Err((StatusCode::TOO_MANY_REQUESTS,"auth_busy"))}
 g.flows.insert(hash(&id),Flow{state,nonce,verifier,exp:t+300});
 Ok(redirect(url.as_str(),vec![cookie(c.app.flow_cookie(),&id,300)]))
}
async fn callback_impl(c:Config,h:HeaderMap,q:Option<String>)->Result<Response,ErrCode>{
 host_gate(&c,&h)?;if !c.enabled{return Err(unavailable())}
 let id=cookie_read(&h,c.app.flow_cookie()).ok_or_else(unauthorized)?;
 let flow={c.state.lock().map_err(|_|unavailable())?.take_flow(&id,now())?}; // consume before exchange
 let m=queried(q.as_deref())?;
 if m.contains_key("error")||m.get("iss").is_some_and(|v|v!=ISSUER)||!m.get("state").is_some_and(|x|eq(x,flow.state.secret())){return Err(unauthorized())}
 let code=m.get("code").filter(|v|!v.is_empty()&&v.len()<=2048).ok_or_else(unauthorized)?;
 let md=provider(&c).await?;
 let client=CoreClient::from_provider_metadata(md,ClientId::new(c.app.client().to_owned()),None)
 .set_redirect_uri(RedirectUrl::new(c.app.callback().to_owned()).map_err(|_|unavailable())?);
 let guarded=|request:openidconnect::HttpRequest|{let http=c.http.clone();async move{
  if !allowed_http(&request){return Err(io::Error::other("disallowed issuer endpoint"))}
  AsyncHttpClient::call(&http,request).await.map_err(|_|io::Error::other("issuer request failed"))
 }};
 let token_response=client.exchange_code(AuthorizationCode::new(code.to_owned())).map_err(|_|unavailable())?.set_pkce_verifier(flow.verifier).request_async(&guarded).await.map_err(|_|unauthorized())?;
 let raw=token_response.id_token().ok_or_else(unauthorized)?;
 let token:KcToken=raw.to_string().parse().map_err(|_|unauthorized())?;
 if *token.signing_alg().map_err(|_|unauthorized())?!=CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256{return Err(unauthorized())}
 let verifier=client.id_token_verifier();
 let claims=token.claims(&verifier,&flow.nonce).map_err(|_|unauthorized())?;
 if let Some(expected)=claims.access_token_hash(){let actual=AccessTokenHash::from_token(token_response.access_token(),token.signing_alg().map_err(|_|unauthorized())?,token.signing_key(&verifier).map_err(|_|unauthorized())?).map_err(|_|unauthorized())?;if &actual!=expected{return Err(unauthorized())}}
 let role=role(c.app,claims.additional_claims())?;
 let t=now();let exp=(claims.expiration().timestamp().max(0) as u64).min(t+900);
 if exp<=t||claims.subject().as_str().is_empty(){return Err(unauthorized())}
 let actor=format!("oidc:{}",hash(&format!("{}|{}",ISSUER,claims.subject().as_str())));
 let sid=opaque();let csrf=opaque();let mut g=c.state.lock().map_err(|_|unavailable())?;g.prune(t);
 if g.sessions.len()>=512{return Err((StatusCode::TOO_MANY_REQUESTS,"auth_busy"))}
 g.sessions.insert(hash(&sid),Session{actor,role,csrf,exp});
 let to=if c.app==App::Store{"/"}else if role=="reviewer"{"/review"}else{"/dashboard"};
 Ok(redirect(to,vec![cookie(c.app.flow_cookie(),"",0),cookie(c.app.session_cookie(),&sid,exp-t)]))
}
fn session(c:&Config,h:&HeaderMap)->Result<Session,ErrCode>{
 host_gate(c,h)?;if !c.enabled{return Err(unavailable())}let id=cookie_read(h,c.app.session_cookie()).ok_or_else(unauthorized)?;
 c.state.lock().map_err(|_|unavailable())?.get_session(&id,now())
}
fn csrf_ok(c:&Config,h:&HeaderMap,s:&Session)->bool{
 get_header(h,"origin")==Some(c.app.origin())&&get_header(h,"x-bdsg-csrf").is_some_and(|v|eq(v,&s.csrf))
}
async fn login(State(c):State<Config>,h:HeaderMap,RawQuery(q):RawQuery)->Response{match login_impl(c,h,q).await{Ok(r)=>r,Err(e)=>error(e)}}
async fn callback(State(c):State<Config>,h:HeaderMap,RawQuery(q):RawQuery)->Response{match callback_impl(c,h,q).await{Ok(r)=>r,Err(e)=>error(e)}}
async fn session_get(State(c):State<Config>,h:HeaderMap)->Response{
 if let Err(e)=host_gate(&c,&h){return error(e)}
 match session(&c,&h){Ok(s)=>{
  // Never return source sub, actor hash, ID/access/refresh token, email/PII.
  let v=if c.app==App::Store{json!({"authenticated":true,"account":{"display_alias":"BDSG ID"},"csrf":s.csrf})}
  else{json!({"authenticated":true,"role":s.role,"display_name":"BDSG Developer","csrf":s.csrf,"draft_writes":false})};
  safe_response(StatusCode::OK,v)
 },Err(e) if e.0==StatusCode::UNAUTHORIZED||e.0==StatusCode::SERVICE_UNAVAILABLE=>safe_response(StatusCode::OK,json!({"authenticated":false,"configured":c.enabled})),Err(e)=>error(e)}
}
async fn logout(State(c):State<Config>,h:HeaderMap)->Response{
 let s=match session(&c,&h){Ok(s)=>s,Err(e)=>return error(e)};
 if !csrf_ok(&c,&h,&s){return error((StatusCode::FORBIDDEN,"csrf_required"))}
 let id=match cookie_read(&h,c.app.session_cookie()){Some(id)=>id,None=>return error(unauthorized())};
 let Ok(mut g)=c.state.lock()else{return error(unavailable())};g.sessions.remove(&hash(&id));
 let mut r=safe_response(StatusCode::OK,json!({"ok":true}));r.headers_mut().append(header::SET_COOKIE,cookie(c.app.session_cookie(),"",0));r
}
#[tokio::main]
async fn main(){
 let app=std::env::var("BDSG_AUTH_APP").ok().and_then(|x|App::parse(&x)).expect("explicit app required");
 // Candidate is intentionally locked. Real activation requires reviewed release with approved client and callback.
 let enabled=false;
 let http=reqwest::ClientBuilder::new().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(8)).build().expect("TLS client");
 let c=Config{app,enabled,http,state:Arc::new(Mutex::new(Registry::default()))};
 let routes=match app{App::Store=>Router::new().route("/api/auth/login",get(login)).route("/api/auth/callback",get(callback)).route("/api/auth/session",get(session_get)).route("/api/auth/logout",post(logout)),App::Developer=>Router::new().route("/auth/login",get(login)).route("/auth/callback",get(callback)).route("/auth/session",get(session_get)).route("/auth/logout",post(logout))}.with_state(c);
 let listener=tokio::net::TcpListener::bind("127.0.0.1:4188").await.expect("loopback only");
 axum::serve(listener,routes).await.expect("serve");
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn actual_signed_token_fixture(){
  use openidconnect::{IdTokenClaims,JsonWebKeyId,PrivateSigningKey,core::{CoreRsaPrivateSigningKey,CoreJsonWebKeySet,CoreIdTokenVerifier}};
  // Ephemeral synthetic key generated inside test container, never logged or retained.
  let generated=std::process::Command::new("openssl").args(["genrsa","-traditional","2048"]).output().expect("test-only openssl");
  assert!(generated.status.success());
  let pem=std::str::from_utf8(&generated.stdout).unwrap();
  let key=CoreRsaPrivateSigningKey::from_pem(pem,Some(JsonWebKeyId::new("fixture-only".into()))).unwrap();
  let nonce=Nonce::new_random();let t=now();
  let claims:IdTokenClaims<Extra,CoreGenderClaim>=serde_json::from_value(json!({"iss":ISSUER,"sub":"synthetic-fixture","aud":"bdsg-developer","azp":"bdsg-developer","exp":t+300,"iat":t,"nonce":nonce.secret(),"resource_access":{"bdsg-developer":{"roles":["publisher"]}}})).unwrap();
  let tok=KcToken::new(claims,&key,CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,None,None).unwrap();
  let v=CoreIdTokenVerifier::new_public_client(ClientId::new("bdsg-developer".into()),IssuerUrl::new(ISSUER.into()).unwrap(),CoreJsonWebKeySet::new(vec![key.as_verification_key()]));
  let valid=tok.claims(&v,&nonce).unwrap();assert_eq!(role(App::Developer,valid.additional_claims()).unwrap(),"publisher");
  assert!(tok.claims(&v,&Nonce::new_random()).is_err());
  let wrong=CoreIdTokenVerifier::new_public_client(ClientId::new("bdsg-appstore".into()),IssuerUrl::new(ISSUER.into()).unwrap(),CoreJsonWebKeySet::new(vec![key.as_verification_key()]));
  assert!(tok.claims(&wrong,&nonce).is_err());
  let mut text=tok.to_string().into_bytes();let idx=text.iter().rposition(|x|*x==b'.').unwrap()+1;text[idx]=if text[idx]==b'A'{b'B'}else{b'A'};
  if let Ok(bad)=std::str::from_utf8(&text).unwrap().parse::<KcToken>(){assert!(bad.claims(&v,&nonce).is_err());}
 }
 #[test]fn exact_roles_and_audience(){let mut x=Extra{resource_access:BTreeMap::new()};assert!(role(App::Developer,&x).is_err());assert_eq!(role(App::Store,&x).unwrap(),"consumer");x.resource_access.insert("bdsg-appstore".into(),Roles{roles:vec!["publisher".into()]});assert!(role(App::Developer,&x).is_err());x.resource_access.insert("bdsg-developer".into(),Roles{roles:vec!["publisher".into()]});assert_eq!(role(App::Developer,&x).unwrap(),"publisher");x.resource_access.get_mut("bdsg-developer").unwrap().roles.push("reviewer".into());assert!(role(App::Developer,&x).is_err());assert_ne!(App::Store.session_cookie(),App::Developer.session_cookie());}
 #[test]fn consume_and_expire(){let mut r=Registry::default();let id=opaque();assert!(valid_opaque(&id));let(_,verifier)=PkceCodeChallenge::new_random_sha256();r.flows.insert(hash(&id),Flow{state:CsrfToken::new_random(),nonce:Nonce::new_random(),verifier,exp:20});assert!(r.take_flow(&id,19).is_ok());assert!(r.take_flow(&id,19).is_err());r.sessions.insert(hash(&id),Session{actor:"fixture".into(),role:"consumer",csrf:opaque(),exp:20});assert!(r.get_session(&id,19).is_ok());assert!(r.get_session(&id,20).is_err());}
 #[test]fn reject_callback_and_origin(){assert!(queried(Some("code=x&state=y&state=z")).is_err());assert!(queried(Some("code=x&state=y&redirect_uri=https%3A%2F%2Fbad.invalid")).is_err());assert!(queried(Some("code=x&state=y")).is_ok());let c=Config{app:App::Store,enabled:false,http:reqwest::Client::new(),state:Arc::new(Mutex::new(Registry::default()))};let s=Session{actor:"fixture".into(),role:"consumer",csrf:opaque(),exp:20};let mut h=HeaderMap::new();h.insert("origin",HeaderValue::from_static("https://developer.bdsg.vn"));h.insert("x-bdsg-csrf",HeaderValue::from_str(&s.csrf).unwrap());assert!(!csrf_ok(&c,&h,&s));h.insert("origin",HeaderValue::from_static("https://apps.bdsg.vn"));assert!(csrf_ok(&c,&h,&s));}
 #[test]fn exact_issuer_transport(){let x=openidconnect::http::Request::builder().method("GET").uri(DISCOVERY).body(vec![]).unwrap();assert!(allowed_http(&x));let x=openidconnect::http::Request::builder().method("GET").uri("https://bad.invalid/x").body(vec![]).unwrap();assert!(!allowed_http(&x));}
}