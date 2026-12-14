import http from 'node:http';
import fs from 'node:fs';
import {randomBytes,randomInt,createHash} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const token=()=>randomBytes(32).toString('base64url');
const hash=value=>createHash('sha256').update(value).digest('hex');
const now=()=>Date.now();
function fault(status,message){throw Object.assign(new Error(message),{status});}

export function relay({file='duo-data/state.json', origins=[]}={}){
  const db=fs.existsSync(file)?JSON.parse(fs.readFileSync(file,'utf8')):{owners:{},cameras:{}};
  const invites=new Map(), live=new Map(), limits=new Map();
  function save(){
    fs.mkdirSync(path.dirname(file),{recursive:true});
    fs.writeFileSync(file+'.tmp',JSON.stringify(db),{mode:0o600});
    fs.renameSync(file+'.tmp',file);
  }
  function auth(req){
    const value=req.headers.authorization?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];
    if(!value)fault(401,'Gerät ist nicht angemeldet.');
    return hash(value);
  }
  async function body(req){
    let size=0;const chunks=[];
    for await(const chunk of req){size+=chunk.length;if(size>96_000)fault(413,'Anfrage zu groß.');chunks.push(chunk);}
    if(!size)return {};
    try{return JSON.parse(Buffer.concat(chunks).toString());}catch{fault(400,'Ungültige Anfrage.');}
  }
  function cameraState(id){
    if(!live.has(id))live.set(id,{seen:0});
    return live.get(id);
  }
  return http.createServer(async(req,res)=>{
    const origin=req.headers.origin;
    if(origin && !origins.includes(origin)){res.writeHead(403);res.end();return;}
    if(origin)res.setHeader('Access-Control-Allow-Origin',origin);
    res.setHeader('Vary','Origin');
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Access-Control-Allow-Headers','Authorization, Content-Type');
    res.setHeader('Access-Control-Allow-Methods','POST, OPTIONS');
    if(req.method==='OPTIONS'){res.writeHead(204);res.end();return;}
    const send=(status,value)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(value));};
    try{
      if(req.method!=='POST')fault(405,'POST erforderlich.');
      const route=new URL(req.url,'http://local').pathname;
      for(const [code,item] of invites)if(item.expires<now())invites.delete(code);
      const data=await body(req);
      if(!data || typeof data!=='object' || Array.isArray(data))fault(400,'Ungültige Anfrage.');
      if(route==='/create'||route==='/join'){
        const key=req.socket.remoteAddress+route;
        const time=now();
        for(const [k,v] of limits)if(v.until<time)limits.delete(k);
        const limit=limits.get(key)||{count:0,until:time+60000};
        limits.set(key,limit);
        if(++limit.count>24)fault(429,'Zu viele Anfragen. Warte kurz.');
        if(route==='/create'){
          const secret=token();
          db.owners[hash(secret)]={};save();send(200,{token:secret});return;
        }
        const item=invites.get(String(data.code));
        if(!item)fault(404,'Code ungültig oder abgelaufen.');
        invites.delete(String(data.code));
        const secret=token(), id=randomBytes(12).toString('hex');
        db.cameras[id]={owner:item.owner,slot:item.slot,secret:hash(secret),name:item.name,approved:false};
        save();send(200,{id,token:secret,slot:item.slot});return;
      }
      const key=auth(req);
      if(route==='/camera'||route==='/answer'){
        const item=db.cameras[data.id];
        if(!item||item.secret!==key)fault(401,'Kamera nicht mehr gekoppelt.');
        if(!item.approved){send(200,{approved:false});return;}
        const state=cameraState(data.id);
        if(route==='/camera'){
          if(typeof data.instance!=='string'||!/^[\w-]{8,90}$/.test(data.instance))fault(400,'Ungültige Gerätesitzung.');
          if(state.instance!==data.instance){state.instance=data.instance;state.offer=null;state.answer=null;}
          state.seen=now();state.ready=data.ready===true;
          send(200,{approved:true,offer:state.offer||null});return;
        }
        if(!state.offer||state.offer.round!==data.round)fault(409,'Neue Verbindung wird aufgebaut.');
        if(typeof data.sdp!=='string'||!data.sdp.startsWith('v=0'))fault(400,'Ungültige Antwort.');
        state.answer={round:data.round,sdp:data.sdp};send(200,{});return;
      }
      if(!Object.hasOwn(db.owners,key))fault(401,'Anzeige nicht angemeldet.');
      if(route==='/list'){
        const entries=Object.entries(db.cameras).filter(([,item])=>item.owner===key);
        send(200,{cameras:entries.map(([id,item])=>{
          const state=live.get(id)||{};
          return {id,slot:item.slot,name:item.name,approved:item.approved,ready:state.ready===true&&now()-state.seen<4500,
            instance:state.instance,answer:state.answer};
        })});return;
      }
      if(route==='/invite'){
        if(!['A','B'].includes(data.slot))fault(400,'Ungültiger Kameraplatz.');
        for(const [code,item] of invites)if(item.owner===key&&item.slot===data.slot)invites.delete(code);
        for(const [id,item] of Object.entries(db.cameras)){
          if(item.owner===key&&item.slot===data.slot&&!item.approved)delete db.cameras[id];
        }
        save();
        let code;do{code=String(randomInt(10000000)).padStart(7,'0');}while(invites.has(code));
        invites.set(code,{owner:key,slot:data.slot,name:'Kamera '+data.slot,expires:now()+120000});
        send(200,{code});return;
      }
      const item=db.cameras[data.id];
      if(!item||item.owner!==key)fault(404,'Kamera nicht gefunden.');
      if(route==='/approve'){
        for(const [id,camera] of Object.entries(db.cameras)){
          if(id!==data.id&&camera.owner===key&&camera.slot===item.slot){delete db.cameras[id];live.delete(id);}
        }
        item.approved=true;save();send(200,{});return;
      }
      if(route==='/rename'){
        const name=typeof data.name==='string'?data.name.trim().slice(0,40):'';
        if(!name)fault(400,'Kameraname fehlt.');
        item.name=name;save();send(200,{});return;
      }
      if(route==='/remove'){
        delete db.cameras[data.id];live.delete(data.id);save();send(200,{});return;
      }
      if(route==='/offer'){
        if(!item.approved)fault(409,'Kamera zuerst bestätigen.');
        const state=cameraState(data.id);
        if(data.instance!==state.instance)fault(409,'Kamerasitzung hat sich geändert.');
        if(typeof data.round!=='string'||typeof data.sdp!=='string'||!data.sdp.startsWith('v=0'))fault(400,'Ungültiges Angebot.');
        state.offer={round:data.round,sdp:data.sdp};state.answer=null;send(200,{});return;
      }
      fault(404,'Unbekannte Aktion.');
    }catch(error){send(error.status||500,{error:error.status?error.message:'Dienst vorübergehend nicht verfügbar.'});}
  });
}
if(process.argv[1] && path.resolve(process.argv[1])===path.resolve(fileURLToPath(import.meta.url))){
  const origins=(process.env.ALLOWED_ORIGINS||'').split(',').map(s=>s.trim()).filter(Boolean);
  if(!origins.length)throw Error('ALLOWED_ORIGINS fehlt.');
  relay({file:process.env.DATA_FILE||'duo-data/state.json',origins}).listen(Number(process.env.PORT)||8080,process.env.HOST||'0.0.0.0');
}
