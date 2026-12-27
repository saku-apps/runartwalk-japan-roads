import { readFileSync as read, readdirSync, appendFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import assert from 'node:assert/strict';
import {setTimeout as pause} from 'node:timers/promises';

const base='https://runartwalk-japan-roads.pages.dev';
const digest=b=>createHash('sha256').update(b).digest('hex');
const publicKey=createPublicKey({key:{kty:'OKP',crv:'Ed25519',x:Buffer.from('AH4/Dd8wdnHkM0R06eV+5v1kM9wcqvZD/sRKFjWFwdU=','base64').toString('base64url')},format:'jwk'});
const day=86400;
function validate() {
  const manifest=read('packed/manifest'), index=read('packed/index');
  const {snapshot,version,tiles,layout}=JSON.parse(manifest);
  const start=Date.parse(snapshot+'T00:00:00Z')/1000;
  assert(version===4 && start<=Date.now()/1000 && Date.now()/1000-start<5*day);
  const slices=JSON.parse(index);
  assert.deepEqual(Object.keys(slices).sort(),Object.keys(tiles).sort());
  const count=readdirSync('packed/parts').length;
  assert(count>0 && count<=250 && Object.keys(tiles).length>=4500 && Object.keys(tiles).length<=6000);
  const hash=createHash('sha256').update(index);
  let total=0,checked=0;
  const parts=[];
  for(let i=0;i<count;i++) {
    const b=read('packed/parts/'+i);
    assert(b.length<=1500000);
    total+=b.length;
    hash.update(b);
    parts.push(digest(b));
    let cursor=0;
    for(const [id,[part,offset,length]] of Object.entries(slices).filter(([,s])=>s[0]===i).sort((a,b)=>a[1][1]-b[1][1])) {
      assert(offset===cursor && length>0);
      const raw=gunzipSync(b.subarray(offset,offset+length),{maxOutputLength:4194304});
      assert.equal(digest(raw),tiles[id]);
      const h=JSON.parse(raw.subarray(0,raw.indexOf(10)));
      assert(h.version===4 && h.snapshot===snapshot && h.tile===id && h.pairs>0 && h.nodes>1);
      cursor+=length;
      checked++;
    }
    assert.equal(cursor,b.length);
  }
  assert.equal(hash.digest('hex'),layout);
  assert(checked===Object.keys(tiles).length && total<=330000000 && total>=240000000);
  console.log({snapshot,checked,total,count});
  return {manifest,index,parts,start,revision:digest(manifest)};
}

const now=()=>Math.floor(Date.now()/1000);
const endpoint=path=>base+path;
function inspect(body) {
  const {snapshot,version,tiles}=JSON.parse(body);
  const start=Date.parse(snapshot+'T00:00:00Z')/1000;
  assert(version===4 && Number.isSafeInteger(start) && start<=now());
  assert(new Date(start*1000).toISOString().slice(0,10)===snapshot);
  const count=Object.keys(tiles).length;
  assert(count>=4500 && count<=6000 && body.length<=520000);
  return {start,snapshot,count,tiles};
}
const probes=['3560-13970','4300-14130','2620-12760','3460-13550'];
async function audit() {
  const active=await current();
  assert(active && !active.bootstrap,'Signed production catalog unavailable');
  const {start,snapshot,count,tiles}=inspect(active.body);
  assert(now()-start<30*day,'Expired catalog');
  const ids=Object.keys(tiles);
  const samples=new Set([ids[0],ids.at(-1),...probes]);
  assert.equal(samples.size,6);
  for (const id of samples) {
    assert(/^\d{4}-\d{5}$/.test(id));
    const r=await fetch(endpoint('/auto/'+active.revision+'/'+id),{redirect:'error',signal:AbortSignal.timeout(20000)});
    assert.equal(r.status,200);
    const b=Buffer.from(await r.arrayBuffer());
    assert(b.length<=4194304 && digest(b)===tiles[id],'Tile integrity check failed');
  }
  const receipt=[snapshot,count,active.revision].join('/');
  console.log('Verified production catalog and 6 tiles:',receipt);
  appendFileSync(process.env.GITHUB_OUTPUT,'receipt='+receipt+'\n');
}
async function current(){
  const r=await fetch(endpoint('/auto/manifest'),{redirect:'error',signal:AbortSignal.timeout(20000)});
  if(r.status===404) return null;
  assert.equal(r.status,200);
  const body=Buffer.from(await r.arrayBuffer());
  assert(verify(null,body,publicKey,Buffer.from(r.headers.get('x-manifest-signature')||'','base64')));
  return {start:inspect(body).start,revision:digest(body),
    bootstrap:r.headers.get('x-road-source')==='bootstrap',body};
}
async function batch(items,fn) {
  const queue=items.slice();
  await Promise.all(Array.from({length:3},async()=>{while(queue.length)await fn(queue.shift());}));
}
async function publish({manifest,index,parts,start,revision},probe=false) {
  const key=createPrivateKey({key:Buffer.from(process.env.ROAD_SIGNING_KEY,'base64'),format:'der',type:'pkcs8'});
  const signature=b=>sign(null,b,key).toString('base64');
  const signed=signature(manifest);
  assert(verify(null,manifest,publicKey,Buffer.from(signed,'base64')));
  assert(probe || JSON.parse(manifest).version===4);
  const active=await current();
  const initial=active?.bootstrap && active.revision===revision && parts.length===0 && !probe;
  if(active && !probe && !initial){
    if(active.revision===revision) return;
    if(active.start===start) {
      const actual=JSON.parse(active.body).tiles, incoming=JSON.parse(manifest).tiles;
      assert(Object.keys(actual).length===Object.keys(incoming).length &&
        Object.keys(actual).every(id=>actual[id]===incoming[id]),'Conflicting data for the same snapshot');
      console.log('Identical uncompressed tiles already published; retaining existing layout.');
      return;
    }
    assert(start-active.start>=15*day,'Too soon for another generation');
  }
  async function transfer(name,method){
    const path='/sync/'+revision+'/'+name;
    const hash=name==='current'?revision:name==='index'?digest(index):parts[name];
    const body=method==='HEAD'?undefined:name==='current'?manifest:name==='index'?index:read('packed/parts/'+name);
    for(let n=0;n<3;n++){
      const ts=now();
      const proof=signature(Buffer.from([method,path,ts,start,hash].join('\n')));
      let status=0;
      try {
        const r=await fetch(endpoint(path),{method,body,redirect:'error',signal:AbortSignal.timeout(45000),headers:{
          'X-Proof':proof,'X-Time':String(ts),'X-Snapshot':String(start),'X-Digest':hash,
          'X-Manifest-Signature':signed,'Content-Type':'application/octet-stream'}});
        status=r.status;
        await r.body?.cancel();
        if(status===204 || (method==='PUT' && status===201))return;
      } catch {}
      if([400,401,403,409,413].includes(status) || n===2)throw Error(method+' '+name+' status '+status);
      await pause(8000*(n+1));
    }
  }
  const names=[...parts.keys(),'index'];
  await transfer('index','PUT');
  await batch([...parts.keys()],n=>transfer(n,'PUT'));
  console.log('Staged',names.length,'objects. Waiting for KV propagation.');
  await pause(75000);
  await batch(names,n=>transfer(n,'HEAD'));
  console.log('Verified every packed object and index.');
  const catalog=JSON.parse(manifest);
  const picks=Object.keys(catalog.tiles);
  const samples=probe?picks:[picks[0],picks.at(-1),...probes];
  for(const id of samples) {
    const r=await fetch(endpoint('/auto/'+revision+'/'+id),{redirect:'error',signal:AbortSignal.timeout(20000)});
    assert.equal(r.status,200);
    assert.equal(digest(Buffer.from(await r.arrayBuffer())),catalog.tiles[id]);
  }
  if(probe) { console.log('Verified staging and public decoding. Current generation unchanged.'); return; }
  await transfer('current','PUT');
  await pause(75000);
  const after=await current();
  assert.equal(after?.revision,revision);
  assert(!after.bootstrap,'Publication not yet visible');
  console.log('Published',revision);
}
const mode=process.argv[2];
if(mode==='audit')await audit();
else if(mode==='check'){
  const old=await current();
  const due=!old || now()-old.start>=17*day;
  console.log('Current',old?.revision,'refresh',due);
  appendFileSync(process.env.GITHUB_OUTPUT,'build='+(due?'yes':'no')+'\n');
} else if(mode==='validate')validate();
else if(mode==='publish')await publish(validate());
else if(mode==='initialize'){
  // Point the rolling catalog to the exact existing release, without duplicating 317 MB.
  const active=await current();
  if(active?.bootstrap) {
    assert.equal(active.revision,'eb1d84d043950e9bb007972d8140f279438c472aa42ee54d2f7cb7ed59cdc850');
    const index=read('initial-index.json');
    assert.equal(digest(index),'cf3ec12591d1d41e5335f7143c35a04aa638bd26d93d25eb088949e062391d93');
    assert.deepEqual(Object.keys(JSON.parse(index)).sort(),Object.keys(JSON.parse(active.body).tiles).sort());
    await publish({manifest:active.body,index,parts:[],start:active.start,revision:active.revision});
  } else {
    assert(active && !active.bootstrap);
    console.log('Signed rolling catalog already active');
  }
}
else if(mode==='probe'){
  // Exercise real KV staging on two verified public tiles. Never activate the test revision.
  const {mkdirSync,writeFileSync}=await import('node:fs');
  const {gzipSync}=await import('node:zlib');
  const old=await current();
  assert(old);
  const version=old.revision;
  const r=await fetch(endpoint('/auto/manifest'),{redirect:'error'});
  const original=Buffer.from(await r.arrayBuffer());
  assert.equal(digest(original),version);
  const {tiles}=JSON.parse(original), slices={}, selected={}, blocks=[];
  let offset=0;
  for(const id of ['3560-13970','4300-14130']){
    const response=await fetch(endpoint('/auto/'+version+'/'+id),{redirect:'error'});
    assert.equal(response.status,200);
    const raw=Buffer.from(await response.arrayBuffer());
    assert.equal(digest(raw),tiles[id]);
    const gz=gzipSync(raw);
    selected[id]=tiles[id];
    slices[id]=[0,offset,gz.length];
    blocks.push(gz);
    offset+=gz.length;
  }
  const b=Buffer.concat(blocks), index=Buffer.from(JSON.stringify(slices));
  assert(b.length<=1500000);
  mkdirSync('packed/parts',{recursive:true});
  writeFileSync('packed/parts/0',b,{flag:'wx'});
  const manifest=Buffer.from(JSON.stringify({version:0,probe:true,layout:digest(b),tiles:selected}));
  await publish({manifest,index,parts:[digest(b)],start:Math.floor(now()/day)*day,revision:digest(manifest)},true);
}
else throw Error('Expected audit, check, validate, publish or probe');
