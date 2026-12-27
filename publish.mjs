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

assert.equal(process.argv[2],'validate');
validate();
