import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import http from 'node:http';
import {spawnSync} from 'node:child_process';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {createLinuxSignedBrokerTransport,isTransientNativeWitnessFailure,
  readLinuxNativeOwnerPrivateFile}
  from '../src/linux-native-tunnel-broker-client.mjs';
import {createLinuxNativeTunnelClaims,signLinuxNativeTunnelProof}
  from '../src/linux-native-tunnel-broker-proof.mjs';
import {resolveLinuxNativeOwnerWitnessPaths}
 from '../src/linux-native-owner-witness-paths.mjs';

const uid=process.getuid?.()??1000;
const home='/home/owner';
const profile='sample-pair';
const publicKeyPath=path.join(home,'.local/state/chatgpt-remote-commander',
  'private-pair-security-'+profile,'native-witness','public.pem');
const good=()=>({
  home,uid,profile,socketPath:'/run/user/'+uid+'/private-attestor/proof.sock',
  publicKeyPath
});

test('private native witness file rejects a same-owner replacement after its path check',
 {skip:process.platform!=='linux'},()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-witness-inode-swap-'));
  const selected=path.join(root,'selected.pem');
  const alternate=path.join(root,'alternate.pem');
  const original=path.join(root,'original.pem');
  fs.writeFileSync(selected,'trusted-initial-content',{mode:0o600});
  fs.writeFileSync(alternate,'substituted-untrusted-content',{mode:0o600});
  assert.equal(readLinuxNativeOwnerPrivateFile(selected,uid,128).toString('utf8'),
    'trusted-initial-content');
  const originalLstat=fs.lstatSync;
  let swapped=false;
  try{
    fs.lstatSync=function(candidate,...args){
      const stat=originalLstat(candidate,...args);
      if(!swapped&&candidate===selected){
        swapped=true;
        fs.renameSync(selected,original);
        fs.renameSync(alternate,selected);
      }
      return stat;
    };
    assert.throws(()=>readLinuxNativeOwnerPrivateFile(selected,uid,128),
      /RC012_NATIVE_WITNESS_PATH_(?:UNSAFE|CHANGED)/,
      'a file checked before replacement must never return replacement bytes');
    assert.equal(swapped,true);
  }finally{
    fs.lstatSync=originalLstat;
    fs.rmSync(root,{recursive:true,force:true});
  }
});

test('owner Witness rejects a redirected ancestor before opening an owner key',
 {skip:process.platform!=='linux'},()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-broker-ancestor-'));
  try{
    const ordinary=path.join(root,'ordinary'),alias=path.join(root,'alias');
    const pair=path.join(ordinary,'pair'),socket=path.join(ordinary,'socket');
    fs.mkdirSync(pair,{recursive:true,mode:0o700});
    fs.mkdirSync(socket,{mode:0o700});
    fs.symlinkSync(ordinary,alias,'dir');
    const key=path.join(pair,'signing.pem');
    fs.writeFileSync(key,'synthetic-key-not-for-production',{mode:0o600});
    const broker=path.join(path.resolve(import.meta.dirname,'..'),
      'tools','linux-native-tunnel-observer-broker.mjs');
    const run=spawnSync(process.execPath,[broker,'test-pair',path.join(alias,'pair'),
      path.join(socket,'proof.sock'),key],{
      encoding:'utf8',timeout:15000,
      env:{...process.env,RC012_NATIVE_BROKER_SCOPE:'READ_ONLY_OWNER_WITNESS'}
    });
    assert.equal(run.status,2,run.stderr);
    assert.match(run.stderr,/RC012_NATIVE_BROKER_OWNER_DIRECTORY_INVALID/);
    assert.equal(fs.existsSync(path.join(socket,'proof.sock')),false);
  }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('only BUSY or TIMEOUT may be retried; pin and identity denial remain final',()=>{
 for(const c of ['RC012_NATIVE_WITNESS_BUSY','RC012_NATIVE_WITNESS_TIMEOUT',
  'RC012_BROKER_NATIVE_PROOF_INVALID'])
   assert.equal(isTransientNativeWitnessFailure(new Error(c)),true);
 for(const c of ['RC012_NATIVE_WITNESS_DENIED','RC012_NATIVE_WITNESS_PIN_CHANGED',
   'RC012_NATIVE_WITNESS_OWNER_CHANGED','RC012_NATIVE_WITNESS_TUNNEL_INSTANCE_CHANGED',
   'RC012_NATIVE_WITNESS_RESPONSE_INVALID','ECONNRESET'])
   assert.equal(isTransientNativeWitnessFailure(new Error(c)),false);
 assert.equal(isTransientNativeWitnessFailure({get code(){throw Error('secret')}}),false);
});

test('native signer accepts any enrolled profile using ONLY explicit canonical owner witness paths',
 {skip:process.platform!=='linux'},()=>{
  const a=resolveLinuxNativeOwnerWitnessPaths(good());
  assert.equal(a.socketPath,'/run/user/'+uid+'/private-attestor/proof.sock');
  assert.equal(a.publicKeyPath,publicKeyPath);
  assert.equal(Object.isFrozen(a),true);
  const b=resolveLinuxNativeOwnerWitnessPaths({
    ...good(),profile:'other-account',
    socketPath:'/run/user/'+uid+'/new-broker/proof.sock',
    publicKeyPath:publicKeyPath.replace('sample-pair','other-account')
  });
  assert.equal(b.socketPath,'/run/user/'+uid+'/new-broker/proof.sock');
});
test('native signer denies missing, cross-user, alias, or cross-profile Witness paths',
 {skip:process.platform!=='linux'},()=>{
  const cases=[
    {...good(),socketPath:undefined},
    {...good(),publicKeyPath:undefined},
    {...good(),socketPath:'/run/user/'+(uid+1)+'/private-attestor/proof.sock'},
    {...good(),socketPath:'/tmp/private-attestor/proof.sock'},
    {...good(),socketPath:'/run/user/'+uid+'/private-attestor/../proof.sock'},
    {...good(),socketPath:'/run/user/'+uid+'/private-attestor/nested/proof.sock'},
    {...good(),socketPath:'/run/user/'+uid+'/private-attestor/other.sock'},
    {...good(),socketPath:'/run/user/'+uid+'/private-attestor\n/proof.sock'},
    {...good(),publicKeyPath:'/tmp/untrusted.pem'},
    {...good(),publicKeyPath:publicKeyPath.replace('sample-pair','other-account')},
    {...good(),profile:'../other'},
    {...good(),profile:'..'}
  ];
  for(const entry of cases)
    assert.throws(()=>resolveLinuxNativeOwnerWitnessPaths(entry));
});


// A read-only, owner-private synthetic Witness: no native J01, production
// credential, installed Core or Worker enrollment is involved.
test('pinned native Witness serializes independent fresh challenges and fails closed',
 {skip:process.platform!=='linux'},async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'w-'));
  const hostId='qa-host',profileId='qa-profile';
  const ownerSidHash='b'.repeat(64),tunnelIdHash='c'.repeat(64);
  const leafSha='d'.repeat(64),executableSha='e'.repeat(64);
  const pair=generateKeyPairSync('ed25519');
  const privateKeyPem=pair.privateKey.export({format:'pem',type:'pkcs8'});
  const publicKeyPath=path.join(root,'public.pem');
  const pinFile=path.join(root,'pin.json');
  const socketPath=path.join(root,'proof.sock');
  assert.ok(Buffer.byteLength(socketPath)<=107,
    'Linux AF_UNIX test socket path exceeds the pathname capacity');
  fs.writeFileSync(publicKeyPath,
    pair.publicKey.export({format:'pem',type:'spki'}),{mode:0o600});
  fs.writeFileSync(pinFile,'{"test":"fixed-owner-pin"}',{mode:0o600});
  const pinSha256=createHash('sha256').update(fs.readFileSync(pinFile))
    .digest('hex');
  let busy=false,denied=false,collisions=0,successes=0,
    oneTimeBusy=false,oneTimeExpired=false,oneTimeBadSignature=false,nonces=[];
  const server=http.createServer(async(req,res)=>{
    if(req.method!=='POST'||req.url!=='/attest'){
      res.writeHead(403);res.end();return;
    }
    if(busy){
      collisions++;res.writeHead(429);res.end();return;
    }
    busy=true;
    try{
      let data='';
      for await(const chunk of req)data+=chunk.toString('utf8');
      const {nonce,profile}=JSON.parse(data);
      nonces.push(nonce);
      if(oneTimeBusy){
        oneTimeBusy=false;
        res.writeHead(429);res.end();return;
      }
      await new Promise(resolve=>setTimeout(resolve,25));
      if(denied||profile!==profileId){
        res.writeHead(403);res.end();return;
      }
      const now=Date.now();
      const claims=createLinuxNativeTunnelClaims({
        nonce,hostId,profileId,ownerSidHash,tunnelIdHash,
        clientLeafDerSha256:leafSha,executableSha256:executableSha,
        pinSha256,pid:2345,lastPollAtMs:now-100,now
      });
      let proof=signLinuxNativeTunnelProof({claims,privateKeyPem,now});
      if(oneTimeExpired){
        oneTimeExpired=false;
        const stale={...claims,observedAtMs:now-7000,
          expiresAtMs:now-3000,lastPollAtMs:now-7200};
        proof={claims:stale,
          signature:sign(null,Buffer.from(JSON.stringify(stale)),
            pair.privateKey).toString('base64')};
      }else if(oneTimeBadSignature){
        oneTimeBadSignature=false;
        proof={...proof,signature:Buffer.alloc(64,99).toString('base64')};
      }
      successes++;
      res.writeHead(200,{'content-type':'application/json'});
      res.end(JSON.stringify(proof));
    }catch{
      res.writeHead(403);res.end();
    }finally{busy=false;}
  });
  t.after(async()=>{
    if(server.listening)await new Promise(resolve=>server.close(resolve));
    fs.rmSync(root,{recursive:true,force:true});
  });
  await new Promise(resolve=>server.listen(socketPath,resolve));
  fs.chmodSync(socketPath,0o600);
  let owner=ownerSidHash;
  const client=await createLinuxSignedBrokerTransport({
    hostId,profileId,expectedOwnerSidHash:ownerSidHash,
    expectedClientLeafDerSha256:leafSha,
    expectedExecutableSha256:executableSha,
    pinFile,socketPath,publicKeyPath,
    resolveOwnerSidHash:async()=>owner
  });
  const current=await Promise.all(
    Array.from({length:3},()=>client.resolveTransportIdentity()));
  assert.equal(current.length,3);
  assert.equal(collisions,0,'native Broker must avoid 429 concurrent denial');
  assert.equal(successes,4,'bootstrap plus three fresh independently signed nonces');
  for(const item of current){
    assert.equal(item.authenticated,true);
    assert.equal(item.tunnelIdHash,tunnelIdHash);
  }
  oneTimeBusy=true;
  assert.equal((await client.resolveTransportIdentity()).authenticated,true);
  assert.notEqual(nonces.at(-1),nonces.at(-2),
    'retry must obtain a new signed challenge');
  oneTimeExpired=true;
  assert.equal((await client.resolveTransportIdentity()).authenticated,true);
  assert.notEqual(nonces.at(-1),nonces.at(-2),
    'fresh signed nonce is mandatory after a stale native proof');
  oneTimeBadSignature=true;
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_BROKER_SIGNATURE_INVALID/,
    'bad signature may never pass or receive a transient retry');
  denied=true;
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_NATIVE_WITNESS_DENIED/);
  denied=false;
  assert.equal((await client.resolveTransportIdentity()).authenticated,true,
    'failed evidence must not poison next fresh witness');
  owner='f'.repeat(64);
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_NATIVE_WITNESS_OWNER_CHANGED/);
  owner=ownerSidHash;
  fs.writeFileSync(pinFile,'{"test":"rotated"}');
  await assert.rejects(client.resolveTransportIdentity(),
    /RC012_NATIVE_WITNESS_PIN_CHANGED/);
});
