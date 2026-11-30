import test from 'node:test';
import assert from 'node:assert/strict';
import {compareReleaseVersions,approvedRelease,expectedArtifact,discoverApprovedUpdate,publicGitHubJson,publicGitHubBackoffStore,
 githubApiRateLimitMs,downloadPublicReleaseAsset,assertUnaliasedDirectoryChain}
 from '../tools/universal-install/managed-updates.mjs';
import fs from 'node:fs';
const base=JSON.parse(fs.readFileSync(new URL('../docs/release-train-0.12.json',import.meta.url)));
const valid=(tag,extra={})=>({
 ...base,status:'RELEASE_APPROVED',
 components:base.components.map(x=>({...x,verified:true})),
 acceptance:Object.fromEntries(Object.keys(base.acceptance).map(k=>[k,true])),
 fleetCoverage:{...base.fleetCoverage,acceptedHostIds:[...base.fleetCoverage.expectedHostIds],mappingVerified:true,bootLoginAndRollbackVerified:true},
 distribution:{...base.distribution,noPublicStableAccepted:false},
 schema:'rc-suite-release-train-v1',train:'0.12',sourceVersion:tag.slice(1),
 releaseTag:tag,isStable:true,publishApproved:true,
 autoupdateApproved:true,installedPromotionApproved:true,
 channel:'stable',...extra
});
const r=tag=>({tag_name:tag,draft:false,prerelease:false,assets:['Windows-x64.exe','Linux-amd64.deb'].map((suffix,i)=>({name:'Remote-Commander-Unified-'+tag.slice(1)+'-'+suffix,state:'uploaded',size:1500,digest:'sha256:'+String(i+1).repeat(64)}))});
test('signed update staging validates ancestor aliases and dot components before mutation',async()=>{
 const os=await import('node:os');
 const path=await import('node:path');
 const base=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-stage-alias-'));
 try{
  const actual=path.join(base,'real');
  fs.mkdirSync(actual);
  const alias=path.join(base,'alias');
  fs.symlinkSync(actual,alias,process.platform==='win32'?'junction':'dir');
  assert.doesNotThrow(()=>assertUnaliasedDirectoryChain(actual));
  for(const invalid of [alias,path.join(alias,'candidate'),alias+'/../candidate']){
   assert.throws(()=>assertUnaliasedDirectoryChain(invalid),/STAGE_UNTRUSTED/);
  }
  assert.equal(fs.existsSync(path.join(base,'candidate')),false);
 }finally{fs.rmSync(base,{recursive:true,force:true});}
});
test('stable semver strictly advances and never downgrades native dev.9',()=>{
 assert.equal(compareReleaseVersions('0.12.0','0.12.0-dev.9'),1);
 assert.equal(compareReleaseVersions('0.12.0-dev.10','0.12.0-dev.9'),1);
 assert.equal(compareReleaseVersions('0.12.0-dev.8','0.12.0-dev.9'),-1);
 assert.equal(compareReleaseVersions('0.13.0','0.12.0'),1);
 assert.equal(compareReleaseVersions('0.12.0','0.12.0'),0);
 assert.throws(()=>compareReleaseVersions('latest','0.12.0'),/VERSION_INVALID/);
});
test('unsigned/prerelease/draft and unapproved train never trigger an auto update',()=>{
 const releases=[r('v0.12.0'),{...r('v0.13.0'),draft:true},
   {...r('v0.14.0'),prerelease:true}];
 for(const unset of ['autoupdateApproved','publishApproved',
   'installedPromotionApproved','isStable']){
   const train=valid('v0.12.0',{[unset]:false});
   assert.equal(approvedRelease({current:'0.12.0-dev.9',releases,
     trainFor:()=>train}),null);
 }
 assert.equal(approvedRelease({current:'0.12.0-dev.9',releases,
   trainFor:()=>valid('v0.12.0',{releaseTag:'v0.12.1'})}),null);
 assert.equal(approvedRelease({current:'0.12.0',releases,
   trainFor:()=>valid('v0.12.0')}),null);
});
test('only a consistent independently approved stable release may advance',()=>{
 let queried=0;
 const selected=approvedRelease({current:'0.12.0-dev.9',
   releases:[r('v0.10.20'),r('v0.12.0')],
   trainFor:(tag,minor)=>{
     queried++;
     assert.equal(tag,'v0.12.0');
     assert.equal(minor,'0.12');
     return valid(tag);
   }});
 assert.equal(selected.tag,'v0.12.0');
 assert.equal(queried,1);
});

test('auto-stage enforces exact signed asset version and OS architecture',()=>{
  const released={tag_name:'v0.12.0',assets:[
    {name:'Remote-Commander-Unified-0.12.0-dev.10-Linux-amd64.deb',
      state:'uploaded',size:1000000,digest:'sha256:'+'a'.repeat(64)},
    {name:'Remote-Commander-Unified-0.12.0-Linux-amd64.deb',
      state:'uploaded',size:1000000,digest:'sha256:'+'b'.repeat(64)},
    {name:'Remote-Commander-Unified-0.11.0-Windows-x64.exe',
      state:'uploaded',size:1000000,digest:'sha256:'+'c'.repeat(64)}
  ]};
  assert.equal(expectedArtifact(released,'linux'),null,
    'incomplete or mixed release inventory must not stage on either platform');
  assert.equal(expectedArtifact(released,'win32'),null);
  const complete=r('v0.12.0');
  assert.equal(expectedArtifact(complete,'linux')?.name,
    'Remote-Commander-Unified-0.12.0-Linux-amd64.deb');
  assert.equal(expectedArtifact(complete,'win32')?.name,
    'Remote-Commander-Unified-0.12.0-Windows-x64.exe');
  assert.equal(expectedArtifact(released,'linux','arm64'),null,
    'Unsupported CPU must fail closed');
  assert.equal(expectedArtifact({...released,assets:released.assets.slice(0,1)},'linux'),null,
    'A dev build must not count as a stable asset');
  assert.equal(expectedArtifact({...released,assets:[
    {...released.assets[1],state:'new'}
  ]},'linux'),null);
  assert.equal(expectedArtifact({...released,assets:[
    released.assets[1],released.assets[1]
  ]},'linux'),null,'duplicate assets must fail closed');
});

test('public GitHub discovery uses immutable source digest with no gh account',async()=>{
 const head='f'.repeat(40),calls=[];
 const result=await discoverApprovedUpdate({
   readInstalled:()=> '0.12.0-dev.9',
   api:async endpoint=>{
     calls.push(endpoint);
     if(endpoint==='releases?per_page=30')return [r('v0.12.0')];
     if(endpoint==='commits/v0.12.0')return {sha:head};
     if(endpoint==='contents/docs/release-train-0.12.json?ref='+head)
       return {type:'file',encoding:'base64',
         content:Buffer.from(JSON.stringify(valid('v0.12.0'))).toString('base64')};
     throw Error('Unexpected lookup '+endpoint);
   }
 });
 assert.equal(result.selected.sourceHead,head);
 assert.deepEqual(calls,['releases?per_page=30','commits/v0.12.0',
   'contents/docs/release-train-0.12.json?ref='+head]);
 assert.equal(result.selected.tag,'v0.12.0');
});
test('public updater never queries train from mutable tag or unsupported API',async()=>{
 const head='e'.repeat(40),seen=[];
 const discovered=await discoverApprovedUpdate({
   readInstalled:()=> '0.12.0-dev.9',
   api:async endpoint=>{
     seen.push(endpoint);
     if(endpoint==='releases?per_page=30')return [r('v0.12.0')];
     if(endpoint==='commits/v0.12.0')return {sha:head};
     if(endpoint==='contents/docs/release-train-0.12.json?ref='+head)return null;
     throw Error('Unexpected');
   }
 });
 assert.equal(discovered.selected,null);
 assert.equal(seen.length,3);
 await assert.rejects(()=>publicGitHubJson('https://attacker.invalid/path'),
   /PUBLIC_API_ROUTE_DENIED/);
 await assert.rejects(()=>publicGitHubJson('releases?per_page=30',{
   fetcher:async()=>({status:401})}),/PUBLIC_API_REJECTED/);
});

test('a host without native installation needs an explicit first-install manifest',async()=>{
 const selected=await discoverApprovedUpdate({
   readInstalled:()=>null,
   api:async()=>{throw Error('Should not make promotion request for absent native');}
 });
 assert.deepEqual(selected,{current:null,selected:null,needsFirstInstall:true});
});

test('stable asset downloader pins exact host, size, digest and cleans partial failures',async()=>{
 const fs=await import('node:fs');
 const os=await import('node:os');
 const path=await import('node:path');
 const crypto=await import('node:crypto');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-public-asset-'));
 const name='Remote-Commander-Unified-0.12.0-Linux-amd64.deb';
 const dest=path.join(dir,name);
 const bytes=Buffer.alloc(1500,42);
 const digest=crypto.createHash('sha256').update(bytes).digest('hex');
 const response={
   status:200,url:'https://release-assets.githubusercontent.com/attested-file',
   body:(async function*(){yield bytes.subarray(0,800);yield bytes.subarray(800)})()
 };
 try{
   await downloadPublicReleaseAsset({tag:'v0.12.0',name,
     destination:dest,expectedSha256:digest,expectedBytes:1500,
     fetcher:async url=>{
       assert.equal(url,'https://github.com/TandemVector-Labs/ChatGPTRemoteCommander-v012/releases/download/v0.12.0/'+name);
       return response;
     }});
   assert.equal(fs.readFileSync(dest).length,1500);
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.0',name,
     destination:path.join(dir,'bad',name),expectedSha256:digest,
     expectedBytes:1500,fetcher:async()=>({
       status:200,url:'https://example.invalid/file',
       body:(async function*(){yield bytes})()
     })}),/REDIRECT_DENIED/);
   const falseDest=path.join(dir,'false',name);
   fs.mkdirSync(path.dirname(falseDest),{mode:0o700});
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.0',name,
     destination:falseDest,expectedSha256:'0'.repeat(64),
     expectedBytes:1500,fetcher:async()=>({
       status:200,url:'https://github.com/TandemVector-Labs/ChatGPTRemoteCommander-v012/releases/download/v0.12.0/'+name,
       body:(async function*(){yield bytes})()
     })}),/HASH_MISMATCH/);
   assert.equal(fs.existsSync(falseDest),false);
   assert.deepEqual(fs.readdirSync(path.dirname(falseDest)),[]);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('0.12 updater does not discover or select a future train or a noncanonical tag',async()=>{
 const releases=[r('v0.13.0'),r('v1.0.0'),r('v0.12.01'),r('v0.12.1')];
 const selected=approvedRelease({current:'0.12.0',releases,trainFor:(tag)=>{
   assert.equal(tag,'v0.12.1');
   return valid(tag);
 }});
 assert.equal(selected.tag,'v0.12.1');
 const result=await discoverApprovedUpdate({readInstalled:()=> '0.12.0',api:async route=>{
   assert.equal(route,'releases?per_page=30');
   return releases.slice(0,3);
 }});
 assert.equal(result.selected,null);
});


test('asset download persists every byte under short writes and rejects zero progress',async t=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os');
 const path=await import('node:path');
 const crypto=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-short-write-'));
 const name='Remote-Commander-Unified-0.12.0-Linux-amd64.deb';
 const dest=path.join(root,name),partialPrefix=dest+'.partial-';
 let partial=null;
 const bytes=Buffer.alloc(1537,42);
 const digest=crypto.createHash('sha256').update(bytes).digest('hex');
 const original=fs.writeSync,open=fs.openSync;
 let targetFd,zero=false,calls=0;
 const mockOpen=t.mock.method(fs,'openSync',function(file,...args){
   const fd=open.call(fs,file,...args);
   if(typeof file==='string'&&file.startsWith(partialPrefix)){
     partial=file;targetFd=fd;
   }
   return fd;
 });
 const mockWrite=t.mock.method(fs,'writeSync',function(fd,buffer,...args){
   if(fd!==targetFd||!Buffer.isBuffer(buffer))return original.call(fs,fd,buffer,...args);
   calls++;
   if(zero)return 0;
   const offset=typeof args[0]==='number'?args[0]:0;
   const length=typeof args[1]==='number'?args[1]:buffer.length-offset;
   return original.call(fs,fd,buffer,offset,Math.min(length,37),null);
 });
 const download=()=>downloadPublicReleaseAsset({tag:'v0.12.0',name,
   destination:dest,expectedSha256:digest,expectedBytes:bytes.length,
   fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
     body:(async function*(){yield bytes.subarray(0,800);yield bytes.subarray(800)})()})});
 try{
   await download();
   assert.deepEqual(fs.readFileSync(dest),bytes);
   assert.ok(calls>2);
   assert.equal(typeof partial,'string');
   assert.equal(fs.existsSync(partial),false);
   fs.unlinkSync(dest);
   zero=true;
   await assert.rejects(download(),/ASSET_WRITE_INCOMPLETE/);
   assert.deepEqual(fs.readdirSync(root),[]);
 }finally{
   mockWrite.mock.restore();mockOpen.mock.restore();
   fs.rmSync(root,{recursive:true,force:true});
 }
});


test('anonymous primary 403 uses reset header and persists fail-closed backoff across process attempts',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-api-quota-'));
 const api='releases?per_page=30';
 const now=2000000000000,until=now+120000;
 const quota=publicGitHubBackoffStore({file:path.join(root,'quota.json')});
 let fetches=0;
 try{
   const denied=async()=>{fetches++;return {status:403,headers:new Headers({
     'x-ratelimit-remaining':'0','x-ratelimit-reset':String(until/1000)
   })};};
   await assert.rejects(publicGitHubJson(api,{fetcher:denied,quota,now:()=>now}),
     error=>error.code==='RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED'
       &&error.retryAt===new Date(until).toISOString());
   assert.equal(fetches,1);
   assert.equal(quota.read(now+1000),until);
   await assert.rejects(publicGitHubJson(api,{fetcher:denied,
     quota:publicGitHubBackoffStore({file:path.join(root,'quota.json')}),
     now:()=>now+1000}),/RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED/);
   assert.equal(fetches,1,'backoff cannot trigger a second network request');
   assert.deepEqual(await publicGitHubJson(api,{quota,now:()=>until+1,
     fetcher:async()=>{fetches++;return {status:200,text:async()=>JSON.stringify([])};}}),[]);
   assert.equal(fetches,2,'resume after explicit reset');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('anonymous secondary limit enforces bounded Retry-After and 403 without quota headers stays denied',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-api-quota-'));
 const quota=publicGitHubBackoffStore({file:path.join(root,'quota.json')});
 const now=2000000000000;
 try{
   assert.equal(githubApiRateLimitMs({status:429,headers:new Headers({'retry-after':'120'})},{now}),120000);
   assert.equal(githubApiRateLimitMs({status:429,headers:new Headers()},{now}),60000);
   assert.equal(githubApiRateLimitMs({status:403,headers:new Headers()},{now}),null);
   assert.equal(githubApiRateLimitMs({status:401,headers:new Headers({'retry-after':'30'})},{now}),null);
   await assert.rejects(publicGitHubJson('releases?per_page=30',{
     quota,now:()=>now,fetcher:async()=>({status:429,headers:new Headers({'retry-after':'180'})})
   }),/PUBLIC_API_RATE_LIMITED/);
   assert.equal(quota.read(now+500),now+180000);
   let called=false;
   await assert.rejects(publicGitHubJson('releases?per_page=30',{
     quota,now:()=>now+1000,fetcher:async()=>{called=true;throw Error('unexpected');}
   }),/PUBLIC_API_RATE_LIMITED/);
   assert.equal(called,false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('quota store is a private regular file; a symlink cannot control staged release discovery',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-api-unsafe-'));
 const original=path.join(root,'real.json'),link=path.join(root,'quota.json');
 fs.writeFileSync(original,'{"schema":1,"until":2000000400000}');
 fs.symlinkSync(original,link);
 const quota=publicGitHubBackoffStore({file:link}),now=2000000000000;
 try{
   let queried=false;
   await assert.rejects(publicGitHubJson('releases?per_page=30',{
     quota,now:()=>now,fetcher:async()=>{queried=true;return {status:200,text:async()=>JSON.stringify([])};}
   }),/PUBLIC_API_BACKOFF_STATE_UNTRUSTED/);
   assert.equal(queried,false);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});


test('quota exhaustion never becomes NO_APPROVED_NEW_RELEASE or a signed promotion',async()=>{
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-rate-train-'));
 const quota=publicGitHubBackoffStore({file:path.join(root,'quota.json')});
 const now=2000000000000;
 let calls=0;
 try{
   await assert.rejects(discoverApprovedUpdate({
     readInstalled:()=> '0.12.0-dev.50',
     api:async endpoint=>publicGitHubJson(endpoint,{
       quota,now:()=>now,
       fetcher:async()=>{calls++;return {status:403,headers:new Headers({
         'x-ratelimit-remaining':'0','x-ratelimit-reset':String((now+3600000)/1000)
       })};}
     })
   }),/RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED/);
   assert.equal(calls,1,'the updater cannot stage a candidate under API quota exhaustion');
   await assert.rejects(discoverApprovedUpdate({
     readInstalled:()=> '0.12.0-dev.50',
     api:async endpoint=>publicGitHubJson(endpoint,{
       quota,now:()=>now+1000,fetcher:async()=>{calls++;throw Error('blocked');}
     })
   }),/RC012_AUTO_UPDATE_PUBLIC_API_RATE_LIMITED/);
   assert.equal(calls,1,'persistent quota stops all further discovery calls');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test('stable updater uses atomic no-clobber publication when destination appears after digest',async t=>{
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const {createHash}=await import('node:crypto');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-atomic-asset-'));
 const name='Remote-Commander-Unified-0.12.0-Linux-amd64.deb';
 const dest=path.join(root,name);
 const bytes=Buffer.alloc(1536,23), intruder=Buffer.from('already-published');
 const digest=createHash('sha256').update(bytes).digest('hex');
 const link=fs.linkSync;
 let raced=false;
 const mock=t.mock.method(fs,'linkSync',function(source,target){
   if(target===dest){raced=true;fs.writeFileSync(dest,intruder,{flag:'wx',mode:0o600});}
   return link.call(fs,source,target);
 });
 try{
   await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.0',name,
     destination:dest,expectedSha256:digest,expectedBytes:bytes.length,
     fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
       body:(async function*(){yield bytes;})()})
   }),/ASSET_DESTINATION_EXISTS/);
   assert.equal(raced,true);
   assert.deepEqual(fs.readFileSync(dest),intruder);
   assert.deepEqual(fs.readdirSync(root),[name]);
 }finally{mock.mock.restore();fs.rmSync(root,{recursive:true,force:true});}
});

test('stable updater refuses a group-readable download staging directory before writes',async t=>{
 if(process.platform==='win32')return t.skip('POSIX mode check');
 const fs=(await import('node:fs')).default;
 const os=await import('node:os'),path=await import('node:path');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-unsafe-asset-'));
 const name='Remote-Commander-Unified-0.12.0-Linux-amd64.deb';
 fs.chmodSync(root,0o750);
 try{
  await assert.rejects(downloadPublicReleaseAsset({tag:'v0.12.0',name,
    destination:path.join(root,name),expectedSha256:'0'.repeat(64),expectedBytes:1500,
    fetcher:async()=>({status:200,url:'https://release-assets.githubusercontent.com/fixture',
      body:(async function*(){yield Buffer.alloc(1500);})()})
  }),/STAGE_UNTRUSTED/);
  assert.deepEqual(fs.readdirSync(root),[]);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
