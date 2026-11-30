import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {verifiedAttestationSubject,verifySignedNativeRelease,
  verifyPublicSignedNativeRelease,publicNativeAttestationBundles,
  officialNativeVerifierBinary,assertTrustedGhVerifierExecutable,
  assertSafeGhAttestationVersion,publicAttestationHttpsAgent}
  from '../tools/universal-install/signed-native-provenance.mjs';
import {windowsGuiApprovalScript}
  from '../tools/universal-install/native-cli.mjs';

const candidateSha='b'.repeat(64),head='a'.repeat(40);
const sourceRef='refs/heads/review';
const workflowSan='https://github.com/TandemVector-Labs/ChatGPTRemoteCommander-v012/.github/workflows/unified-installer-pilot.yml@'+sourceRef;
const ghOk={status:0,stdout:'gh version 2.103.2 (2026-10-23)\n'};
function verifiedJson(name,sha=candidateSha){
  return JSON.stringify([{
    verificationResult:{
      statement:{predicateType:'https://slsa.dev/provenance/v1',
        subject:[{name,digest:{sha256:sha}}]},
      signature:{certificate:{
        sourceRepositoryIdentifier:'1477266283',
        sourceRepositoryOwnerIdentifier:'334108004',
        sourceRepositoryURI:'https://github.com/TandemVector-Labs/ChatGPTRemoteCommander-v012',
        sourceRepositoryDigest:head,runnerEnvironment:'github-hosted',
        issuer:'https://token.actions.githubusercontent.com',
        sourceRepositoryRef:sourceRef,githubWorkflowRef:sourceRef,
        githubWorkflowRepository:'TandemVector-Labs/ChatGPTRemoteCommander-v012',
        githubWorkflowSHA:head,buildSignerDigest:head,
        buildSignerURI:workflowSan,buildConfigURI:workflowSan,
        subjectAlternativeName:workflowSan
      }},
      verifiedIdentity:{subjectAlternativeName:{regexp:'verified-by-cli'}}
    }
  }]);
}
test('Windows package-owner approval is a fully visible bounded Form with No default',()=>{
  const plan={installedVersion:'0.12.0-dev.9',
    candidate:{version:'0.12.0-dev.10'},
    transactionId:"user-manifest-'$($evil)-"+'c'.repeat(64)};
  const script=windowsGuiApprovalScript(plan);
  assert.match(script,/System\.Windows\.Forms\.Form/);
  assert.match(script,/\$dialog\.TopMost=\$true/);
  assert.match(script,/\$dialog\.ShowInTaskbar=\$true/);
  assert.match(script,/\$dialog\.ShowDialog\(\)/);
  assert.match(script,/\$approve\.DialogResult=\[System\.Windows\.Forms\.DialogResult\]::Yes/);
  assert.match(script,/\$decline\.DialogResult=\[System\.Windows\.Forms\.DialogResult\]::No/);
  assert.match(script,/\$dialog\.AcceptButton=\$decline/);
  assert.match(script,/\$dialog\.CancelButton=\$decline/);
  assert.match(script,/\$timer\.Interval=85000/);
  assert.match(script,/\$timer\.Stop\(\);\$timer\.Dispose\(\);\$dialog\.Dispose\(\)/);
  assert.doesNotMatch(script,/System\.Windows\.Forms\.MessageBox/);
  assert.doesNotMatch(script,/\$dialog\.Opacity=0|ShowInTaskbar=\$false/);
  assert.match(script,/UserInteractive/);
  assert.match(script,/SessionId -le 0/);
  assert.ok(script.includes('\n'));
  assert.doesNotMatch(script,/\$\(\$evil\)/,
    'an untrusted transaction string cannot become a PowerShell expression');
  const encoded=script.match(/FromBase64String\('([^']+)'\)/)?.[1];
  assert.ok(encoded);
  assert.match(Buffer.from(encoded,'base64').toString('utf8'),/user-manifest-'\$\(\$evil\)/);
  const nativeSource=fs.readFileSync(new URL('../tools/universal-install/native-cli.mjs',import.meta.url),'utf8');
  assert.match(nativeSource,/'-NonInteractive',\s*'-Sta','-EncodedCommand'/);
});
test('signed candidate uses official pinned repo/source/signer and refuses bad results',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-signed-owner-'));
  const candidate=path.join(dir,'Remote-Commander-Unified-0.12.0-dev.10-Linux-amd64.deb');
  const manifest=path.join(dir,'provenance.json');
  try{
    const bytes=Buffer.alloc(4096,97);
    const digest=createHash('sha256').update(bytes).digest('hex');
    fs.writeFileSync(candidate,bytes,{flag:'wx'});
    fs.writeFileSync(manifest,JSON.stringify({schema:1,sourceHead:head,platform:'linux',
      candidate:{sha256:digest,bytes:4096},
      rollback:{sha256:'c'.repeat(64),bytes:4096}}),{flag:'wx'});
    let args;
    const run=(_cmd,a)=>{if(a[0]==='--version')return ghOk;
      args=a;return {status:0,
      stdout:verifiedJson(path.basename(candidate),digest)};};
    const approved=verifySignedNativeRelease({
      manifestPath:manifest,candidatePath:candidate,
      expectedCommit:head,platform:'linux'
    },{run});
    assert.equal(approved.signedCandidateVerified,true);
    assert.equal(approved.rollbackSignatureVerified,false,
      'never claim an unsigned baseline is signed');
    assert.match(approved.manifestSha256,/^[a-f0-9]{64}$/);
    assert.deepEqual(args.slice(0,3),['attestation','verify',candidate]);
    assert.ok(args.includes('--source-digest')&&args.includes(head));
    assert.ok(args.includes('--signer-workflow'));
    assert.ok(args.includes('--deny-self-hosted-runners'));
    assert.throws(()=>verifySignedNativeRelease({
      manifestPath:manifest,candidatePath:candidate,expectedCommit:head,platform:'linux'
    },{run:(_exe,args)=>args[0]==='--version'?ghOk:{status:1,stdout:''}}),/UNIVERSAL_NATIVE_SIGSTORE_VERIFICATION_FAILED/);
    assert.throws(()=>verifySignedNativeRelease({
      manifestPath:manifest,candidatePath:candidate,expectedCommit:head,platform:'linux'
    },{run:(_exe,args)=>args[0]==='--version'?ghOk:{status:0,stdout:verifiedJson('other.exe',digest)}}),
    /UNIVERSAL_NATIVE_SIGSTORE_SUBJECT_MISMATCH/);
    assert.throws(()=>verifiedAttestationSubject('{}',{
      name:path.basename(candidate),sha256:candidateSha
    }),/UNIVERSAL_NATIVE_SIGSTORE_RESULT_INVALID/);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('offline Sigstore rejects a renamed/re-owned repository even if subject matches',()=>{
 const name='Remote-Commander-Unified-0.12.0-dev.10-Linux-amd64.deb';
 const v=JSON.parse(verifiedJson(name));
 v[0].verificationResult.signature.certificate.sourceRepositoryIdentifier='999999';
 assert.throws(()=>verifiedAttestationSubject(JSON.stringify(v),
   {name,sha256:candidateSha,expectedCommit:head}),/SIGSTORE_SUBJECT_MISMATCH/);
 const w=JSON.parse(verifiedJson(name));
 w[0].verificationResult.signature.certificate.sourceRepositoryDigest='f'.repeat(40);
 assert.throws(()=>verifiedAttestationSubject(JSON.stringify(w),
   {name,sha256:candidateSha,expectedCommit:head}),/SIGSTORE_SUBJECT_MISMATCH/);
});
test('public attestation uses independent agents and never changes the thread CA list',()=>{
  const current=['bundled-one','extra-owner-ca'];
  const system=['os-trusted-root','extra-owner-ca'];
  const tlsApi={
    getCACertificates(type){
      if(type==='default')return [...current];
      if(type==='system')return [...system];
      throw Error('Unexpected source');
    },
    setDefaultCACertificates(){assert.fail('default TLS trust was modified');}
  };
  const a=publicAttestationHttpsAgent({tlsApi,proxyEnv:{}});
  const b=publicAttestationHttpsAgent({tlsApi,proxyEnv:{}});
  try{
    assert.notEqual(a,b);
    assert.deepEqual(a.options.ca,[...current,system[0]]);
    assert.deepEqual(b.options.ca,[...current,system[0]]);
    assert.notEqual(a.options.ca,b.options.ca);
    assert.equal(a.options.keepAlive,false);
    assert.equal(a.options.rejectUnauthorized,true);
  }finally{a.destroy();b.destroy();}
  assert.equal(publicAttestationHttpsAgent({tlsApi:{}}),null);
  assert.equal(publicAttestationHttpsAgent({
    tlsApi:{getCACertificates:()=>[]}
  }),null);
});

test('public attestation retrieval fails closed on missing or invalid bundles',async()=>{
  const d='f'.repeat(64);
  await assert.rejects(publicNativeAttestationBundles(d,{fetcher:async()=>({
    status:401,text:async()=>''})}),/PUBLIC_ATTESTATION_UNAVAILABLE/);
  await assert.rejects(publicNativeAttestationBundles(d,{fetcher:async()=>({
    status:200,text:async()=>JSON.stringify({attestations:[]})})}),
    /PUBLIC_ATTESTATION_UNTRUSTED/);
  await assert.rejects(publicNativeAttestationBundles('wrong',{fetcher:async()=>({
    status:200,text:async()=>''})}),/PUBLIC_ATTESTATION_DIGEST_INVALID/);
});
test('public offline bundle verifier demands official gh success and pinned subject',async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-public-sigstore-test-'));
 const artifact=path.join(dir,'Remote-Commander-Unified-0.12.0-dev.10-Linux-amd64.deb');
 const manifest=path.join(dir,'receipt.json');
 try{
  const bytes=Buffer.alloc(4096,80);
  fs.writeFileSync(artifact,bytes,{flag:'wx'});
  const sha=(await import('node:crypto')).createHash('sha256').update(bytes).digest('hex');
  fs.writeFileSync(manifest,JSON.stringify({schema:1,sourceHead:head,
    platform:'linux',candidate:{sha256:sha,bytes:4096}}),{flag:'wx'});
  let url,verifiedBundlePath;
  const fetcher=async u=>{
   url=u;return {status:200,text:async()=>JSON.stringify({attestations:[
     {bundle:{mediaType:'application/vnd.dev.sigstore.bundle.v0.3+json',
       verificationMaterial:{},dsseEnvelope:{}}}]})};
  };
  const fakeVerifier=(_exe,args)=>{
   if(args[0]==='--version'){
     assert.deepEqual(args,['--version'],'gh version gate must never receive a Sigstore bundle');
     return ghOk;
   }
   assert.deepEqual(args.slice(0,2),['attestation','verify']);
   const i=args.indexOf('--bundle');
   assert.ok(i>0);
   verifiedBundlePath=args[i+1];
   assert.match(fs.readFileSync(verifiedBundlePath,'utf8'),/dsseEnvelope/);
   assert.ok(args.includes('--deny-self-hosted-runners'));
   assert.ok(args.includes('--source-digest')&&args.includes(head));
   return {status:0,stdout:verifiedJson(path.basename(artifact),sha)};
  };
  const result=await verifyPublicSignedNativeRelease({
   manifestPath:manifest,candidatePath:artifact,
   expectedCommit:head,platform:'linux'
  },{fetcher,run:fakeVerifier});
  assert.equal(result.signedCandidateVerified,true);
  assert.ok(url.endsWith('sha256:'+sha));
  assert.equal(fs.existsSync(verifiedBundlePath),false,'temp bundle must be removed');
  await assert.rejects(verifyPublicSignedNativeRelease({
   manifestPath:manifest,candidatePath:artifact,
   expectedCommit:head,platform:'linux'
  },{fetcher,run:(_exe,args)=>args[0]==='--version'?ghOk:{status:1,stdout:''}}),/SIGSTORE_VERIFICATION_FAILED/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('gh verifier is patched before --signer-workflow can authorize a candidate',()=>{
  const fakeVersion=stdout=>({run:()=>({status:0,stdout})});
  assert.equal(assertSafeGhAttestationVersion('gh',
    fakeVersion('gh version 2.102.0 (patched)\n')),'2.102.0');
  assert.equal(assertSafeGhAttestationVersion('gh',
    fakeVersion('gh version 2.103.2 (patched)\n')),'2.103.2');
  for(const bad of ['gh version 2.101.0 (affected)\n',
    'gh version 2.51.0 (affected)\n','gh version 1.99.0\n']){
    assert.throws(()=>assertSafeGhAttestationVersion('gh',fakeVersion(bad)),
      /UNIVERSAL_NATIVE_GH_VERSION_UNSAFE/);
  }
  for(const bad of ['gh version 2.102.0-rc.1\n','not gh\n','gh version 2.102.0garbage\n']){
    assert.throws(()=>assertSafeGhAttestationVersion('gh',fakeVersion(bad)),
      /UNIVERSAL_NATIVE_GH_VERSION_UNVERIFIED/);
  }
  assert.throws(()=>assertSafeGhAttestationVersion('gh',{
    run:()=>({status:1,stdout:'gh version 2.103.2\n'})
  }),/UNIVERSAL_NATIVE_GH_VERSION_UNVERIFIED/);
});
test('offline parsed certificate rejects a same-repository workflow prefix collision',()=>{
  const name='Remote-Commander-Unified-0.12.0-dev.10-Linux-amd64.deb';
  const result=JSON.parse(verifiedJson(name));
  const cert=result[0].verificationResult.signature.certificate;
  cert.subjectAlternativeName=workflowSan.replace('.yml@','.yml-OTHER@');
  assert.throws(()=>verifiedAttestationSubject(JSON.stringify(result),{
    name,sha256:candidateSha,expectedCommit:head
  }),/UNIVERSAL_NATIVE_SIGSTORE_SUBJECT_MISMATCH/);
  cert.subjectAlternativeName=workflowSan.replace('@refs/heads/review','@');
  assert.throws(()=>verifiedAttestationSubject(JSON.stringify(result),{
    name,sha256:candidateSha,expectedCommit:head
  }),/UNIVERSAL_NATIVE_SIGSTORE_SUBJECT_MISMATCH/);
  cert.subjectAlternativeName=workflowSan;
  for(const field of ['githubWorkflowRef','githubWorkflowSHA','buildSignerDigest',
    'buildConfigURI','buildSignerURI']){
    const original=cert[field];
    cert[field]='unmatched';
    assert.throws(()=>verifiedAttestationSubject(JSON.stringify(result),{
      name,sha256:candidateSha,expectedCommit:head
    }),/UNIVERSAL_NATIVE_SIGSTORE_SUBJECT_MISMATCH/);
    cert[field]=original;
  }
});
test('real sigstore-go parsed URI SAN shape honors exact signer workflow boundary',()=>{
 const name='Remote-Commander-Unified-0.12.0-dev.10-Linux-amd64.deb';
 const result=JSON.parse(verifiedJson(name));
 const cert=result[0].verificationResult.signature.certificate;
 cert.subjectAlternativeName={type:'URI',value:workflowSan};
 assert.equal(verifiedAttestationSubject(JSON.stringify(result),{
   name,sha256:candidateSha,expectedCommit:head
 }),true);
 for(const invalid of [
   {type:'URI',value:workflowSan.replace('.yml@','.yml-OTHER@')},
   {type:'URI',value:workflowSan+'@refs/heads/fake'},
   {type:'URI',value:workflowSan.replace('@refs/','@')},
   {type:'DNS',value:workflowSan},
   {type:'URI',value:null}
 ]){
   cert.subjectAlternativeName=invalid;
   assert.throws(()=>verifiedAttestationSubject(JSON.stringify(result),{
     name,sha256:candidateSha,expectedCommit:head
   }),/UNIVERSAL_NATIVE_SIGSTORE_SUBJECT_MISMATCH/);
 }
});
test('official gh verifier selects only OS-anchored absolute executables, never PATH or a mutable WinGet alias',()=>{
 const home='C:\\Users\\owner';
 const native='C:\\Program Files\\GitHub CLI\\gh.exe';
 const signedWinget=path.win32.join(home,'AppData','Local','Microsoft',
   'WinGet','Packages','GitHub.cli_Microsoft.Winget.Source_8wekyb3d8bbwe',
   'bin','gh.exe');
 const poisonedAlias=path.win32.join(home,'AppData','Local','Microsoft','WinGet','Links','gh.exe');
 const unsafeEnv={LOCALAPPDATA:'C:\\Untrusted',USERPROFILE:'C:\\Untrusted',PATH:'C:\\Untrusted'};
 assert.equal(officialNativeVerifierBinary({
   platform:'win32',home,env:unsafeEnv,exists:f=>f===native
 }),native);
 assert.equal(officialNativeVerifierBinary({
   platform:'win32',home,env:unsafeEnv,exists:f=>f===signedWinget
 }),signedWinget);
 assert.throws(()=>officialNativeVerifierBinary({
   platform:'win32',home,env:unsafeEnv,exists:f=>f===poisonedAlias
 }),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNAVAILABLE/);
 assert.equal(officialNativeVerifierBinary({
   platform:'linux',home:'/home/owner',env:unsafeEnv,exists:f=>f==='/home/owner/.local/bin/gh',
   lstat:()=>({isFile:()=>true,isSymbolicLink:()=>false,nlink:1,size:40000000,mode:0o100755,uid:0}),
   access:()=>{}
 }),'/home/owner/.local/bin/gh');
 assert.throws(()=>officialNativeVerifierBinary({
   platform:'linux',home:'/home/owner',env:unsafeEnv,exists:()=>false
 }),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNAVAILABLE/);
});
test('gh binary is checked before attestation process launch; rejects a substitute or unverifiable signer',()=>{
 const home='C:\\Users\\owner';
 const native='C:\\Program Files\\GitHub CLI\\gh.exe';
 const files=f=>f===native;
 const regular=()=>({isFile:()=>true,isSymbolicLink:()=>false,
   nlink:1,size:40000000,mode:0o100755,uid:0});
 const sigOk=(binary,args,options)=>{
   assert.equal(options.timeout,30000,'cold Windows-hosted module load needs a bounded 30s cap');
   assert.equal(binary,'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
   assert.equal(args[0],'-NoLogo');
   assert.ok(args.includes('-EncodedCommand'));
   const script=Buffer.from(args[args.indexOf('-EncodedCommand')+1],'base64').toString('utf16le');
   assert.match(script,/Get-AuthenticodeSignature/);
   assert.match(script,/Import-Module/);
   assert.match(script,/\$PSHOME/);
   assert.doesNotMatch(script,/PSModulePath/);
   assert.match(script,/GitHub, Inc/);
   assert.doesNotMatch(script,/Invoke-Expression|Start-Process/);
   return {status:0,stdout:'RC012_GH_SIGNER_VALID',stderr:''};
 };
 assert.equal(assertTrustedGhVerifierExecutable(native,{
   platform:'win32',home,exists:files,lstat:regular,run:sigOk
 }),native);
 assert.throws(()=>assertTrustedGhVerifierExecutable(native,{
   platform:'win32',home,exists:files,lstat:regular,
   run:()=>({status:2,stdout:''})
 }),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED/);
 assert.throws(()=>assertTrustedGhVerifierExecutable(native,{
   platform:'win32',home,exists:files,lstat:regular,
   run:()=>({status:null,error:{code:'ETIMEDOUT'},stdout:'',stderr:''})
 }),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED/);
 assert.throws(()=>assertTrustedGhVerifierExecutable(native,{
   platform:'win32',home,exists:files,
   lstat:()=>({...regular(),isSymbolicLink:()=>true}),run:sigOk
 }),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED/);
 assert.throws(()=>assertTrustedGhVerifierExecutable('C:\\Untrusted\\gh.exe',{
   platform:'win32',home,exists:()=>true,lstat:regular,run:sigOk
 }),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED/);
});
test('Linux official gh executable is OS-path anchored and not group/other writable',{
 skip:process.platform!=='linux'
},()=>{
 const binary=officialNativeVerifierBinary();
 assert.ok(path.isAbsolute(binary));
 assert.equal(assertTrustedGhVerifierExecutable(binary),binary);
 const home=process.env.HOME,oldPath=process.env.PATH;
 try{
   process.env.HOME='/tmp/poisoned-gh-path';
   process.env.PATH='/tmp/poisoned-gh-path';
   assert.equal(officialNativeVerifierBinary(),binary);
 }finally{
   if(home===undefined)delete process.env.HOME;
   else process.env.HOME=home;
   if(oldPath===undefined)delete process.env.PATH;
   else process.env.PATH=oldPath;
 }
});
test('Linux verifier selects next canonical regular file when an earlier system path is a symlink',()=>{
 const home='/home/owner',local='/home/owner/.local/bin/gh',system='/usr/local/bin/gh';
 const files=f=>f===system||f===local;
 const regular=()=>({isFile:()=>true,isSymbolicLink:()=>false,
   nlink:1,size:40000000,mode:0o100755,uid:0});
 const st=f=>f===system?{...regular(),isFile:()=>false,isSymbolicLink:()=>true}:regular();
 const options={platform:'linux',home,exists:files,lstat:st,access:()=>{}};
 assert.equal(officialNativeVerifierBinary(options),local);
 assert.equal(assertTrustedGhVerifierExecutable(local,options),local);
});

test('Linux verifier skips a non-executable canonical file and refuses all unavailable candidates',()=>{
 const home='/home/owner',local=home+'/.local/bin/gh',system='/usr/local/bin/gh';
 const regular=()=>({isFile:()=>true,isSymbolicLink:()=>false,
   nlink:1,size:40000000,mode:0o100755,uid:0});
 const opts={platform:'linux',home,exists:f=>f===system||f===local,
   lstat:f=>({...regular(),mode:f===system?0o100644:0o100755}),
   access:(_f,mode)=>assert.equal(mode,fs.constants.X_OK)};
 assert.equal(officialNativeVerifierBinary(opts),local);
 assert.equal(assertTrustedGhVerifierExecutable(local,opts),local);
 assert.throws(()=>assertTrustedGhVerifierExecutable(system,opts),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED/);
 const nonexec={...opts,lstat:()=>({...regular(),mode:0o100644})};
 assert.throws(()=>officialNativeVerifierBinary(nonexec),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNAVAILABLE/);
 const inaccessible={...opts,lstat:regular,access:f=>{if(f===system)throw Object.assign(Error('denied'),{code:'EACCES'});}};
 assert.equal(officialNativeVerifierBinary(inaccessible),local);
 assert.equal(assertTrustedGhVerifierExecutable(local,inaccessible),local);
 assert.throws(()=>officialNativeVerifierBinary({...inaccessible,access:()=>{throw Error('denied');}}),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNAVAILABLE/);
});

test('Linux gh executable rejects writable, symlink or non-owner substitution',()=>{
 const home='/home/owner';
 const executable='/home/owner/.local/bin/gh';
 const regular=()=>({isFile:()=>true,isSymbolicLink:()=>false,
   nlink:1,size:40000000,mode:0o100755,uid:0});
 const opts={platform:'linux',home,exists:f=>f===executable,lstat:regular,access:()=>{}};
 assert.equal(assertTrustedGhVerifierExecutable(executable,opts),executable);
 for(const bad of [
   {isSymbolicLink:()=>true},
   {mode:0o100777},
   {size:12},
   {uid:65534}
 ]){
   assert.throws(()=>assertTrustedGhVerifierExecutable(executable,{
     ...opts,lstat:()=>({...regular(),...bad})
   }),/UNIVERSAL_NATIVE_GH_EXECUTABLE_UNTRUSTED/);
 }
});
test('Windows actual official gh binary has a valid GitHub Authenticode signature',{
 skip:process.platform!=='win32'
},()=>{
 const binary=officialNativeVerifierBinary();
 assert.equal(assertTrustedGhVerifierExecutable(binary),binary);
});

test('native provenance binds exact local bytes to the signed digest',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-bound-digest-'));
  const candidate=path.join(dir,'candidate.deb');
  const manifest=path.join(dir,'provenance.json');
  try{
    const bytes=Buffer.alloc(4096,71);
    const digest=createHash('sha256').update(bytes).digest('hex');
    fs.writeFileSync(candidate,bytes,{flag:'wx'});
    fs.writeFileSync(manifest,JSON.stringify({schema:1,sourceHead:head,
      platform:'linux',candidate:{sha256:digest,bytes:bytes.length}}),{flag:'wx'});
    const input={manifestPath:manifest,candidatePath:candidate,
      expectedCommit:head,platform:'linux'};
    const reply=(_exe,args)=>args[0]==='--version'?ghOk:
      {status:0,stdout:verifiedJson(path.basename(candidate),digest)};
    assert.equal(verifySignedNativeRelease(input,{run:reply}).signedCandidateVerified,true);
    fs.writeFileSync(candidate,Buffer.alloc(bytes.length,72));
    assert.throws(()=>verifySignedNativeRelease(input,{run:reply}),
      /UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_HASH_MISMATCH/);
    fs.writeFileSync(candidate,bytes);
    const replaceDuringVerify=(exe,args)=>{
      if(args[0]==='--version')return ghOk;
      fs.writeFileSync(candidate,Buffer.alloc(bytes.length,73));
      return reply(exe,args);
    };
    assert.throws(()=>verifySignedNativeRelease(input,{run:replaceDuringVerify}),
      /UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED/);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('native provenance refuses candidate drift while retrieving public bundles',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-bound-bundle-'));
  const candidate=path.join(dir,'candidate.deb');
  const manifest=path.join(dir,'provenance.json');
  try{
    const bytes=Buffer.alloc(4096,71);
    const digest=createHash('sha256').update(bytes).digest('hex');
    fs.writeFileSync(candidate,bytes,{flag:'wx'});
    fs.writeFileSync(manifest,JSON.stringify({schema:1,sourceHead:head,
      platform:'linux',candidate:{sha256:digest,bytes:bytes.length}}),{flag:'wx'});
    let called=0;
    const fetcher=async()=>{
      fs.writeFileSync(candidate,Buffer.alloc(bytes.length,74));
      return {status:200,text:async()=>JSON.stringify({attestations:[
        {bundle:{mediaType:'application/vnd.dev.sigstore.bundle.v0.3+json',
          verificationMaterial:{},dsseEnvelope:{}}}]})};
    };
    const run=(_exe,args)=>{
      called++;
      return args[0]==='--version'?ghOk:
        {status:0,stdout:verifiedJson(path.basename(candidate),digest)};
    };
    await assert.rejects(verifyPublicSignedNativeRelease({
      manifestPath:manifest,candidatePath:candidate,
      expectedCommit:head,platform:'linux'
    },{fetcher,run}),/UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED/);
    assert.equal(called,0);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});


test('artifact drift is denied even when file metadata has coarse resolution',async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-coarse-digest-'));
  const candidate=path.join(dir,'candidate.deb');
  const manifest=path.join(dir,'provenance.json');
  try{
    const bytes=Buffer.alloc(4096,71);
    const digest=createHash('sha256').update(bytes).digest('hex');
    fs.writeFileSync(candidate,bytes,{flag:'wx'});
    fs.writeFileSync(manifest,JSON.stringify({schema:1,sourceHead:head,
      platform:'linux',candidate:{sha256:digest,bytes:bytes.length}}),{flag:'wx'});
    const input={manifestPath:manifest,candidatePath:candidate,
      expectedCommit:head,platform:'linux'};
    const originalLstat=fs.lstatSync;
    const originalFstat=fs.fstatSync;
    const initial=originalLstat(candidate,{bigint:true});
    const sameFixture=st=>st.dev===initial.dev&&st.ino===initial.ino;
    // Freeze only timestamps of this disposable fixture. Real bytes and all
    // other identity/size checks remain active.
    const coarse=st=>Object.assign(st,{mtimeNs:initial.mtimeNs,ctimeNs:initial.ctimeNs});
    t.mock.method(fs,'lstatSync',(file,opts)=>{
      const st=originalLstat(file,opts);
      return file===candidate&&opts?.bigint&&sameFixture(st)?coarse(st):st;
    });
    t.mock.method(fs,'fstatSync',(fd,opts)=>{
      const st=originalFstat(fd,opts);
      return opts?.bigint&&sameFixture(st)?coarse(st):st;
    });
    const good=(_exe,args)=>args[0]==='--version'?ghOk:
      {status:0,stdout:verifiedJson(path.basename(candidate),digest)};
    assert.equal(verifySignedNativeRelease(input,{run:good}).signedCandidateVerified,true);
    const changeDuringVerify=(exe,args)=>{
      if(args[0]!=='--version')fs.writeFileSync(candidate,Buffer.alloc(bytes.length,75));
      return good(exe,args);
    };
    assert.throws(()=>verifySignedNativeRelease(input,{run:changeDuringVerify}),
      /UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED/);
    fs.writeFileSync(candidate,bytes);
    let verifierCalls=0;
    const fetcher=async()=>{
      fs.writeFileSync(candidate,Buffer.alloc(bytes.length,76));
      return {status:200,text:async()=>JSON.stringify({attestations:[
        {bundle:{mediaType:'application/vnd.dev.sigstore.bundle.v0.3+json',
          verificationMaterial:{},dsseEnvelope:{}}}]})};
    };
    await assert.rejects(verifyPublicSignedNativeRelease(input,{fetcher,run:(exe,args)=>{
      verifierCalls++;return good(exe,args);
    }}),/UNIVERSAL_NATIVE_SIGSTORE_CANDIDATE_CHANGED/);
    assert.equal(verifierCalls,0);
  }finally{t.mock.restoreAll();fs.rmSync(dir,{recursive:true,force:true});}
});
