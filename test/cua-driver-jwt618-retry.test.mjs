import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const source=path.join(root,'tools/install-cua-driver-windows.ps1');
const script=fs.readFileSync(source,'utf8');
const pwsh=process.platform==='win32'?'pwsh.exe':'pwsh';
const found=spawnSync(pwsh,['-NoLogo','-NoProfile','-Command','$PSVersionTable.PSVersion.Major'],{encoding:'utf8',timeout:3000});
const native={skip:found.error?.code==='ENOENT'};
const harness=String.raw`
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($env:RC_CUA_TEST_SOURCE,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'SOURCE_PARSE_FAILURE'}
$fn=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-CuaPinnedReleaseDownload'},$true))
if($fn.Count -ne 1){throw 'PINNED_DOWNLOADER_MISSING'}
. ([scriptblock]::Create($fn[0].Extent.Text))
$script:tries=0;$script:uris=@()
function Invoke-WebRequest {
 [CmdletBinding()]param([string]$Uri,[string]$OutFile,[int]$TimeoutSec)
 $script:tries++; $script:uris+= $Uri
 if($env:RC_CUA_TEST_MODE -eq 'permanent403') {
   throw [System.Net.Http.HttpRequestException]::new('HTTP 403',$null,[System.Net.HttpStatusCode]403)
 }
 if($env:RC_CUA_TEST_MODE -eq 'permanent618' -or ($env:RC_CUA_TEST_MODE -eq 'one618' -and $script:tries -eq 1)) {
   throw [System.Net.Http.HttpRequestException]::new('jwt:expired',$null,[System.Enum]::ToObject([System.Net.HttpStatusCode],618))
 }
 [IO.File]::WriteAllText($OutFile,'NONPRODUCTION_FIXTURE')
}
$uri='https://github.com/trycua/cua/releases/download/cua-driver-rs-v0.38.0/SHA256SUMS'
$denied=$false
try { Invoke-CuaPinnedReleaseDownload -Uri $uri -OutFile $env:RC_CUA_TEST_DEST } catch { $denied=$true }
$expected=if($env:RC_CUA_TEST_MODE -eq 'permanent403'){1} elseif($env:RC_CUA_TEST_MODE -eq 'permanent618'){3} else {2}
if($script:tries -ne $expected){throw 'RETRY_COUNT_MISMATCH'}
if($script:uris[0] -cne $uri){throw 'PINNED_URL_CHANGED'}
for($i=1;$i -lt $script:uris.Count;$i++){
 if($script:uris[$i] -notmatch '^https://github[.]com/trycua/cua/releases/download/cua-driver-rs-v0[.]38[.]0/SHA256SUMS[?]rc012_asset_retry=[0-9a-f]{32}$') {throw 'RETRY_HOST_OR_PATH_CHANGED'}
 if($script:uris[$i] -ceq $script:uris[$i-1]) {throw 'REUSED_SIGNED_URL'}
}
if($env:RC_CUA_TEST_MODE -eq 'one618'){
 if($denied -or [IO.File]::ReadAllText($env:RC_CUA_TEST_DEST) -cne 'NONPRODUCTION_FIXTURE') {throw 'RECOVERY_FAILED'}
}else{
 if(-not $denied){throw 'INVALID_NETWORK_ERROR_WAS_ACCEPTED'}
 if([IO.File]::Exists($env:RC_CUA_TEST_DEST)){throw 'UNEXPECTED_FILE_WRITTEN'}
}
Write-Output ('CUA_PINNED_RETRY_CONTRACT_PASS mode='+$env:RC_CUA_TEST_MODE)
`;
test('all network recovery remains inside pinned SHA checks and fixed GitHub origin',()=>{
 assert.match(script,/https:\/\/github\.com\/trycua\/cua\/releases\/download\/\$releaseTag/);
 assert.match(script,/Invoke-CuaPinnedReleaseDownload -Uri "\$base\/SHA256SUMS" -OutFile \$sums/);
 assert.match(script,/Invoke-CuaPinnedReleaseDownload -Uri "\$base\/\$asset" -OutFile \$zip/);
 for(const name of ['CUA_DRIVER_SHA256SUMS_PIN_MISMATCH','CUA_DRIVER_RELEASE_ASSET_PIN_MISMATCH','CUA_DRIVER_ASSET_SHA_MISMATCH','CUA_DRIVER_BINARY_SHA_MISMATCH','CUA_DRIVER_VERSION_MISMATCH']) assert.ok(script.includes(name),name);
});
for(const mode of ['one618','permanent618','permanent403']) test('bounded release retry: '+mode,native,t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-cua-jwt-test-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const dest=path.join(dir,'output.bin');
 const result=spawnSync(pwsh,['-NoLogo','-NoProfile','-NonInteractive','-Command',harness],{
  encoding:'utf8',timeout:8000,windowsHide:true,
  env:{...process.env,RC_CUA_TEST_SOURCE:source,RC_CUA_TEST_DEST:dest,RC_CUA_TEST_MODE:mode}
 });
 assert.equal(result.status,0,(result.stderr||'')+'\n'+(result.stdout||''));
 assert.match(result.stdout,new RegExp('CUA_PINNED_RETRY_CONTRACT_PASS mode='+mode));
});
