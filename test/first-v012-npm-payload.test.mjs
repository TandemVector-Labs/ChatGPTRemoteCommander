import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';

const root=fileURLToPath(new URL('../',import.meta.url));
test('first 0.12 npm archive is one unified installable runtime without legacy and internal QA files',()=>{
  const source=JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));
  assert.match(source.version,/^0\.12\.0(?:-(?:dev|rc)\.[1-9]\d*)?$/);
  assert.equal(source.scripts.start,'node src/server-v0.3.mjs');
  assert.equal(Object.hasOwn(source.scripts,'start:legacy'),false);
  assert.equal(Object.hasOwn(source.scripts,'start:v0.2'),false);
  assert.ok(Array.isArray(source.files)&&source.files.length>25,'positive package allowlist required');
  // Use the installed Node/npm pair directly; no shell or caller-supplied script.
  const npmCli=path.join(path.dirname(process.execPath),'node_modules','npm','bin','npm-cli.js');
  const npmArgs=['pack','--dry-run','--ignore-scripts','--json'];
  const windows=process.platform==='win32';
  if(windows) assert.ok(fs.existsSync(npmCli),'official npm CLI missing next to Node executable');
  const result=spawnSync(windows?process.execPath:'npm',
    windows?[npmCli,...npmArgs]:npmArgs,
    {cwd:root,encoding:'utf8',shell:false,
      timeout:60000,maxBuffer:4*1024*1024,windowsHide:true});
  assert.equal(result.status,0,result.error?.message||result.stderr);
  const raw=JSON.parse(result.stdout);
  const pkg=Array.isArray(raw)?raw[0]:raw?.['chatgpt-remote-commander'];
  assert.equal(pkg?.version,source.version,'npm payload version must match source');
  assert.ok(Array.isArray(pkg.files)&&pkg.files.length>100,'npm packaging inventory missing');
  const files=new Set(pkg.files.map(file=>file.path));
  assert.equal(files.size,pkg.files.length,'duplicate payload paths');
  const required=JSON.parse(fs.readFileSync(path.join(root,'installer/universal-install-contract.json'),'utf8'))
    .requiredEmbeddedCoreFiles;
  for(const file of required) assert.ok(files.has(file),'missing 0.12 install authority: '+file);
  for(const file of [
    'src/v012-private-core-runtime.mjs','src/v101-v2-protected-dispatcher.mjs',
    'src/v2-mcp-http-ingress.mjs','src/server-v0.3.mjs',
    'tools/universal-install/native-cli.mjs','docs/release-train-0.12.json'
  ]) assert.ok(files.has(file),'missing integrated Core: '+file);
  for(const name of files) {
    assert.doesNotMatch(name,/^(?:\.github|\.agents|\.codex|test|examples)(?:\/|$)/i);
    assert.doesNotMatch(name,/^docs\/(?!(?:release-train-0\.12\.json|README\.md)$)/i);
    assert.doesNotMatch(name,/(?:^|\/)(?:CHANGELOG|WORK_SETUP|SECURITY_AUDIT|PROJECT_BRAIN)\.md$/i);
    assert.doesNotMatch(name,/(?:^|\/)(?:tests|__tests__)(?:\/|$)|(?:^|\/)test_[^/]+/i);
    assert.doesNotMatch(name,/\.test\.(?:mjs|cjs|js|py)$/i);
    assert.doesNotMatch(name,/(?:v010|v011|0\.10|0\.11)/i);
    assert.doesNotMatch(name,/^desktop\/.+\/(?:bin|obj)\//i);
    assert.notEqual(name,'src/server.mjs');
    assert.notEqual(name,'src/server-v0.2.1.mjs');
  }
});
test('Git source export pins Linux CI YAML to LF on Windows and Linux',()=>{
  const attrs=fs.readFileSync(path.join(root,'.gitattributes'),'utf8');
  assert.match(attrs,/^\*\.yml text eol=lf$/m);
  assert.match(attrs,/^\*\.yaml text eol=lf$/m);
  const git=spawnSync('git',['check-attr','eol','--','.github/workflows/server-install-canary.yml'],
    {cwd:root,encoding:'utf8',shell:false,timeout:4000,windowsHide:true});
  assert.equal(git.status,0,git.stderr||git.error?.message);
  assert.match(git.stdout,/server-install-canary\.yml: eol: lf/);
});