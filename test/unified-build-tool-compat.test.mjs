import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const pkg=createRequire(path.join(root,'packaging/unified/package.json'));

test('installed builder glob filters and version-appropriate file comparison contract',()=>{
  // This test runs AFTER packaging/unified npm ci on both hosted platforms.
  // v26 used dir-compare/glob 7; upstream v27 removes dir-compare and ships glob 14.
  const lock=JSON.parse(fs.readFileSync(path.join(root,'packaging/unified/package-lock.json'),'utf8'));
  const builderVersion=lock.packages['node_modules/electron-builder']?.version??'';
  const globVersion=lock.packages['node_modules/glob']?.version??'';
  const glob=pkg('glob');
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'rc012-build-dep-'));
  try{
    const left=path.join(tmp,'left'),right=path.join(tmp,'right');
    fs.mkdirSync(left);fs.mkdirSync(right);
    fs.writeFileSync(path.join(left,'example.txt'),'value');
    fs.writeFileSync(path.join(right,'example.txt'),'value');
    fs.writeFileSync(path.join(left,'ignored.tmp'),'omit');
    assert.equal(typeof glob.sync,'function','glob sync matcher must be callable');
    assert.deepEqual(glob.sync('*.txt',{cwd:left}),['example.txt']);
    if(builderVersion.startsWith('26.')){
      assert.ok(globVersion.startsWith('7.'),'v26 must use the reviewed legacy matcher graph');
      const compare=pkg('dir-compare');
      const result=compare.compareSync(left,right,{
        compareContent:true,excludeFilter:'*.tmp'
      });
      assert.equal(result.same,true);
      assert.equal(result.equalFiles,1);
    }else{
      assert.ok(builderVersion.startsWith('27.0.0-alpha.'),'review unknown builder major');
      assert.ok(globVersion.startsWith('14.'),'v27 must resolve the reviewed modern glob major');
      assert.equal(lock.packages['node_modules/dir-compare'],undefined,
        'v27 must not retain the vulnerable legacy dir-compare graph');
      assert.equal(typeof glob.globSync,'function','v27 native globSync API must be available');
      const leftFiles=glob.globSync('*.txt',{cwd:left}).sort();
      const rightFiles=glob.globSync('*.txt',{cwd:right}).sort();
      assert.deepEqual(leftFiles,['example.txt']);
      assert.deepEqual(rightFiles,leftFiles);
      for(const f of leftFiles){
        assert.deepEqual(fs.readFileSync(path.join(left,f)),fs.readFileSync(path.join(right,f)));
      }
    }
  }finally{
    fs.rmSync(tmp,{force:true,recursive:true});
  }
});
