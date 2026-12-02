import fs from 'node:fs';
const target=process.argv[2];
if(typeof target!=='string'||!target)process.exit(2);
fs.writeFileSync(target,JSON.stringify(Object.fromEntries(Object.entries(process.env).sort(([a],[b])=>a.localeCompare(b)))));
process.stdout.write('TUNNEL_CHILD_ENV_CAPTURED\n');
