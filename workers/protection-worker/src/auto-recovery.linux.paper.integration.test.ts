import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { copyFile, cp, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { loadDotEnv } from '@bastion/shared/load-env';
import { RecoveryServices } from './recovery-services.test-support.js';

const run = promisify(execFile);
const sourceId = process.env.BASTION_PAPER_RECOVERY_BUILD_ID;
const serverJar = process.env.BASTION_PAPER_RECOVERY_SERVER_JAR;
const pluginName = process.env.BASTION_PAPER_RECOVERY_PLUGIN_NAME;
const suite = sourceId && serverJar && pluginName && process.env.BASTION_PAPER_RECOVERY_DOCKER_LINUX === '1'
  ? describe : describe.skip;

suite('real Linux Paper auto-recovery (Docker, private Linux filesystem)', () => {
  it('swaps a verified replacement while Paper is alive and loads it after restart', async () => {
    loadDotEnv();
    const { query } = await import('@bastion/database');
    const { getStorage } = await import('@bastion/storage');
    const artifact = (await query<{ storage_key: string; sha256: string }>(
      `SELECT storage_key,sha256 FROM build_artifacts WHERE build_id=$1 AND kind='protected_jar'`, [sourceId],
    )).rows[0]!;
    const bytes = await getStorage().getObject('artifacts', artifact.storage_key);
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(artifact.sha256);
    const dir = await mkdtemp(join(tmpdir(), 'bastion-linux-paper-'));
    await mkdir(join(dir, 'plugins'));
    await writeFile(join(dir, 'plugins', `${pluginName}.jar`), bytes);
    await copyFile(resolve(serverJar!), join(dir, 'server.jar'));
    // Use the verified server's bundler cache, not worlds or plugin data.
    await cp(join(dirname(resolve(serverJar!)), 'cache'), join(dir, 'cache'), { recursive: true });
    for (const dependency of (process.env.BASTION_PAPER_RECOVERY_DEPENDENCIES ?? '').split(';').filter(Boolean)) {
      await copyFile(dependency, join(dir, 'plugins', basename(dependency)));
    }
    await writeFile(join(dir, 'check.mjs'), `
import { spawn, execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createServer, connect } from 'node:net';
import { copyFile, cp, mkdir, readFile, writeFile, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import assert from 'node:assert/strict';
const name=${JSON.stringify(pluginName)}, oldHash=${JSON.stringify(artifact.sha256)};
const root=await mkdtemp(join(tmpdir(),'paper-recovery-'));
await cp('/fixture/plugins',join(root,'plugins'),{recursive:true});
await cp('/fixture/cache',join(root,'cache'),{recursive:true});
await copyFile('/fixture/server.jar',join(root,'server.jar'));
await writeFile(join(root,'eula.txt'),'eula=true\\n');
await writeFile(join(root,'server.properties'),'online-mode=false\\nserver-port=25565\\nspawn-protection=0\\n');
const proxies=[4000,9000].map(port=>{
 const server=createServer(socket=>{
  const upstream=connect(port,'host.docker.internal');
  upstream.on('error',()=>socket.destroy()); socket.on('error',()=>upstream.destroy());
  socket.pipe(upstream); upstream.pipe(socket);
 }); return {server,ready:new Promise(ok=>server.listen(port,'127.0.0.1',ok))};
});
await Promise.all(proxies.map(p=>p.ready));
const target=join(root,'plugins',name+'.jar');
const digest=async()=>createHash('sha256').update(await readFile(target)).digest('hex');
const log=()=>readFile(join(root,'logs/latest.log'),'utf8').catch(()=> '');
const wait=async(label,read,ms=90000)=>{
 const end=Date.now()+ms; while(Date.now()<end){ const value=await read(); if(value)return value;
  await new Promise(ok=>setTimeout(ok,250)); } throw Error('Timeout: '+label+'; '+await log());
};
let child;
const start=()=>{ child=spawn('java',['-Xms512M','-Xmx1536M','-jar','server.jar','nogui'],
 {cwd:root,stdio:['pipe','pipe','pipe']}); child.stdout.on('data',()=>{});child.stderr.on('data',()=>{});return child; };
const stop=async()=>{
 if(!child || child.exitCode!==null || child.signalCode!==null)return;
 const closed=new Promise((ok,reject)=>child.once('exit',code=>code===0?ok():reject(Error('Paper exit '+code))));
 let timer;child.stdin.write('stop\\n');try{await Promise.race([closed,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Stop timeout')),60000)})]);}
 finally{clearTimeout(timer);}
};
try {
 start();let text=await wait('intact startup',async()=>{const s=await log();return s.includes('Done (')?s:null});
 assert.ok(text.includes('Enabling '+name)); await stop();
 await mkdir(join(root,'edit')); const run=promisify(execFile);
 await run('jar',['xf',target,'plugin.yml'],{cwd:join(root,'edit')});
 const descriptor=join(root,'edit/plugin.yml');await writeFile(descriptor,(await readFile(descriptor,'utf8'))+'\\n# Linux real filesystem tamper\\n');
 await run('jar',['uf',target,'-C',join(root,'edit'),'plugin.yml']);assert.notEqual(await digest(),oldHash);
 await writeFile(join(root,'logs/latest.log'),'');start();
 text=await wait('tamper startup',async()=>{const s=await log();return s.includes('Done (')?s:null});
 assert.ok(text.includes('Integrity verification failed'));assert.ok(text.includes("Could not load plugin '"+name+".jar'"));
 assert.ok(!text.includes('Enabling '+name));assert.equal(child.exitCode,null);
 const tampered=await digest();
 const installed=await wait('atomic install while live',async()=>{
  const s=await log();if(s.includes('Automatic recovery did not complete'))throw Error(s);
  const hash=await digest();return hash!==tampered?hash:null;
 },420000);
 assert.notEqual(installed,oldHash);assert.equal(child.exitCode,null);
 assert.ok(!(await log()).includes('Enabling '+name));
 console.log('LINUX_LIVE_SWAP='+installed);await stop();
 await writeFile(join(root,'logs/latest.log'),'');start();
 text=await wait('replacement startup',async()=>{const s=await log();return s.includes('Done (')?s:null});
 assert.ok(text.includes('Enabling '+name));assert.ok(!text.includes('Integrity verification failed'));
 console.log('LINUX_RESTART_ENABLED='+name);
} finally { await stop();for(const p of proxies)p.server.close(); }
`);
    // The JDK image includes jar and jdk.attach for this whole-JAR artifact.
    const services = await RecoveryServices.start();
    const container = `bastion-linux-recovery-${randomUUID()}`;
    try {
      services.startWorker();
      const result = await run('docker', ['run', '--rm', '--name', container,
        '--mount', `type=bind,source=${dir},target=/fixture,readonly`, '--entrypoint', 'node',
        process.env.BASTION_PAPER_RECOVERY_LINUX_IMAGE ?? 'bastion-recovery-paper:verify', '/fixture/check.mjs'],
      { timeout: 650_000, maxBuffer: 2 * 1024 * 1024 });
      expect(result.stdout).toContain(`LINUX_RESTART_ENABLED=${pluginName}`);
      const digest = /LINUX_LIVE_SWAP=([a-f0-9]{64})/.exec(result.stdout)?.[1];
      expect(digest).toBeDefined();
      const row = (await query<{ status: string; sha256: string; replacement_build_id: string }>(
        `SELECT j.status,j.replacement_build_id,a.sha256 FROM tamper_recovery_jobs j
        JOIN build_artifacts a ON a.build_id=j.replacement_build_id AND a.kind='protected_jar'
        WHERE j.source_build_id=$1 ORDER BY j.created_at DESC LIMIT 1`, [sourceId],
      )).rows[0]!;
      expect(row.status).toBe('installed');
      expect(digest).toBe(row.sha256);
      console.log(`Linux Paper installation ${row.replacement_build_id}: ${digest}`);
      await writeFile(join(dir, 'evidence.txt'), result.stdout);
    } finally {
      await run('docker', ['rm', '-f', container]).catch(() => {});
      await services.close();
    }
  }, 720_000);
});
