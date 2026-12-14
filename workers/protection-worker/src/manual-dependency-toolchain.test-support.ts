/** Opt-in local diagnostic; uses ephemeral test signing keys, never production keys. */
import { copyFile, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { randomBytes, randomUUID, sign } from 'node:crypto';
import { loadDotEnv } from '@bastion/shared/load-env';
import { MINECRAFT_PRESETS, ProtectionConfig } from '@bastion/shared';
import { generateSigningKeyPair, loadPrivateKey, signLicenseToken } from '@bastion/licensing';
import { AndroidToolchain } from './toolchain.js';

loadDotEnv();
const input = process.env.BASTION_TEST_PLUGIN_JAR;
const name = process.env.BASTION_TEST_PLUGIN_NAME;
if (!input || !name) throw new Error('Set BASTION_TEST_PLUGIN_JAR and BASTION_TEST_PLUGIN_NAME.');
const home = await mkdtemp(join(tmpdir(), 'bastion-manual-dependency-build-'));
const inputDir = join(home, 'input'), outputDir = join(home, 'output');
await mkdir(inputDir); await copyFile(input, join(inputDir, 'plugin.jar'));
const keys = generateSigningKeyPair(), key = loadPrivateKey(keys.privateKeyPem), now = Math.floor(Date.now() / 1000);
const lid = randomUUID();
const token = signLicenseToken({ v: 1, lid, kid: keys.keyId, pid: randomUUID(), bid: randomUUID(),
  prd: name, typ: 'subscription', tier: 'pro', iat: now, exp: now + 3600,
  did: null, nonce: null, feat: {} }, key);
const base = MINECRAFT_PRESETS.minecraft_safe;
const config = ProtectionConfig.parse(process.env.BASTION_TEST_CONFIG_FILE
  ? JSON.parse(await readFile(process.env.BASTION_TEST_CONFIG_FILE, 'utf8')) : { ...base,
  minecraft: { ...base.minecraft, loadTest: true, renameEntryClasses: true, minecraftVersion: '1.21.11' },
  integrity: { ...base.integrity, autoRecovery: { enabled: true, cooldownSeconds: 300, maxPerDay: 3 } },
});
const loaderKey = randomBytes(32);
const keyServer = createServer(async (request, response) => {
  if (request.url !== '/v1/license/loader-key') { response.writeHead(503).end(); return; }
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(Buffer.from(chunk));
  if (JSON.parse(Buffer.concat(chunks).toString()).token !== token) {
    response.writeHead(403).end(); return;
  }
  response.writeHead(200, { 'content-type': 'application/octet-stream' }).end(loaderKey);
});
await new Promise<void>((done) => keyServer.listen(0, '127.0.0.1', done));
const address = keyServer.address();
if (!address || typeof address === 'string') throw new Error('No diagnostic key server port');
console.log(`Diagnostic workspace: ${home}`);
const logs: string[] = [];
const ctx = { workspaceDir: home, inputDir, outputDir, config, seed: randomBytes(32).toString('hex'),
  log: async (_stage: string, _level: string, message: string) => { logs.push(message); } };
const toolchain = new AndroidToolchain({ javaHome: process.env.JAVA_HOME,
  r8Jar: resolve('tools/r8/r8.jar'), stringProtectorHome: resolve('tools/string-protector'),
  licensing: { enabled: true, licenseId: lid, licenseKey: lid, keyId: keys.keyId,
    publicKeyRaw: keys.publicKeyRaw, token, validationUrl: `http://127.0.0.1:${address.port}`,
    issueWholeJarKey: async () => loaderKey.toString('base64'),
    signIntegrityPayload: async (payload: string) => sign(null, Buffer.from(payload, 'ascii'), key).toString('base64url') },
});
try {
  const outcome = await toolchain.runProtection(ctx, '');
  const validation = await toolchain.inspectArtifact(ctx, outcome);
  if (!validation.ok) throw new Error('Final artifact inspection failed.');
  await writeFile(join(home, 'result.json'), JSON.stringify({ validation, minecraft: outcome.minecraft }, null, 2));
  console.log(JSON.stringify({ loadTest: outcome.minecraft?.loadTest, verification: outcome.minecraft?.verificationStatus }));
} finally {
  await writeFile(join(home, 'diagnostic.log'), `${logs.join('\n')}\n`);
  await new Promise<void>((done, reject) => keyServer.close((error) => error ? reject(error) : done()));
}
