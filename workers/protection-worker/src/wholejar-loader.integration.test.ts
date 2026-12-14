import { execFile } from 'node:child_process';
import { createDecipheriv, createHash, createHmac } from 'node:crypto';
import { createServer } from 'node:http';
import { existsSync } from 'node:fs';
import { copyFile, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { Open } from 'unzipper';
import { PRESETS } from '@bastion/shared';
import { runServerLoadTest } from '@bastion/minecraft-analyzer';
import type { EngineContext } from '@bastion/protection-engine';
import { packWholeJar, wholeJarLoaderPath } from './wholejar-loader.js';

const run = promisify(execFile);
const loader = wholeJarLoaderPath({});
const apiJar = resolve('libraries/io/papermc/paper/paper-api/1.20-R0.1-SNAPSHOT/paper-api-1.20-R0.1-SNAPSHOT.jar');
const legacyServer = resolve('tools/minecraft/paper-1.13.jar');
const modernServer = resolve('tools/minecraft/paper-26.2.jar');
const suite = existsSync(loader) && existsSync(apiJar) && existsSync(legacyServer) ? describe : describe.skip;

suite('in-memory whole-jar class loading', () => {
  it('loads encrypted classes on a legacy Bukkit-style plugin loader and fails without the agent', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-wholejar-'));
    const src = join(root, 'src', 'demo');
    const classes = join(root, 'classes');
    const outputDir = join(root, 'out');
    await Promise.all([src, classes, outputDir].map((p) => mkdir(p, { recursive: true })));
    await writeFile(join(src, 'MiniPlugin.java'), `package demo;
      public final class MiniPlugin extends org.bukkit.plugin.java.JavaPlugin {
        @Override public void onEnable() {
          getLogger().info("BASTION_WHOLEJAR_OK=" + Helper.value());
        }
      }`);
    await writeFile(join(src, 'Helper.java'),
      'package demo; public final class Helper { public static int value() { return 42; } }');
    await writeFile(join(src, 'RemapSensitive.java'),
      'package demo; public final class RemapSensitive { public static String name() { return "net/minecraft/server/Test"; } }');
    await run('javac', ['--release', '8', '-cp', apiJar, '-d', classes,
      join(src, 'MiniPlugin.java'), join(src, 'Helper.java'), join(src, 'RemapSensitive.java')]);
    await writeFile(join(classes, 'plugin.yml'),
      "name: BastionWholeJarTest\nversion: '1.0'\nmain: demo.MiniPlugin\napi-version: '1.13'\n");
    const original = join(root, 'plugin.jar');
    const encrypted = join(root, 'encrypted.jar');
    const extractedAgent = join(root, 'runtime-agent.jar');
    await run('jar', ['cf', original, '-C', classes, '.']);
    const ctx: EngineContext = {
      workspaceDir: root, inputDir: root, outputDir, config: PRESETS.strong, log: async () => {},
    };
    const packed = await packWholeJar(ctx, {}, original, encrypted, 'startup_agent', extractedAgent);
    expect(packed).toBe(2);
    const zip = await Open.file(encrypted);
    const stub = await zip.files.find((f) => f.path === 'demo/MiniPlugin.class')!.buffer();
    expect(stub.includes(Buffer.from('BASTION_WHOLEJAR_OK'))).toBe(false);
    expect(zip.files.filter((f) => /META-INF\/x[0-9a-f]+\/x[0-9a-f]+\/[A-Za-z0-9_-]{22}$/.test(f.path))).toHaveLength(2);
    expect(zip.files.some((f) => /^META-INF\/x[0-9a-f]+\/x[0-9a-f]+$/.test(f.path))).toBe(true);
    expect(zip.files.some((f) => f.path.includes('MiniPlugin.bin') || f.path.includes('RemapSensitive.bin'))).toBe(false);
    expect(zip.files.some((f) => f.path.startsWith('META-INF/bastion/wholejar/'))).toBe(false);
    const runtime = await Open.file(extractedAgent);
    expect(runtime.files.some((f) => f.path.includes('dev/bastion/loader/'))).toBe(false);
    expect(runtime.files.some((f) => f.path.endsWith('Pack.class'))).toBe(false);
    for (const entry of runtime.files.filter((f) => f.path.endsWith('.class'))) {
      const bytes = await entry.buffer();
      expect(bytes.includes(Buffer.from('dev/bastion/loader'))).toBe(false);
      expect(bytes.includes(Buffer.from('META-INF/bastion/wholejar'))).toBe(false);
    }
    expect((await readFile(encrypted)).length).toBeGreaterThan(0);

    const base = {
      pluginJar: encrypted, pluginName: 'BastionWholeJarTest',
      targetMinecraftVersion: '1.13', requiredJavaVersion: '8',
      serverJar: legacyServer, javaBin: 'java', timeoutMs: 120_000,
    };
    const withAgent = await runServerLoadTest({ ...base,
      workDir: join(root, 'with-agent'), javaAgentJar: extractedAgent });
    expect(withAgent.status).toBe('passed');
    const withoutAgentLines: string[] = [];
    const withoutAgent = await runServerLoadTest({ ...base,
      workDir: join(root, 'without-agent'),
      log: (line) => { withoutAgentLines.push(line); },
    });
    expect(withoutAgent.status).toBe('failed');
    expect(withoutAgentLines.join('\n')).toContain('Component initialization failed');
  }, 180_000);

  it('loads a self-contained encrypted plugin on legacy and modern Paper without a startup flag', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-self-contained-'));
    const src = join(root, 'src', 'demo');
    const classes = join(root, 'classes');
    const outputDir = join(root, 'out');
    await Promise.all([src, classes, outputDir].map((p) => mkdir(p, { recursive: true })));
    await writeFile(join(src, 'MiniPlugin.java'), `package demo;
      public final class MiniPlugin extends org.bukkit.plugin.java.JavaPlugin {
        @Override public void onEnable() {
          getLogger().info("BASTION_SELF_OK=" + ColdClass.value());
        }
      }`);
    await writeFile(join(src, 'ColdClass.java'),
      'package demo; public final class ColdClass { public static int value() { return 42; } }');
    await run('javac', ['--release', '8', '-cp', apiJar, '-d', classes,
      join(src, 'MiniPlugin.java'), join(src, 'ColdClass.java')]);
    await writeFile(join(classes, 'plugin.yml'),
      "name: BastionSelfTest\nversion: '1.0'\nmain: demo.MiniPlugin\napi-version: '1.13'\n");
    const original = join(root, 'plugin.jar');
    const encrypted = join(root, 'self-contained.jar');
    await run('jar', ['cf', original, '-C', classes, '.']);
    const versioned = join(root, 'versioned', 'META-INF', 'versions', '11', 'demo');
    await mkdir(versioned, { recursive: true });
    await copyFile(join(classes, 'demo', 'ColdClass.class'), join(versioned, 'ColdClass.class'));
    await run('jar', ['uf', original, '-C', join(root, 'versioned'), 'META-INF/versions/11/demo/ColdClass.class']);
    const ctx: EngineContext = {
      workspaceDir: root, inputDir: root, outputDir, config: PRESETS.strong, log: async () => {},
    };
    expect(await packWholeJar(ctx, {}, original, encrypted, 'self_contained', undefined, 'demo/ColdClass')).toBe(1);
    const zip = await Open.file(encrypted);
    expect(zip.files.some((f) => f.path === 'dev/bastion/loader/SelfAttach.class')).toBe(false);
    expect(zip.files.filter((f) => /META-INF\/x[0-9a-f]+\/x[0-9a-f]+\/[A-Za-z0-9_-]{22}$/.test(f.path))).toHaveLength(1);
    const keyEntry = zip.files.find((f) => /META-INF\/x[0-9a-f]+\/k$/.test(f.path));
    expect(keyEntry).toBeDefined();
    const keyPath = keyEntry!.path;
    const resourceRoot = keyPath.slice(0, -1);
    const digest = createHash('sha256').update(resourceRoot + 'demo/ColdClass')
      .digest().subarray(0, 16).toString('base64url');
    const payload = await zip.files.find((f) => f.path.startsWith(resourceRoot) &&
      f.path.endsWith(`/${digest}`))!.buffer();
    const maskedKey = await keyEntry!.buffer();
    expect(maskedKey).toHaveLength(32);
    expect(() => {
      const decryptor = createDecipheriv('aes-256-gcm', maskedKey, payload.subarray(0, 12));
      decryptor.setAAD(Buffer.from('demo/ColdClass'));
      decryptor.setAuthTag(payload.subarray(payload.length - 16));
      Buffer.concat([decryptor.update(payload.subarray(12, -16)), decryptor.final()]);
    }).toThrow();
    const bootstrap = zip.files.find((f) => /x[0-9a-f]+\/x[0-9a-f]+\.class$/.test(f.path));
    expect(bootstrap).toBeDefined();
    const bootstrapBytes = await bootstrap!.buffer();
    expect(bootstrapBytes.includes(Buffer.from('SelfAttach'))).toBe(false);
    expect(bootstrapBytes.includes(Buffer.from('META-INF/bastion/wholejar'))).toBe(false);
    const versionedClass = zip.files.find((f) => f.path === 'META-INF/versions/11/demo/ColdClass.class');
    expect(versionedClass).toBeDefined();
    expect(await versionedClass!.buffer()).toEqual(await readFile(join(versioned, 'ColdClass.class')));
    const sealedAgent = zip.files.find((f) => /^META-INF\/x[0-9a-f]+\/x[0-9a-f]+$/.test(f.path));
    expect(sealedAgent).toBeDefined();
    expect((await sealedAgent!.buffer()).subarray(0, 2)).not.toEqual(Buffer.from('PK'));
    const servers = [
      { version: '1.13', java: '8', jar: legacyServer },
      ...(existsSync(modernServer) ? [{ version: '26.2', java: '25', jar: modernServer }] : []),
    ];
    for (const server of servers) {
      const lines: string[] = [];
      const result = await runServerLoadTest({
        workDir: join(root, `paper-${server.version}`), pluginJar: encrypted,
        pluginName: 'BastionSelfTest', targetMinecraftVersion: server.version,
        requiredJavaVersion: server.java, serverJar: server.jar, timeoutMs: 120_000,
        log: (line) => { lines.push(line); },
      });
      expect(result.status).toBe('passed');
      expect(lines.join('\n')).toContain('BASTION_SELF_OK=42');
    }

    if (existsSync(modernServer)) {
      const token = `claims.${Buffer.alloc(64, 7).toString('base64url')}`;
      const remoteKey = Buffer.alloc(32, 9);
      let authorizedRequests = 0;
      const keyServer = createServer(async (request, response) => {
        const chunks: Buffer[] = [];
        for await (const chunk of request) chunks.push(Buffer.from(chunk));
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          token: string; serverFingerprint: string; timestamp: number; requestSignature: string;
        };
        const expected = createHmac('sha256', Buffer.from(token.split('.')[1]!, 'base64url'))
          .update(`${body.timestamp}\nloader-key\n${body.serverFingerprint}\n`)
          .digest('base64url');
        if (request.url !== '/v1/license/loader-key' || body.token !== token ||
            body.requestSignature !== expected) {
          response.writeHead(403).end();
          return;
        }
        authorizedRequests++;
        response.writeHead(200, { 'content-type': 'application/octet-stream' }).end(remoteKey);
      });
      await new Promise<void>((resolve, reject) => {
        keyServer.once('error', reject);
        keyServer.listen(0, '127.0.0.1', resolve);
      });
      try {
        const address = keyServer.address();
        if (!address || typeof address === 'string') throw new Error('No key server port');
        const remoteJar = join(root, 'remote.jar');
        await packWholeJar(ctx, {}, original, remoteJar, 'self_contained', undefined,
          'demo/ColdClass', {
            keyBase64: remoteKey.toString('base64'),
            url: `http://127.0.0.1:${address.port}`,
            token,
          });
        const remoteZip = await Open.file(remoteJar);
        expect(remoteZip.files.some((f) => /META-INF\/x[0-9a-f]+\/k$/.test(f.path))).toBe(false);
        const result = await runServerLoadTest({
          workDir: join(root, 'paper-online'), pluginJar: remoteJar,
          pluginName: 'BastionSelfTest', targetMinecraftVersion: '26.2',
          requiredJavaVersion: '25', serverJar: modernServer, timeoutMs: 120_000,
        });
        expect(result.status).toBe('passed');
        expect(authorizedRequests).toBe(1);
      } finally {
        await new Promise<void>((resolve) => keyServer.close(() => resolve()));
      }
    }
  }, 180_000);
});
