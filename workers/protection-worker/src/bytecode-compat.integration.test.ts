import { execFile } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import unzipper from 'unzipper';

const run = promisify(execFile);
const HOME = process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector';
const jarPath = join(HOME, 'string-protector.jar');
const enabled = existsSync(jarPath);
const suite = enabled ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

async function classpath(): Promise<string> {
  const libs = (await readdir(join(HOME, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(HOME, 'lib', f));
  return [jarPath, ...libs].join(sep);
}

function u2(v: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(v, 0);
  return b;
}

function u4(v: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(v, 0);
  return b;
}

/**
 * Builds a syntactically valid JVM binary classfile targeting a specific major version.
 */
function buildSyntheticClass(className: string, majorVersion: number, methodName: string = 'calculate'): Buffer {
  const consts: Buffer[] = [Buffer.alloc(0)]; // 1-indexed
  let idx = 0;

  const utf8 = (s: string) => {
    const strBuf = Buffer.from(s, 'utf8');
    consts.push(Buffer.concat([Buffer.from([1]), u2(strBuf.length), strBuf]));
    return ++idx;
  };

  const klass = (nameIdx: number) => {
    consts.push(Buffer.concat([Buffer.from([7]), u2(nameIdx)]));
    return ++idx;
  };

  const thisCls = klass(utf8(className.replace(/\./g, '/')));
  const superCls = klass(utf8('java/lang/Object'));
  const codeAttrUtf8 = utf8('Code');
  const methNameIdx = utf8(methodName);
  const methDescIdx = utf8('(II)I');

  // Simple method: (iload_0, iload_1, iadd, ireturn) -> opcode bytes [0x1a, 0x1b, 0x60, 0xac]
  const codeBytes = Buffer.from([0x1a, 0x1b, 0x60, 0xac]);
  const codeAttrBody = Buffer.concat([
    u2(4), // max_stack
    u2(4), // max_locals
    u4(codeBytes.length),
    codeBytes,
    u2(0), // exception table length
    u2(0), // attributes count
  ]);

  const methodAttr = Buffer.concat([u2(codeAttrUtf8), u4(codeAttrBody.length), codeAttrBody]);
  const methodBuf = Buffer.concat([
    u2(0x0009), // ACC_PUBLIC | ACC_STATIC
    u2(methNameIdx),
    u2(methDescIdx),
    u2(1), // attributes_count
    methodAttr,
  ]);

  const cpCount = idx + 1;
  const cpBuf = Buffer.concat(consts.slice(1));

  return Buffer.concat([
    Buffer.from([0xca, 0xfe, 0xba, 0xbe]), // magic
    u2(0), // minor version = 0
    u2(majorVersion), // major version (e.g. 52, 55, 61, 65, 69)
    u2(cpCount),
    cpBuf,
    u2(0x0001), // access_flags = ACC_PUBLIC
    u2(thisCls),
    u2(superCls),
    u2(0), // interfaces count
    u2(0), // fields count
    u2(1), // methods count
    methodBuf,
    u2(0), // attributes count
  ]);
}

/**
 * Builds a zip/jar with given entries.
 */
async function makeJar(dir: string, filename: string, files: Array<{ path: string; data: Buffer }>): Promise<string> {
  const jarOut = join(dir, filename);
  const archiver = (await import('archiver')).default;
  const { createWriteStream } = await import('node:fs');

  await new Promise<void>((resolve, reject) => {
    const output = createWriteStream(jarOut);
    const archive = archiver('zip');
    output.on('close', resolve);
    archive.on('error', reject);
    archive.pipe(output);

    for (const f of files) {
      archive.append(f.data, { name: f.path });
    }
    archive.finalize();
  });

  return jarOut;
}

suite('BytecodeCompatibilityManager & Multi-Version Bytecode Processing', () => {
  it('virtualizes Java 8 (major 52) bytecode without error', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-v52-'));
    const cls = buildSyntheticClass('com/example/v52/Calculator', 52);
    const inJar = await makeJar(dir, 'in.jar', [{ path: 'com/example/v52/Calculator.class', data: cls }]);
    const outJar = join(dir, 'out.jar');

    const stdout = (await run('java', ['-cp', await classpath(), 'dev.bastion.vm.Virtualize', inJar, outJar, 'seed52'])).stdout;
    expect(stdout).toMatch(/virtualized 1 method/);

    const zip = await unzipper.Open.file(outJar);
    const entry = zip.files.find((f) => f.path === 'com/example/v52/Calculator.class');
    expect(entry).toBeDefined();
    const buf = await entry!.buffer();
    expect(buf.readUInt16BE(6)).toBe(52); // Preserves original Java 8 version
  });

  it('virtualizes Java 11 (major 55) bytecode without error', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-v55-'));
    const cls = buildSyntheticClass('com/example/v55/Calculator', 55);
    const inJar = await makeJar(dir, 'in.jar', [{ path: 'com/example/v55/Calculator.class', data: cls }]);
    const outJar = join(dir, 'out.jar');

    const stdout = (await run('java', ['-cp', await classpath(), 'dev.bastion.vm.Virtualize', inJar, outJar, 'seed55'])).stdout;
    expect(stdout).toMatch(/virtualized 1 method/);

    const zip = await unzipper.Open.file(outJar);
    const entry = zip.files.find((f) => f.path === 'com/example/v55/Calculator.class');
    const buf = await entry!.buffer();
    expect(buf.readUInt16BE(6)).toBe(55);
  });

  it('virtualizes Java 17 (major 61) bytecode without error', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-v61-'));
    const cls = buildSyntheticClass('com/example/v61/Calculator', 61);
    const inJar = await makeJar(dir, 'in.jar', [{ path: 'com/example/v61/Calculator.class', data: cls }]);
    const outJar = join(dir, 'out.jar');

    const stdout = (await run('java', ['-cp', await classpath(), 'dev.bastion.vm.Virtualize', inJar, outJar, 'seed61'])).stdout;
    expect(stdout).toMatch(/virtualized 1 method/);

    const zip = await unzipper.Open.file(outJar);
    const entry = zip.files.find((f) => f.path === 'com/example/v61/Calculator.class');
    const buf = await entry!.buffer();
    expect(buf.readUInt16BE(6)).toBe(61);
  });

  it('virtualizes Java 21 (major 65) bytecode without error', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-v65-'));
    const cls = buildSyntheticClass('com/example/v65/Calculator', 65);
    const inJar = await makeJar(dir, 'in.jar', [{ path: 'com/example/v65/Calculator.class', data: cls }]);
    const outJar = join(dir, 'out.jar');

    const stdout = (await run('java', ['-cp', await classpath(), 'dev.bastion.vm.Virtualize', inJar, outJar, 'seed65'])).stdout;
    expect(stdout).toMatch(/virtualized 1 method/);

    const zip = await unzipper.Open.file(outJar);
    const entry = zip.files.find((f) => f.path === 'com/example/v65/Calculator.class');
    const buf = await entry!.buffer();
    expect(buf.readUInt16BE(6)).toBe(65);
  });

  it('virtualizes Java 25 (major 69) bytecode without Unsupported class file major version error', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-v69-'));
    const cls = buildSyntheticClass('com/example/v69/Calculator', 69);
    const inJar = await makeJar(dir, 'in.jar', [{ path: 'com/example/v69/Calculator.class', data: cls }]);
    const outJar = join(dir, 'out.jar');

    const stdout = (await run('java', ['-cp', await classpath(), 'dev.bastion.vm.Virtualize', inJar, outJar, 'seed69'])).stdout;
    expect(stdout).toMatch(/virtualized 1 method/);

    const zip = await unzipper.Open.file(outJar);
    const entry = zip.files.find((f) => f.path === 'com/example/v69/Calculator.class');
    expect(entry).toBeDefined();
    const buf = await entry!.buffer();
    // Must preserve target Java 25 (major 69) header
    expect(buf.readUInt16BE(6)).toBe(69);
  });

  it('processes mixed-version JAR with Java 8, 17, 21, and 25 classes independently', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-mixed-'));
    const c8 = buildSyntheticClass('com/example/mixed/OldService', 52, 'legacyCalc');
    const c17 = buildSyntheticClass('com/example/mixed/CoreService', 61, 'coreCalc');
    const c21 = buildSyntheticClass('com/example/mixed/ModernService', 65, 'modernCalc');
    const c25 = buildSyntheticClass('com/example/mixed/FutureService', 69, 'futureCalc');

    const inJar = await makeJar(dir, 'mixed.jar', [
      { path: 'com/example/mixed/OldService.class', data: c8 },
      { path: 'com/example/mixed/CoreService.class', data: c17 },
      { path: 'com/example/mixed/ModernService.class', data: c21 },
      { path: 'com/example/mixed/FutureService.class', data: c25 },
    ]);
    const outJar = join(dir, 'mixed-out.jar');

    const stdout = (await run('java', ['-cp', await classpath(), 'dev.bastion.vm.Virtualize', inJar, outJar, 'seedMixed'])).stdout;
    expect(stdout).toMatch(/virtualized 4 method/);

    const zip = await unzipper.Open.file(outJar);
    const e8 = zip.files.find((f) => f.path === 'com/example/mixed/OldService.class');
    const e17 = zip.files.find((f) => f.path === 'com/example/mixed/CoreService.class');
    const e21 = zip.files.find((f) => f.path === 'com/example/mixed/ModernService.class');
    const e25 = zip.files.find((f) => f.path === 'com/example/mixed/FutureService.class');

    expect((await e8!.buffer()).readUInt16BE(6)).toBe(52);
    expect((await e17!.buffer()).readUInt16BE(6)).toBe(61);
    expect((await e21!.buffer()).readUInt16BE(6)).toBe(65);
    expect((await e25!.buffer()).readUInt16BE(6)).toBe(69);
  });

  it('control flow obfuscator transforms Java 25 (major 69) class successfully', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-cf-v69-'));
    const cls = buildSyntheticClass('com/example/cf/MathHelper', 69);
    const inJar = await makeJar(dir, 'in.jar', [{ path: 'com/example/cf/MathHelper.class', data: cls }]);
    const outJar = join(dir, 'out.jar');

    const stdout = (await run('java', ['-cp', await classpath(), 'dev.bastion.cf.ControlFlow', inJar, outJar, 'seedCF69'])).stdout;
    expect(stdout).toMatch(/control-flow: transformed 1 method/);

    const zip = await unzipper.Open.file(outJar);
    const entry = zip.files.find((f) => f.path === 'com/example/cf/MathHelper.class');
    expect((await entry!.buffer()).readUInt16BE(6)).toBe(69);
  });

  it('provides structured error on corrupted classfile header (invalid magic)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-corrupt-'));
    const badBytes = Buffer.from([0x00, 0x11, 0x22, 0x33, 0x00, 0x00, 0x00, 0x41]);
    const inJar = await makeJar(dir, 'bad.jar', [{ path: 'com/example/Bad.class', data: badBytes }]);
    const outJar = join(dir, 'bad-out.jar');

    let failed = false;
    try {
      await run('java', ['-cp', await classpath(), 'dev.bastion.vm.Virtualize', inJar, outJar, 'seedBad']);
    } catch (e: any) {
      failed = true;
      const combined = (e.stdout || '') + (e.stderr || '') + (e.message || '');
      expect(combined).toMatch(/Invalid classfile magic header|Bytecode Compatibility Error/);
    }
    expect(failed).toBe(true);
  });

  it('provides structured error on truncated classfile header (< 8 bytes)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-trunc-'));
    const badBytes = Buffer.from([0xca, 0xfe]);
    const inJar = await makeJar(dir, 'trunc.jar', [{ path: 'com/example/Trunc.class', data: badBytes }]);
    const outJar = join(dir, 'trunc-out.jar');

    let failed = false;
    try {
      await run('java', ['-cp', await classpath(), 'dev.bastion.vm.Virtualize', inJar, outJar, 'seedTrunc']);
    } catch (e: any) {
      failed = true;
      const combined = (e.stdout || '') + (e.stderr || '') + (e.message || '');
      expect(combined).toMatch(/File is too small to contain a valid JVM classfile header|Bytecode Compatibility Error/);
    }
    expect(failed).toBe(true);
  });
});
