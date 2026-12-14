import { execFile } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

/**
 * Regression tests for the bytecode TYPE/FRAME correctness bug that produced
 * real Paper VerifyErrors and R8 "Invalid stack map table" failures.
 *
 * Root cause: control-flow flattening routes every basic block through one
 * dispatcher, creating a spurious CFG merge. COMPUTE_FRAMES then widened a local
 * slot that javac had reused across disjoint reference scopes (e.g. a `char[]`
 * in one branch and an `Object` in another) up to their common supertype
 * `java/lang/Object`. Any region that read the slot expecting the concrete type
 * (`java/util/UUID`, `byte[]`, `char[]`) then failed the JVM verifier. The gate
 * missed it because ASM's BasicVerifier is reference-type-blind.
 *
 * These tests compile the EXACT failing shapes, flatten them, and require:
 *   1. the emitted class passes `java -Xverify:all` (the real JVM verifier), and
 *   2. metrics are truthful — the unverifiable methods are reported as rolled
 *      back, never as flattened, and their bytes are restored pristine, while
 *   3. structurally-safe reference/array methods still flatten (no blanket
 *      disable).
 *
 * REQUIRES the built string-protector.jar + JDK; skips otherwise.
 */
const run = promisify(execFile);
const HOME = process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector';
const jarPath = join(HOME, 'string-protector.jar');
const suite = existsSync(jarPath) ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

async function classpath(): Promise<string> {
  const libs = (await readdir(join(HOME, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(HOME, 'lib', f));
  return [jarPath, ...libs].join(sep);
}

async function flatten(inJar: string, outJar: string, seed: string, selectorFile: string): Promise<string> {
  return (
    await run('java', ['-cp', await classpath(), 'dev.bastion.flatten.Flattening', inJar, outJar, seed, selectorFile])
  ).stdout;
}

// The three exact failure shapes. Each: a reference local assigned from a
// CHECKCAST inside a loop, READ after an intervening empty-stack boundary, and
// its slot reused by an unrelated Object after the loop (forces the bad merge).
const BAD = `import java.util.*;
import java.io.Writer;
public class Bad {
  public static int cancelAllCountdowns(Iterator<Object> it, String tag){
    int n=0;
    while(it.hasNext()){
      UUID u=(UUID)it.next();
      if(tag!=null){ n+=5; }
      n+=consume(u);
    }
    Object o=tag; if(o!=null){ n+=o.hashCode()&7; } return n;
  }
  static int consume(UUID u){ return u==null?0:(u.hashCode()&15); }
  public static int checkUtf8(Iterator<Object> it, String tag){
    int n=0;
    while(it.hasNext()){
      byte[] b=(byte[])it.next();
      if(tag!=null){ n+=5; }
      if(isValidUtf8(b)){ n++; }
    }
    Object o=tag; if(o!=null){ n+=o.hashCode()&7; } return n;
  }
  static boolean isValidUtf8(byte[] b){ return b!=null && b.length>=0; }
  public static int getText(Iterator<Object> it, Writer w, String tag) throws Exception {
    int n=0;
    while(it.hasNext()){
      char[] cs=(char[])it.next();
      if(tag!=null){ n+=5; }
      w.write(cs);
      n+=cs.length;
    }
    Object o=tag; if(o!=null){ n+=o.hashCode()&7; } return n;
  }
}`;

// Structurally-safe reference/array methods: no incompatible slot reuse, so the
// dispatcher merge never widens below what a read needs. Must still flatten.
const SAFE = `import java.util.*;
public class Safe {
  public static int stringLoop(List<String> xs, String sep){
    int n=0;
    for(int i=0;i<xs.size();i++){
      String cur=xs.get(i);
      if(cur==null){ n+=1; } else { n+=cur.length(); }
      if(sep!=null){ n+=sep.length(); }
    }
    return n;
  }
  public static int intStateMachine(int[] arr,int k){
    int s=0;
    for(int i=0;i<arr.length;i++){ if((arr[i]&1)==0){ s+=arr[i]; } else { s-=k; } }
    if(s<0){ s=-s; } return s;
  }
}`;

async function selectorsFor(dir: string, cls: string): Promise<string> {
  const javapOut = (await run('javap', ['-p', '-s', '-cp', dir, cls])).stdout;
  const lines = javapOut.split(/\r?\n/);
  const out: string[] = [];
  let name = '';
  for (const line of lines) {
    if (!/descriptor:/.test(line) && /\(/.test(line) && /;|\)V|\)I|\)Z/.test(line)) {
      const sig = line.replace(/\(.*/, '').trim().split(/\s+/);
      name = sig[sig.length - 1] ?? '';
    } else {
      const d = /descriptor:\s*(\S+)/.exec(line);
      // Only the public entry points we want to attack; skip the static helpers.
      if (d && name && name !== cls && !['consume', 'isValidUtf8'].includes(name)) {
        out.push(`${cls} ${name} ${d[1]}`);
      }
    }
  }
  return out.join('\n') + '\n';
}

suite('bytecode frame/type correctness (regression for Paper VerifyError / R8)', () => {
  it('rolls back the exact UUID / byte[] / char[] cross-scope shapes and ships verifier-clean bytes', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-frame-'));
    await writeFile(join(dir, 'Bad.java'), BAD);
    await run('javac', ['-g', '--release', '17', '-d', join(dir, 'c'), join(dir, 'Bad.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'c'), '.']);
    const selFile = join(dir, 'sel.txt');
    await writeFile(selFile, await selectorsFor(join(dir, 'c'), 'Bad'));

    const outJar = join(dir, 'flat.jar');
    const stdout = await flatten(join(dir, 'app.jar'), outJar, 'cafebabe12345678', selFile);

    // Truthful metrics: all three unverifiable methods roll back, none flatten.
    const num = (re: RegExp) => Number(re.exec(stdout)?.[1] ?? '-1');
    expect(num(/considered=(\d+)/)).toBe(3);
    expect(num(/flattened=(\d+)/)).toBe(0);
    expect(num(/rolledBack=(\d+)/)).toBe(3);

    // The emitted class MUST pass the REAL JVM verifier (this is what regressed).
    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', outJar], { cwd: ext });
    // Load+verify Bad under -Xverify:all. A helper main forces verification.
    await writeFile(join(dir, 'V.java'), `public class V{public static void main(String[] a)throws Exception{Class.forName("Bad");System.out.println("LOADED");}}`);
    await run('javac', ['-cp', ext, '-d', ext, join(dir, 'V.java')]);
    const loaded = (await run('java', ['-Xverify:all', '-cp', ext, 'V'])).stdout.trim();
    expect(loaded).toBe('LOADED'); // no VerifyError

    // Rolled-back methods ship pristine: the class is byte-identical to input.
    const orig = readFileSync(join(dir, 'c', 'Bad.class'));
    const shipped = readFileSync(join(ext, 'Bad.class'));
    expect(Buffer.compare(orig, shipped)).toBe(0);
  }, 180_000);

  it('still flattens structurally-safe reference/array methods (fix is precise, not a blanket disable)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-frame-safe-'));
    await writeFile(join(dir, 'Safe.java'), SAFE);
    await run('javac', ['-g', '--release', '17', '-d', join(dir, 'c'), join(dir, 'Safe.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'c'), '.']);
    const selFile = join(dir, 'sel.txt');
    await writeFile(selFile, await selectorsFor(join(dir, 'c'), 'Safe'));

    const outJar = join(dir, 'flat.jar');
    const stdout = await flatten(join(dir, 'app.jar'), outJar, 'cafebabe12345678', selFile);
    const num = (re: RegExp) => Number(re.exec(stdout)?.[1] ?? '-1');
    expect(num(/flattened=(\d+)/)).toBeGreaterThanOrEqual(2);
    expect(num(/rolledBack=(\d+)/)).toBe(0);

    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', outJar], { cwd: ext });
    await writeFile(join(dir, 'V.java'), `public class V{public static void main(String[] a)throws Exception{Class.forName("Safe");System.out.println("LOADED");}}`);
    await run('javac', ['-cp', ext, '-d', ext, join(dir, 'V.java')]);
    const loaded = (await run('java', ['-Xverify:all', '-cp', ext, 'V'])).stdout.trim();
    expect(loaded).toBe('LOADED');

    // Safe methods were genuinely transformed (not identical to the original).
    const orig = readFileSync(join(dir, 'c', 'Safe.class'));
    const shipped = readFileSync(join(ext, 'Safe.class'));
    expect(Buffer.compare(orig, shipped)).not.toBe(0);
  }, 180_000);
});
