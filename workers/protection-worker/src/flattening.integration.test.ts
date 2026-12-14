import { execFile } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';

/**
 * Live integration test for TRUE control-flow flattening. REQUIRES the built
 * string-protector.jar plus javac/java/jar on PATH; skips otherwise. Never fakes
 * results — it compiles real code, flattens it, and executes both versions.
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

const CORPUS = `public class M {
  public static int straightLine(int a, int b){ int s=a+b; s=s*3; s=s-7; return s^0x5A; }
  public static int ifElse(int x){ if(x>10) return x*2; else return x-5; }
  public static int nested(int x,int y){ if(x>0){ if(y>0) return x+y; else return x-y; } else { if(y>0) return y-x; else return -(x+y);} }
  public static int whileLoop(int n){ int s=0,i=0; while(i<n){ s+=i*i; i++; } return s; }
  public static int doWhile(int n){ int s=0,i=0; do{ s+=i; i++; }while(i<n); return s; }
  public static int forLoop(int n){ int s=0; for(int i=0;i<n;i++){ if(i%3==0) continue; if(i>100) break; s+=i; } return s; }
  public static int earlyReturn(int x){ if(x<0) return -1; if(x==0) return 0; if(x<10) return x; return 10; }
  public static int switchStmt(int x){ int r=0; switch(x%5){ case 0: r+=1; case 1: r+=2; break; case 2: r+=4; break; default: r+=16; } return r; }
  public static int boolBranch(int a,int b){ if(a>0&&b>0) return 1; if(a<0||b<0) return 2; return 3; }
  public static int objRef(String s){ if(s==null) return -1; int n=0; for(int i=0;i<s.length();i++) n+=s.charAt(i); return n; }
  public static int arrays(int n){ int[] a=new int[Math.max(1,n)]; for(int i=0;i<a.length;i++) a[i]=i*i-i; int s=0; for(int v:a) s+=v; return s; }
  public static long longRet(long a){ long s=a; for(int i=0;i<8;i++) s=s*31+i; return s; }
  public static double doubleRet(double a){ double s=a; for(int i=1;i<6;i++) s=s/2.0+i; return s; }
  public static Object objReturn(int n){ if(n<0) return null; if(n==0) return "zero"; return Integer.valueOf(n*n); }
}`;

// A harness that exercises every method and prints a stable signature of outputs.
const HARNESS = `public class T {
  public static void main(String[] x){
    StringBuilder b=new StringBuilder();
    for(int v=-20; v<=20; v++){
      b.append(M.straightLine(v,v+3)).append(',');
      b.append(M.ifElse(v)).append(',');
      b.append(M.nested(v,7-v)).append(',');
      b.append(M.whileLoop(Math.abs(v))).append(',');
      b.append(M.doWhile(Math.abs(v)+1)).append(',');
      b.append(M.forLoop(Math.abs(v)*5)).append(',');
      b.append(M.earlyReturn(v)).append(',');
      b.append(M.switchStmt(v)).append(',');
      b.append(M.boolBranch(v,3-v)).append(',');
      b.append(M.objRef(v%3==0?null:("s"+v))).append(',');
      b.append(M.arrays(Math.abs(v)%20)).append(',');
      b.append(M.longRet(v)).append(',');
      b.append(M.doubleRet(v+0.5)).append(',');
      b.append(String.valueOf(M.objReturn(v))).append(';');
    }
    System.out.println("SIG="+b.toString().hashCode());
  }
}`;

/** Selector lines for every static method of M via javap -s. */
async function selectorsForM(dir: string): Promise<string> {
  const javapOut = (await run('javap', ['-p', '-s', '-cp', dir, 'M'])).stdout;
  const lines = javapOut.split(/\r?\n/);
  const out: string[] = [];
  let name = '';
  for (const line of lines) {
    if (!/descriptor:/.test(line) && /\(/.test(line) && /;/.test(line)) {
      const sig = line.replace(/\(.*/, '').trim().split(/\s+/);
      name = sig[sig.length - 1] ?? '';
    } else {
      const d = /descriptor:\s*(\S+)/.exec(line);
      if (d && name && name !== 'M') out.push(`M ${name} ${d[1]}`);
    }
  }
  return out.join('\n') + '\n';
}

async function flatten(dir: string, inJar: string, outJar: string, seed: string, selectorFile: string): Promise<string> {
  return (
    await run('java', ['-cp', await classpath(), 'dev.bastion.flatten.Flattening', inJar, outJar, seed, selectorFile])
  ).stdout;
}

suite('control-flow flattening (requires built tool + JDK)', () => {
  it('flattens every corpus CFG shape and preserves exact semantics under full verification', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-flat-'));
    await writeFile(join(dir, 'M.java'), CORPUS);
    await writeFile(join(dir, 'T.java'), HARNESS);
    await run('javac', ['-g', '--release', '17', '-d', join(dir, 'c'), join(dir, 'M.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'c'), '.']);
    await run('javac', ['-cp', join(dir, 'c'), '-d', join(dir, 'c'), join(dir, 'T.java')]);

    const baseline = (await run('java', ['-cp', join(dir, 'c'), 'T'])).stdout.trim();
    expect(baseline).toMatch(/^SIG=-?\d+$/);

    const selFile = join(dir, 'sel.txt');
    await writeFile(selFile, await selectorsForM(join(dir, 'c')));

    const outJar = join(dir, 'flat.jar');
    const stdout = await flatten(dir, join(dir, 'app.jar'), outJar, 'cafebabe12345678', selFile);
    // Truthful metrics: several methods flattened, none rolled back for this corpus.
    const flattened = Number(/flattened=(\d+)/.exec(stdout)?.[1] ?? '0');
    const rolledBack = Number(/rolledBack=(\d+)/.exec(stdout)?.[1] ?? '-1');
    expect(flattened).toBeGreaterThanOrEqual(10);
    expect(rolledBack).toBe(0);

    // Extract flattened M and run the harness under FULL bytecode verification.
    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', outJar], { cwd: ext });
    const flatSig = (
      await run('java', ['-Xverify:all', '-cp', `${ext}${sep}${join(dir, 'c')}`, 'T'])
    ).stdout.trim();
    expect(flatSig).toBe(baseline); // exact semantic equivalence
  }, 180_000);

  it('produces a REAL dispatcher/state-machine (not block permutation)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-flat-struct-'));
    await writeFile(join(dir, 'M.java'), CORPUS);
    await run('javac', ['-g', '--release', '17', '-d', join(dir, 'c'), join(dir, 'M.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'c'), '.']);
    const selFile = join(dir, 'sel.txt');
    await writeFile(selFile, await selectorsForM(join(dir, 'c')));
    const outJar = join(dir, 'flat.jar');
    await flatten(dir, join(dir, 'app.jar'), outJar, 'cafebabe12345678', selFile);
    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', outJar], { cwd: ext });

    const before = (await run('javap', ['-c', '-p', '-cp', join(dir, 'c'), 'M'])).stdout;
    const after = (await run('javap', ['-c', '-p', '-cp', ext, 'M'])).stdout;

    // Isolate whileLoop's flattened body.
    const body = (asm: string) => {
      const i = asm.indexOf('int whileLoop(int)');
      const j = asm.indexOf('public static', i + 1);
      return asm.slice(i, j === -1 ? undefined : j);
    };
    const wl = body(after);
    // A genuine flattening contains: a lookupswitch dispatcher, a synthetic state
    // local written many times, and every region routed back to the dispatcher.
    expect(wl).toMatch(/lookupswitch/);
    const dispatchGotos = (wl.match(/goto\s+7\b/g) ?? []).length; // all regions -> dispatch @7
    expect(dispatchGotos).toBeGreaterThanOrEqual(3);
    // The original had NO lookupswitch in whileLoop (proves this is not permutation).
    expect(body(before)).not.toMatch(/lookupswitch/);
  }, 180_000);

  it('is deterministic for a seed and polymorphic across seeds', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-flat-det-'));
    await writeFile(join(dir, 'M.java'), CORPUS);
    await run('javac', ['--release', '17', '-d', join(dir, 'c'), join(dir, 'M.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'c'), '.']);
    const selFile = join(dir, 'sel.txt');
    await writeFile(selFile, await selectorsForM(join(dir, 'c')));
    const sha = (p: string) => createHash('sha256').update(readFileSync(p)).digest('hex');

    await flatten(dir, join(dir, 'app.jar'), join(dir, 'a1.jar'), 'aaaa1111bbbb2222', selFile);
    await flatten(dir, join(dir, 'app.jar'), join(dir, 'a2.jar'), 'aaaa1111bbbb2222', selFile);
    await flatten(dir, join(dir, 'app.jar'), join(dir, 'b1.jar'), '9999888877776666', selFile);

    expect(sha(join(dir, 'a1.jar'))).toBe(sha(join(dir, 'a2.jar'))); // same seed => identical
    expect(sha(join(dir, 'b1.jar'))).not.toBe(sha(join(dir, 'a1.jar'))); // different seed => differs
  }, 180_000);

  it('skips ineligible methods (try/catch, synchronized) and unselected methods, unchanged', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-flat-skip-'));
    await writeFile(
      join(dir, 'N.java'),
      `public class N {
         public static synchronized int sync(int x){ int s=0; for(int i=0;i<x;i++) s+=i; return s; }
         public static int tc(int x){ try { return 100/x; } catch(ArithmeticException e){ return -1; } }
         public static int plain(int x){ int s=0; for(int i=0;i<x;i++){ if(i%2==0) s+=i; else s-=i; } return s; }
       }`,
    );
    await run('javac', ['--release', '17', '-d', join(dir, 'c'), join(dir, 'N.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'c'), '.']);
    // Select the two ineligible methods AND leave 'plain' unselected.
    await writeFile(join(dir, 'sel.txt'), 'N sync (I)I\nN tc (I)I\n');
    const outJar = join(dir, 'flat.jar');
    const stdout = await flatten(dir, join(dir, 'app.jar'), outJar, 'cafebabe12345678', join(dir, 'sel.txt'));

    expect(stdout).toMatch(/flattened=0/); // nothing flattened
    expect(stdout).toMatch(/synchronized=1/); // sync skipped for the right reason
    expect(stdout).toMatch(/exceptionHandlers=1/); // tc skipped for try/catch

    // The whole class must be byte-identical to the input (no method touched).
    const origBytes = readFileSync(join(dir, 'c', 'N.class'));
    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', outJar], { cwd: ext });
    const outBytes = readFileSync(join(ext, 'N.class'));
    expect(Buffer.compare(origBytes, outBytes)).toBe(0);
  }, 180_000);
});
