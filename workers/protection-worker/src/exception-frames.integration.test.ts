import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

/**
 * Regression suite for exception-handler / control-flow FRAME correctness across
 * the whole Bastion transformation pipeline (task item 10).
 *
 * Each synthetic class pairs a transformable method (flattened / reordered /
 * virtualized) with methods exercising every exception + control-flow shape:
 * catch(Throwable/Exception/RuntimeException), custom + multi-catch, nested
 * try/catch, try/finally, try/catch inside loops and vice-versa, switch inside
 * try, branches around handlers, multiple returns, synchronized, arrays,
 * long/double, null merges, lambdas/invokedynamic, constructors, and static
 * initializers.
 *
 * The invariant: after the pipeline transforms these classes, EVERY class must
 * still pass the REAL JVM verifier (`java -Xverify:all`) — in particular the
 * untouched exception handlers must keep verifier-valid frames (no
 * "Object is not assignable to Throwable" at a handler entry).
 *
 * REQUIRES the built string-protector.jar + a JDK; skips otherwise.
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

const CORPUS = `import java.util.*;
import java.util.concurrent.*;
public class Corpus {
  // ---- transformable workhorses (no try/catch): give the passes real targets ----
  public static int loopMath(int[] a, int k){
    int s=0;
    for(int i=0;i<a.length;i++){ if((a[i]&1)==0){ s+=a[i]; } else { s-=k; } }
    if(s<0){ s=-s; } return s*31+7;
  }
  public static int branchy(int x, int y){
    int r=0;
    if(x>y){ r=x-y; } else if(x<y){ r=y-x; } else { r=0; }
    switch(r%3){ case 0: r+=1; break; case 1: r+=2; break; default: r+=3; }
    while(r>100){ r-=50; }
    return r;
  }

  // ---- exception shapes (must survive untouched) ----
  static class Custom extends RuntimeException { Custom(String m){ super(m);} }

  public int catchThrowable(List<Object> in, String tag){
    int n=0;
    try { for(int i=0;i<in.size();i++){ Object o=in.get(i); if(o!=null) n+=o.hashCode()&7; } }
    catch (Throwable t){ n=-1; throw new RuntimeException(tag, t); }
    return n;
  }
  public int catchException(String s){
    try { return Integer.parseInt(s); } catch (Exception e){ return -1; }
  }
  public int catchRuntime(Map<String,Integer> m, String k){
    try { return m.get(k); } catch (RuntimeException e){ return 0; }
  }
  public int customAndMulti(int x){
    try {
      if(x<0) throw new Custom("neg");
      if(x==0) throw new IllegalStateException("zero");
      return 10/x;
    } catch (Custom | IllegalStateException e){ return -1; }
    catch (ArithmeticException e){ return -2; }
  }
  public int nested(int x){
    int r=0;
    try { try { r=100/x; } catch (ArithmeticException e){ r=-1; } }
    catch (Throwable t){ r=-2; } finally { r+=7; }
    return r;
  }
  public int tryFinally(java.io.Closeable c) throws Exception {
    int n=0;
    try { n++; } finally { if(c!=null) c.close(); }
    return n;
  }
  public int tryCatchInLoop(List<String> xs){
    int n=0;
    for(String x: xs){ try { n+=Integer.parseInt(x); } catch (NumberFormatException e){ n--; } }
    return n;
  }
  public int loopInTryCatch(int[] a){
    try { int s=0; for(int v: a){ s+=v; if(s>1000) throw new IllegalStateException(); } return s; }
    catch (IllegalStateException e){ return -1; }
  }
  public int switchInTry(int x){
    try { switch(x){ case 1: return 10; case 2: return 20/(x-2); default: return 0; } }
    catch (ArithmeticException e){ return -1; }
  }
  public synchronized int syncMethod(int a, int b){ int s=0; for(int i=0;i<a;i++) s+=b; return s; }
  public int monitor(Object lock, int x){ synchronized(lock){ return x*2; } }

  // ---- data-shape coverage ----
  public long longDouble(long a, double b){ double s=b; for(int i=0;i<3;i++) s+=a*1.5; return (long)s ^ a; }
  public Object nullMerge(boolean f, String s){ Object o = f ? s : null; if(o==null) return "x"; return o; }
  public int arrays(int[][] g){ int s=0; for(int[] row: g){ for(int v: row) s+=v; } return s; }
  public Runnable lambda(int base){ return () -> System.out.println(base); }
  public int invokeDynamic(List<String> xs){ return (int) xs.stream().filter(s -> s.length()>0).count(); }

  // ---- constructor + static initializer ----
  static final int TABLE;
  static { int t=0; for(int i=0;i<8;i++) t+=i*i; TABLE=t; }
  final int seed;
  public Corpus(){ this(7); }
  public Corpus(int s){ int acc=0; for(int i=0;i<s;i++) acc+=i; this.seed=acc; }

  public static void main(String[] a){ System.out.println("ok"+TABLE); }
}`;

async function selectorsFor(dir: string, cls: string): Promise<string> {
  const javapOut = (await run('javap', ['-p', '-s', '-cp', dir, cls])).stdout;
  const lines = javapOut.split(/\r?\n/);
  const out: string[] = [];
  let name = '';
  for (const line of lines) {
    if (!/descriptor:/.test(line) && /\(/.test(line) && /;|\)V|\)I|\)J|\)Z/.test(line)) {
      const sig = line.replace(/\(.*/, '').trim().split(/\s+/);
      name = sig[sig.length - 1] ?? '';
    } else {
      const d = /descriptor:\s*(\S+)/.exec(line);
      if (d && name && name !== cls) out.push(`${cls} ${name} ${d[1]}`);
    }
  }
  return out.join('\n') + '\n';
}

async function extractAndVerify(dir: string, outJar: string, cls: string): Promise<void> {
  const ext = join(dir, `ext-${Math.random().toString(36).slice(2)}`);
  await mkdir(ext, { recursive: true });
  await run('jar', ['xf', outJar], { cwd: ext });
  await writeFile(
    join(dir, 'V.java'),
    `public class V{public static void main(String[] a)throws Exception{Class.forName("${cls}",true,V.class.getClassLoader());System.out.println("LOADED");}}`,
  );
  await run('javac', ['-cp', ext, '-d', ext, join(dir, 'V.java')]);
  const loaded = (await run('java', ['-Xverify:all', '-cp', ext, 'V'])).stdout.trim();
  expect(loaded).toBe('LOADED'); // real JVM verifier accepts every class — no VerifyError
}

suite('exception-handler frame correctness across the full pipeline', () => {
  it('flattens/reorders/virtualizes workhorse methods while every exception shape stays verifiable', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-exc-'));
    await writeFile(join(dir, 'Corpus.java'), CORPUS);
    await run('javac', ['-g', '--release', '17', '-d', join(dir, 'c'), join(dir, 'Corpus.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'c'), '.']);
    const selFile = join(dir, 'sel.txt');
    await writeFile(selFile, await selectorsFor(join(dir, 'c'), 'Corpus'));

    const cp = await classpath();
    const seed = 'cafebabe12345678';

    // Chain: flatten -> advanced-ir -> virtualize, each fed by the previous output.
    const flat = join(dir, 'flat.jar');
    await run('java', ['-cp', cp, 'dev.bastion.flatten.Flattening', join(dir, 'app.jar'), flat, seed, selFile]);
    await extractAndVerify(dir, flat, 'Corpus');

    const ir = join(dir, 'ir.jar');
    await run('java', ['-cp', cp, 'dev.bastion.ir.AdvancedIR', flat, ir, seed, selFile]);
    await extractAndVerify(dir, ir, 'Corpus');

    const virt = join(dir, 'virt.jar');
    await run('java', ['-cp', cp, 'dev.bastion.vm.Virtualize', ir, virt, seed]);
    await extractAndVerify(dir, virt, 'Corpus');

    // Final whole-jar verification tool must PASS the fully-transformed artifact.
    const jv = await run('java', ['-cp', cp, 'dev.bastion.verify.JarVerifier', virt]);
    expect(jv.stdout).toContain('jar-verify: OK');
  }, 300_000);

  it('preserves the catch(Throwable) handler frame byte-identically when a sibling method is flattened', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-exc-frame-'));
    await writeFile(join(dir, 'Corpus.java'), CORPUS);
    await run('javac', ['-g', '--release', '17', '-d', join(dir, 'c'), join(dir, 'Corpus.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'c'), '.']);
    // Flatten ONLY the workhorse methods; catchThrowable must be untouched.
    await writeFile(join(dir, 'sel.txt'), 'Corpus branchy (II)I\nCorpus loopMath ([II)I\n');

    const cp = await classpath();
    const flat = join(dir, 'flat.jar');
    const stdout = (
      await run('java', ['-cp', cp, 'dev.bastion.flatten.Flattening', join(dir, 'app.jar'), flat, 'cafebabe12345678', join(dir, 'sel.txt')])
    ).stdout;
    expect(Number(/flattened=(\d+)/.exec(stdout)?.[1] ?? '0')).toBeGreaterThanOrEqual(1);

    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', flat], { cwd: ext });

    // The untouched handler's StackMapTable must still type the handler stack as
    // Throwable — this is the exact frame that regressed to Object.
    const frames = (await run('javap', ['-v', '-p', '-cp', ext, 'Corpus'])).stdout;
    const handlerSection = /int catchThrowable[\s\S]*?(?=\n  \S.*\(|\Z)/.exec(frames)?.[0] ?? '';
    expect(handlerSection).toContain('stack = [ class java/lang/Throwable ]');

    await extractAndVerify(dir, flat, 'Corpus');
  }, 180_000);
});
