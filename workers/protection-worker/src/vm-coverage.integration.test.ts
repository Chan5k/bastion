import { execFile } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

/**
 * Coverage-expansion tests for the VM: the equivalence-gated PRIMITIVE engine
 * (long/float/double full-method virtualization) and PARTIAL (region) virtualization
 * of pure-primitive computational regions inside methods that also call APIs.
 *
 * Every test proves semantics are preserved (original recomputed vs protected,
 * executed) AND that the protected class passes the real JVM verifier (-Xverify:all,
 * the same gate Paper applies at load time). Requires the built tool + JDK.
 */
const run = promisify(execFile);
const HOME = process.env.STRING_PROTECTOR_HOME ?? 'tools/string-protector';
const jarPath = join(HOME, 'string-protector.jar');
const suite = existsSync(jarPath) ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';
const sha = (p: string) => createHash('sha256').update(readFileSync(p)).digest('hex');

async function classpath(): Promise<string> {
  const libs = (await readdir(join(HOME, 'lib'))).filter((f) => f.endsWith('.jar')).map((f) => join(HOME, 'lib', f));
  return [jarPath, ...libs].join(sep);
}

// Pure-primitive methods spanning int/long/float/double, conversions, comparisons,
// loops and division (exceptions). These become eligible via the primitive engine.
const PRIM = `package com.acme;
public class Prim {
  public static long lmix(long a, long b){ long r=a; for(int i=0;i<8;i++){ r=r*31+b; r^=(r>>>7);} return r; }
  public static float fpoly(float x){ float r=0f; for(int i=0;i<5;i++){ r=r*x+((float)i-2f);} return r; }
  public static double dpoly(double x, double y){ double r=x; for(int i=0;i<6;i++){ r=r*0.5+y/(i+1);} return r; }
  public static int mixed(int a, long b, float c, double e){ long t=a+b; float f=c*2f; double d=e-f; return (int)(t ^ (long)d ^ (long)f); }
  public static long ldiv(long a, long b){ return a/b + a%b; }
  public static double conv(int a, long b, float c){ return (double)a + (double)b + (double)c + (double)(a*2); }
  public static long fib(int n){ long x=0,y=1; for(int i=0;i<n;i++){ long z=x+y; x=y; y=z; } return x; }
}`;

// Methods that MIX external/API calls (stand-ins here) with primitive regions.
const MIX = `package com.acme;
public class Mix {
  static int api(int x){ return x*2+1; }
  static long apiL(long x){ return x ^ 0x5555555555L; }
  static double apiD(double x){ return x + 1.5; }
  public static int m1(int a, int b){ int s=0; for(int i=0;i<10;i++){ s += a*i - b; } s=api(s); for(int i=0;i<5;i++){ s=s*3+i; } return s+api(a); }
  public static long m2(long a, int n){ long r=1; for(int i=0;i<n;i++){ r=r*31+a; } r=apiL(r); long q=(r>>>3); q=q*a-7; return q+apiL(q); }
  public static double m3(double x, int n){ double s=0.0; for(int i=0;i<n;i++){ s+=x/(i+1); } int t=api((int)s); double r=s*t+0.5; return r+apiD(r); }
  public static int m4(int a,int b){ int x=a*a+b*b-a*b; int y=api(x); int z=y*y-2*y+1; int w=api(z); return x+z+w; }
}`;

async function virtualize(dir: string, appJar: string, outJar: string, seed: string, reportPath?: string): Promise<string> {
  const args = ['-cp', await classpath()];
  if (reportPath) args.unshift(`-Dbastion.vm.report=${reportPath}`);
  args.push('dev.bastion.vm.Virtualize', appJar, outJar, seed);
  return (await run('java', args)).stdout;
}

async function report(path: string): Promise<any> {
  return JSON.parse(await readFile(path, 'utf8'));
}

async function loadUnderVerifier(dir: string, outJar: string, cls: string): Promise<void> {
  const ext = join(dir, 'ext-' + cls.replace(/\W/g, ''));
  await mkdir(ext, { recursive: true });
  await run('jar', ['xf', outJar], { cwd: ext });
  await writeFile(join(dir, 'V' + cls + '.java'),
    `public class V${cls}{public static void main(String[] a)throws Exception{Class.forName("com.acme.${cls}");System.out.println("OK");}}`);
  await run('javac', ['-cp', ext, '-d', ext, join(dir, 'V' + cls + '.java')]);
  const out = (await run('java', ['-Xverify:all', '-cp', ext, 'V' + cls])).stdout.trim();
  expect(out).toBe('OK');
}

suite('VM coverage expansion (primitive engine + partial virtualization)', () => {
  it('virtualizes pure long/float/double methods with exact semantics (primitive engine)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-prim-'));
    const src = join(dir, 'com', 'acme');
    await mkdir(src, { recursive: true });
    await writeFile(join(src, 'Prim.java'), PRIM);
    await run('javac', ['--release', '17', '-d', join(dir, 'classes'), join(src, 'Prim.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'classes'), '.']);

    const out = join(dir, 'v.jar');
    const rep = join(dir, 'rep.json');
    await virtualize(dir, join(dir, 'app.jar'), out, 'seedPrim', rep);
    const r = await report(rep);
    // Several methods must be virtualized via the equivalence-gated primitive path.
    const prim = r.methods.filter((m: any) => m.reason === 'equivalence_verified_primitive');
    expect(prim.length).toBeGreaterThanOrEqual(5);
    expect(r.fallback).toBe(0);

    await loadUnderVerifier(dir, out, 'Prim');

    // Runtime equivalence: recompute references and compare against the protected jar.
    await writeFile(join(dir, 'T.java'),
      `import java.lang.reflect.*; public class T { public static void main(String[] x) throws Exception {
        Class<?> c = Class.forName("com.acme.Prim");
        java.util.Random r = new java.util.Random(7); int bad=0;
        for (int i=0;i<4000;i++){
          long a=r.nextInt(100000)-50000, b=r.nextInt(100000)-50000; int n=r.nextInt(30);
          float f=(r.nextFloat()-0.5f)*100f; double d=(r.nextDouble()-0.5)*100;
          if((Long)c.getMethod("lmix",long.class,long.class).invoke(null,a,b) != refLmix(a,b)) bad++;
          if(Float.floatToIntBits((Float)c.getMethod("fpoly",float.class).invoke(null,f)) != Float.floatToIntBits(refFpoly(f))) bad++;
          if(Double.doubleToLongBits((Double)c.getMethod("dpoly",double.class,double.class).invoke(null,d,f)) != Double.doubleToLongBits(refDpoly(d,f))) bad++;
          if((Long)c.getMethod("fib",int.class).invoke(null,n) != refFib(n)) bad++;
          long bb = (b==0)?1:b;
          if((Long)c.getMethod("ldiv",long.class,long.class).invoke(null,a,bb) != (a/bb+a%bb)) bad++;
        }
        System.out.println("mismatches="+bad);
      }
      static long refLmix(long a,long b){ long r=a; for(int i=0;i<8;i++){ r=r*31+b; r^=(r>>>7);} return r; }
      static float refFpoly(float x){ float r=0f; for(int i=0;i<5;i++){ r=r*x+((float)i-2f);} return r; }
      static double refDpoly(double x,double y){ double r=x; for(int i=0;i<6;i++){ r=r*0.5+y/(i+1);} return r; }
      static long refFib(int n){ long x=0,y=1; for(int i=0;i<n;i++){ long z=x+y; x=y; y=z; } return x; }
      }`);
    await mkdir(join(dir, 't'), { recursive: true });
    await run('javac', ['-cp', out, '-d', join(dir, 't'), join(dir, 'T.java')]);
    const res = (await run('java', ['-cp', `${out}${sep}${join(dir, 't')}`, 'T'])).stdout;
    expect(res.trim()).toBe('mismatches=0');
  }, 180_000);

  it('partially virtualizes primitive regions inside API-calling methods with exact semantics', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-partial-'));
    const src = join(dir, 'com', 'acme');
    await mkdir(src, { recursive: true });
    await writeFile(join(src, 'Mix.java'), MIX);
    await run('javac', ['--release', '17', '-d', join(dir, 'classes'), join(src, 'Mix.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'classes'), '.']);

    const out = join(dir, 'v.jar');
    const rep = join(dir, 'rep.json');
    await virtualize(dir, join(dir, 'app.jar'), out, 'seedMix', rep);
    const r = await report(rep);
    // Partial virtualization must have fired on the mixed methods, with regions,
    // and nothing rolled back.
    expect(r.partialMethods).toBeGreaterThanOrEqual(3);
    expect(r.partialRegions).toBeGreaterThanOrEqual(4);
    expect(r.fallback).toBe(0);
    // The protected classes still invoke the API (external boundary stays JVM-side)
    // AND now call into the VM region engine.
    const ext = join(dir, 'ext');
    await mkdir(ext, { recursive: true });
    await run('jar', ['xf', out], { cwd: ext });
    const disasm = (await run('javap', ['-c', '-p', '-cp', ext, 'com.acme.Mix'])).stdout;
    expect(disasm).toContain('runRegion');
    expect(disasm).toContain('Method api'); // API call preserved as ordinary bytecode

    await loadUnderVerifier(dir, out, 'Mix');

    await writeFile(join(dir, 'T.java'),
      `import java.lang.reflect.*; public class T { public static void main(String[] x) throws Exception {
        Class<?> c = Class.forName("com.acme.Mix");
        java.util.Random r = new java.util.Random(5); int bad=0;
        for (int i=0;i<4000;i++){
          int a=r.nextInt(2000)-1000, b=r.nextInt(2000)-1000, n=r.nextInt(40);
          long la=r.nextInt(100000)-50000; double d=(r.nextDouble()-0.5)*100;
          if((Integer)c.getMethod("m1",int.class,int.class).invoke(null,a,b) != refM1(a,b)) bad++;
          if((Long)c.getMethod("m2",long.class,int.class).invoke(null,la,n) != refM2(la,n)) bad++;
          if(Double.doubleToLongBits((Double)c.getMethod("m3",double.class,int.class).invoke(null,d,n)) != Double.doubleToLongBits(refM3(d,n))) bad++;
          if((Integer)c.getMethod("m4",int.class,int.class).invoke(null,a,b) != refM4(a,b)) bad++;
        }
        System.out.println("mismatches="+bad);
      }
      static int api(int x){ return x*2+1; } static long apiL(long x){ return x ^ 0x5555555555L; } static double apiD(double x){ return x + 1.5; }
      static int refM1(int a,int b){ int s=0; for(int i=0;i<10;i++){ s += a*i - b; } s=api(s); for(int i=0;i<5;i++){ s=s*3+i; } return s+api(a); }
      static long refM2(long a,int n){ long r=1; for(int i=0;i<n;i++){ r=r*31+a; } r=apiL(r); long q=(r>>>3); q=q*a-7; return q+apiL(q); }
      static double refM3(double x,int n){ double s=0.0; for(int i=0;i<n;i++){ s+=x/(i+1); } int t=api((int)s); double r=s*t+0.5; return r+apiD(r); }
      static int refM4(int a,int b){ int x=a*a+b*b-a*b; int y=api(x); int z=y*y-2*y+1; int w=api(z); return x+z+w; }
      }`);
    await mkdir(join(dir, 't'), { recursive: true });
    await run('javac', ['-cp', out, '-d', join(dir, 't'), join(dir, 'T.java')]);
    const res = (await run('java', ['-cp', `${out}${sep}${join(dir, 't')}`, 'T'])).stdout;
    expect(res.trim()).toBe('mismatches=0');
  }, 180_000);

  it('is deterministic per seed and polymorphic across seeds for the new paths', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bastion-vmdet-'));
    const src = join(dir, 'com', 'acme');
    await mkdir(src, { recursive: true });
    await writeFile(join(src, 'Mix.java'), MIX);
    await run('javac', ['--release', '17', '-d', join(dir, 'classes'), join(src, 'Mix.java')]);
    await run('jar', ['cf', join(dir, 'app.jar'), '-C', join(dir, 'classes'), '.']);

    await virtualize(dir, join(dir, 'app.jar'), join(dir, 'a1.jar'), 'seedDet');
    await virtualize(dir, join(dir, 'app.jar'), join(dir, 'a2.jar'), 'seedDet');
    await virtualize(dir, join(dir, 'app.jar'), join(dir, 'b1.jar'), 'seedOther');
    const cls = async (jar: string) => {
      const e = join(dir, 'e' + jar.replace(/\W/g, ''));
      await mkdir(e, { recursive: true });
      await run('jar', ['xf', jar], { cwd: e });
      return join(e, 'com', 'acme', 'Mix.class');
    };
    expect(sha(await cls(join(dir, 'a1.jar')))).toBe(sha(await cls(join(dir, 'a2.jar'))));
    expect(sha(await cls(join(dir, 'b1.jar')))).not.toBe(sha(await cls(join(dir, 'a1.jar'))));
  }, 180_000);
});
