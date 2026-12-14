import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { PRESETS } from '@bastion/shared';
import type { EngineContext } from '@bastion/protection-engine';
import { AndroidToolchain } from './toolchain.js';

/**
 * End-to-end acceptance test for the bytecode frame/type correctness fix.
 *
 * Builds a real app exercising the EXACT shapes that produced Paper VerifyErrors
 * and R8 "Invalid stack map table" failures — Iterator.next()->CHECKCAST UUID,
 * Object->CHECKCAST byte[]/char[], arrays, loops, branches, and a try/catch — and
 * runs it through the WHOLE worker toolchain with control-flow flattening,
 * virtualization, control-flow substitution, string encryption AND R8 all on.
 *
 * The protected jar must (a) survive R8 and (b) load + run under the JVM verifier
 * producing byte-identical output. Executing it on a stock JVM IS the verifier
 * gate that Paper applies at load time, so a green run is proof the malformed
 * frames are gone.
 *
 * Requires R8_JAR + STRING_PROTECTOR_HOME + a JDK.
 */
const run = promisify(execFile);
const R8 = process.env.R8_JAR;
const SP = process.env.STRING_PROTECTOR_HOME;
const enabled = !!R8 && existsSync(R8) && !!SP && existsSync(join(SP, 'string-protector.jar'));
const suite = enabled ? describe : describe.skip;
const sep = process.platform === 'win32' ? ';' : ':';

const APP = `package com.demo;
import java.util.*;
public class App {
  private static final String KEY = "sk_live_UNIT_SECRET_42";

  // Iterator.next() -> CHECKCAST UUID, read across a loop boundary; slot reused.
  static int cancelAll(Set<UUID> ids, Map<UUID,Integer> tasks, String tag){
    int n=0;
    Iterator<UUID> it = ids.iterator();
    while(it.hasNext()){
      UUID u = it.next();
      if(tag!=null){ n+=1; }
      Integer t = tasks.get(u);
      n += (t==null?0:t.intValue());
    }
    Object marker = tag;
    if(marker!=null){ n += marker.hashCode()&7; }
    return n;
  }

  // Object -> CHECKCAST byte[], read across a boundary; slot reused with Object.
  static int bytes(Object o, String tag){
    int n=0;
    Iterator<Object> it = Arrays.asList(o).iterator();
    while(it.hasNext()){
      byte[] b = (byte[]) it.next();
      if(tag!=null){ n+=1; }
      n += b.length + (b.length>0?b[0]:0);
    }
    Object x = tag;
    if(x!=null){ n += x.hashCode()&15; }
    return n;
  }

  // Object -> CHECKCAST char[], read across a boundary; slot reused with Object.
  static int chars(Object o, String tag){
    int n=0;
    Iterator<Object> it = Arrays.asList(o).iterator();
    while(it.hasNext()){
      char[] c = (char[]) it.next();
      if(tag!=null){ n+=1; }
      n += c.length + (c.length>0?c[0]:0);
    }
    Object x = tag;
    if(x!=null){ n += x.hashCode()&31; }
    return n;
  }

  static int guarded(int x){ try { return 100/x; } catch(ArithmeticException e){ return -1; } }

  public static void main(String[] a){
    Set<UUID> ids=new LinkedHashSet<UUID>();
    Map<UUID,Integer> tasks=new HashMap<UUID,Integer>();
    for(int i=0;i<5;i++){ UUID u=new UUID(i, i*7L); ids.add(u); tasks.put(u,i*3); }
    int s=cancelAll(ids,tasks,"t");
    s+=bytes("hi".getBytes(), "t");
    s+=chars("yo".toCharArray(), null);
    s+=guarded(4)+guarded(0);
    System.out.println(KEY.length()+":"+s);
  }
}`;

suite('protected plugin with UUID/byte[]/char[] shapes runs after flattening + R8', () => {
  it('builds through the full toolchain (flattening ON) and the protected jar loads and runs', async () => {
    const root = await mkdtemp(join(tmpdir(), 'bastion-frame-e2e-'));
    const inputDir = join(root, 'input');
    const outputDir = join(root, 'output');
    const src = join(root, 'src', 'com', 'demo');
    await mkdir(src, { recursive: true });
    await mkdir(inputDir, { recursive: true });
    await mkdir(outputDir, { recursive: true });
    await writeFile(join(src, 'App.java'), APP);
    // --release 17: matches real plugin targets and ASM's parseable range.
    await run('javac', ['--release', '17', '-d', join(root, 'classes'), join(src, 'App.java')]);
    await run('jar', ['cfe', join(inputDir, 'app.jar'), 'com.demo.App', '-C', join(root, 'classes'), '.']);

    const expected = (await run('java', ['-jar', join(inputDir, 'app.jar')])).stdout.trim();
    expect(expected).toMatch(/^\d+:-?\d+$/);

    const base = PRESETS.maximum;
    const ctx: EngineContext = {
      workspaceDir: root,
      inputDir,
      outputDir,
      // Force the flattening pass ON — this is the transform that produced the
      // malformed frames; the fix must keep the artifact verifiable and runnable.
      config: { ...base, code: { ...base.code, controlFlowFlattening: true } },
      log: async () => {},
    };

    const tc = new AndroidToolchain({
      r8Jar: R8,
      androidJar: process.env.ANDROID_JAR,
      javaHome: process.env.JAVA_HOME,
      stringProtectorHome: SP,
      minApi: 24,
    });

    const outcome = await tc.runProtection(ctx, '');

    // R8 succeeded and produced a JVM artifact.
    const protectedJar = outcome.artifacts.protected_jar!;
    expect(existsSync(protectedJar)).toBe(true);

    // The protected app must load under the JVM verifier and run identically.
    // -Xverify:all forces full verification of every class before execution —
    // the same check Paper performs at plugin load time.
    const { stdout } = await run('java', [
      '-Xverify:all',
      '-cp',
      `${protectedJar}${sep}${join(root, 'run')}`,
      'com.demo.App',
    ]).catch(async () => run('java', ['-Xverify:all', '-jar', protectedJar]));
    expect(stdout.trim()).toBe(expected);
  }, 240_000);
});
