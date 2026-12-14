import { mkdtemp, readFile, writeFile, readdir, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, join, delimiter } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
const run = promisify(execFile);
async function main() {
  const home = await mkdtemp(join(tmpdir(), 'aegis-foundation-'));
  const fixture = `public class Comparison {
    interface Transform { String apply(String s); }
    static class Base { String work(String s) { return s; } }
    static final class Derived extends Base implements Transform { public String apply(String s) {return work(s);} }
    static String route(String s,int x) { try { switch(x) {case 0:return s;case 3:return s+"x";default:return s.trim();} } catch(RuntimeException ex) { return "failed"; } }
    public static void main(String[] args) { Transform t = new Derived(); Runnable lambda=()->System.out.println(t.apply(route(args[0],args.length)));lambda.run(); }
  }`;
  try {
    await writeFile(join(home, 'Comparison.java'), fixture);
    const env = {
      PATH: process.env.PATH,
      TEMP: home,
      TMP: home,
      ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
    };
    await run(
      'javac',
      ['-proc:none', '-g', '--release', '17', '-d', home, join(home, 'Comparison.java')],
      { env, timeout: 30_000, windowsHide: true },
    );
    const files = (await readdir(home)).filter((f) => f.endsWith('.class')).sort();
    const manifest = files
      .map(
        (f) =>
          Buffer.from(f).toString('base64') + '\t' + Buffer.from(join(home, f)).toString('base64'),
      )
      .join('\n');
    await writeFile(join(home, 'manifest.txt'), manifest);
    const hash = createHash('sha256').update(fixture).digest('hex');
    const asmCp = [
      resolve('tools/aegis-analyzer/aegis-analyzer.jar'),
      resolve('tools/sentinel-analyzer/lib/*'),
    ].join(delimiter);
    const sootCp = [
      resolve('tools/aegis-foundation/target/classes'),
      (await readFile('tools/aegis-foundation/classpath.txt', 'utf8')).trim(),
    ].join(delimiter);
    const samples = [];
    for (let i = 0; i < 3; i++) {
      for (const producer of ['asm', 'sootup']) {
        const start = performance.now();
        const args =
          producer === 'asm'
            ? ['-cp', asmCp, 'bastion.aegis.Main', join(home, 'manifest.txt'), hash]
            : ['-cp', sootCp, 'bastion.aegis.SootPrototype', home];
        try {
          const result = await run('java', ['-Xmx384m', ...args], {
            env,
            timeout: 30_000,
            maxBuffer: 16 * 1024 ** 2,
            windowsHide: true,
          });
          const stats =
            producer === 'asm'
              ? JSON.parse(result.stderr.trim().split(/\r?\n/).at(-1)!)
              : JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1)!);
          const ir = producer === 'asm' ? JSON.parse(result.stdout) : null;
          samples.push({
            iteration: i,
            producer,
            processMs: performance.now() - start,
            ...stats,
            ...(ir
              ? {
                  exceptionalEdges: ir.methods.reduce(
                    (s: number, m: { edges: { kind: string }[] }) =>
                      s + m.edges.filter((e) => e.kind === 'exception').length,
                    0,
                  ),
                  unknowns: ir.unknowns,
                }
              : {}),
          });
        } catch (error) {
          samples.push({
            iteration: i,
            producer,
            error: error instanceof Error ? error.message.slice(0, 2000) : 'failed',
          });
        }
      }
    }
    await mkdir('artifacts/aegis-foundation', { recursive: true });
    const summary = {
      fixture,
      fixtureHash: hash,
      classes: files,
      java: (await run('java', ['-version'], { env, windowsHide: true })).stderr,
      scope:
        'Three fresh JVM imports of the same four-class development fixture. ASM instruction nodes and Jimple statements are different units. Not a representative workload or a vulnerability-tool comparison.',
      memory:
        'usedHeapBytes is end-of-import JVM heap use, not peak heap or RSS. Process runtime includes JVM startup. No warm-up claim.',
      samples,
    };
    await writeFile('artifacts/aegis-foundation/summary.json', JSON.stringify(summary, null, 2));
    console.log(JSON.stringify(summary, null, 2));
    if (samples.some((s) => 'error' in s)) process.exitCode = 1;
  } finally {
    await rm(home, { recursive: true, force: true });
  }
}
main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
