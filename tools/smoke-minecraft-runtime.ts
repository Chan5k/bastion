import assert from 'node:assert/strict';
import { copyFile, mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { networkInterfaces, tmpdir } from 'node:os';
import { join } from 'node:path';
import { runServerLoadTest } from '@bastion/minecraft-analyzer';

async function main() {
  assert(
    Object.values(networkInterfaces()).every((addresses) =>
      addresses?.every((address) => address.internal),
    ),
    'Run the Paper fixture in a disposable container with --network none.',
  );
  const root = await mkdtemp(join(tmpdir(), 'bastion-paper-release-'));
  try {
    for (const name of ['original', 'protected']) {
      const workDir = join(root, name);
      await mkdir(join(workDir, 'cache'), { recursive: true });
      await copyFile('/paper/mojang.jar', join(workDir, 'cache', 'mojang_1.20.jar'));
      const result = await runServerLoadTest({
        serverJar: '/paper/paper.jar',
        serverCacheDir: join(workDir, 'servers'),
        jdkCacheDir: join(workDir, 'jdks'),
        targetMinecraftVersion: '1.20',
        requiredJavaVersion: 17,
        pluginJar: `/fixtures/release-${name}.jar`,
        pluginName: 'BastionReleaseFixture',
        workDir,
        timeoutMs: 90_000,
      });
      assert.equal(result.status, 'passed', `${name}: ${result.detail}`);
      const runtimeLog = await readFile(join(workDir, 'logs', 'latest.log'), 'utf8');
      assert.match(runtimeLog, /BASTION_RELEASE_FIXTURE_ENABLED 16/);
      console.log(`Paper 1.20 enabled the ${name} fixture in the network-disabled container.`);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

void main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'Paper smoke test failed.');
  process.exitCode = 1;
});
