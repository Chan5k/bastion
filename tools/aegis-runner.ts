import { resolve } from 'node:path';
import { DockerRunner } from '../packages/aegis/src/docker-runner.js';
import { createRunnerServer } from '../packages/aegis/src/runner-service.js';
import { readFile } from 'node:fs/promises';
import { verifyReleaseManifest } from '../packages/aegis/src/release.js';
async function main() {
  if (process.env.NODE_ENV === 'production') {
    if (
      !process.env.AEGIS_RELEASE_MANIFEST ||
      !process.env.AEGIS_RELEASE_TRUST_KEYS ||
      !process.env.AEGIS_RELEASE_PROOF_ROOT
    )
      throw new Error('authenticated_release_configuration_required');
    const decision = await verifyReleaseManifest(
      process.env.AEGIS_RELEASE_PROOF_ROOT,
      JSON.parse(await readFile(process.env.AEGIS_RELEASE_MANIFEST, 'utf8')),
      {
        trustedKeys: JSON.parse(await readFile(process.env.AEGIS_RELEASE_TRUST_KEYS, 'utf8')),
        containerImage: process.env.AEGIS_RUNNER_IMAGE ?? '',
      },
    );
    if (!decision.productionReady) {
      console.error(
        JSON.stringify({ event: 'aegis_release_gate_blocked', blockers: decision.blockers }),
      );
      throw new Error('production_release_gate_failed');
    }
  }
  const runner = new DockerRunner({
    root: resolve(process.env.AEGIS_RUNNER_WORKSPACE ?? 'data/aegis-jobs'),
    image: process.env.AEGIS_RUNNER_IMAGE ?? 'bastion-aegis-research:local',
    production: process.env.NODE_ENV === 'production',
  });
  await runner.recover();
  const server = createRunnerServer(runner, process.env.SENTINEL_AEGIS_RUNNER_TOKEN ?? '');
  const timer = setInterval(() => {
    runner.recover().catch(() => console.error('aegis_orphan_recovery_failed'));
  }, 60000);
  timer.unref();
  server.listen(
    Number(process.env.AEGIS_RUNNER_PORT ?? 4300),
    process.env.AEGIS_RUNNER_BIND ?? '127.0.0.1',
    () => console.log(JSON.stringify({ event: 'aegis_runner_ready' })),
  );
  const close = () => {
    clearInterval(timer);
    server.close();
  };
  process.once('SIGINT', close);
  process.once('SIGTERM', close);
}
main().catch(() => {
  console.error('aegis_runner_start_failed');
  process.exitCode = 1;
});
