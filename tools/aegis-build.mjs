import { spawnSync } from 'node:child_process';
import process from 'node:process';
import { mkdirSync } from 'node:fs';
import { fileURLToPath, URL } from 'node:url';
import { resolve, join } from 'node:path';
const root = fileURLToPath(new URL('../', import.meta.url));
const home = resolve(root, 'tools/aegis-analyzer');
mkdirSync(join(home, 'out'), { recursive: true });
for (const [command, args] of [
  [
    'javac',
    [
      '--release',
      '17',
      '-cp',
      resolve(root, 'tools/sentinel-analyzer/lib/*'),
      '-d',
      join(home, 'out'),
      join(home, 'src/bastion/aegis/Main.java'),
    ],
  ],
  ['jar', ['--create', '--file', join(home, 'aegis-analyzer.jar'), '-C', join(home, 'out'), '.']],
]) {
  const result = spawnSync(command, args, { stdio: 'inherit', windowsHide: true });
  if (result.status !== 0) process.exit(result.status ?? 1);
}
