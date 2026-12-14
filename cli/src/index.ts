#!/usr/bin/env node
import { tmpdir } from 'node:os';
import { extname, join } from 'node:path';
import { loadConfig, saveConfig } from './config.js';
import { ApiClient, CliError } from './api-client.js';
import {
  downloadArtifacts,
  getBuild,
  getLogs,
  listProfiles,
  listProjects,
  protectFile,
} from './protect.js';

interface ParsedArgs {
  flags: Record<string, string | boolean>;
  positionals: string[];
}

function parseArgs(args: string[]): ParsedArgs {
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];
  for (let index = 0; index < args.length; index++) {
    const arg = args[index]!;
    if (!arg.startsWith('--')) {
      positionals.push(arg);
      continue;
    }
    const key = arg.slice(2);
    const next = args[index + 1];
    if (next && !next.startsWith('--')) {
      flags[key] = next;
      index++;
    } else flags[key] = true;
  }
  return { flags, positionals };
}

function stringFlag(flags: ParsedArgs['flags'], name: string): string | undefined {
  const value = flags[name];
  return typeof value === 'string' ? value : undefined;
}

function numberFlag(flags: ParsedArgs['flags'], name: string): number | undefined {
  const raw = stringFlag(flags, name);
  if (raw === undefined) return undefined;
  const value = Number(raw);
  if (!Number.isFinite(value)) throw new CliError(`--${name} must be a number.`);
  return value;
}

async function main(): Promise<void> {
  const [command, ...args] = process.argv.slice(2);
  const parsed = parseArgs(args);
  const cfg = loadConfig();
  const client = new ApiClient(cfg.apiUrl, cfg.apiKey);

  switch (command) {
    case 'login': {
      const apiUrl = stringFlag(parsed.flags, 'url') ?? cfg.apiUrl;
      const apiKey = stringFlag(parsed.flags, 'key') ?? process.env.BASTION_API_KEY;
      if (!apiKey)
        throw new CliError(
          'Provide --key <api-key>.',
          1,
          'Create a project-scoped key in the Bastion dashboard.',
        );
      saveConfig({ apiUrl, apiKey });
      console.log(`Saved Bastion credentials for ${apiUrl}.`);
      return;
    }
    case 'projects': {
      const projects = await listProjects(client);
      if (!projects.length) console.log('No projects found.');
      for (const project of projects)
        console.log(`${project.id}\t${project.name}\t${project.package_name ?? ''}`);
      return;
    }
    case 'profiles': {
      const projectId = parsed.positionals[0];
      if (!projectId) throw new CliError('Usage: bastion profiles <projectId>');
      const profiles = await listProfiles(client, projectId);
      if (!profiles.length) console.log('No protection profiles found.');
      for (const profile of profiles)
        console.log(`${profile.id}\t${profile.name}\t${profile.env ?? ''}`);
      return;
    }
    case 'protect': {
      const filePath = parsed.positionals[0];
      if (!filePath) throw new CliError('Usage: bastion protect <file> [options]');
      const output = stringFlag(parsed.flags, 'output') ?? inferOutput(filePath);
      if (!['aab', 'apk', 'jar'].includes(output))
        throw new CliError('--output must be one of: aab, apk, jar.');
      const wait = !parsed.flags['no-wait'];
      const failOnScore = numberFlag(parsed.flags, 'fail-on-score');
      if (failOnScore !== undefined && (failOnScore < 0 || failOnScore > 100)) {
        throw new CliError('--fail-on-score must be between 0 and 100.');
      }
      if (!wait && (parsed.flags.out || parsed.flags['fail-on-score'])) {
        throw new CliError('--out and --fail-on-score require --wait.');
      }
      await protectFile(client, filePath, {
        projectId: stringFlag(parsed.flags, 'project'),
        profileId: stringFlag(parsed.flags, 'profile'),
        output: output as 'aab' | 'apk' | 'jar',
        wait,
        outDir: stringFlag(parsed.flags, 'out'),
        failOnScore,
      });
      return;
    }
    case 'build': {
      const buildId = parsed.positionals[0];
      if (!buildId) throw new CliError('Usage: bastion build <id>');
      const result = await getBuild(client, buildId);
      const build = result.build;
      console.log(`Build ${build.id}: ${build.status}${build.stage ? ` (${build.stage})` : ''}`);
      if (build.error_message) console.log(`Error: ${build.error_message}`);
      for (const artifact of result.artifacts)
        console.log(`  ${artifact.id}\t${artifact.kind}\t${artifact.filename}`);
      if (['failed', 'cancelled'].includes(build.status)) process.exitCode = 2;
      return;
    }
    case 'logs': {
      const buildId = parsed.positionals[0];
      if (!buildId) throw new CliError('Usage: bastion logs <id>');
      for (const line of await getLogs(client, buildId))
        console.log(`[${line.stage ?? 'build'}] ${line.message}`);
      return;
    }
    case 'download': {
      const buildId = parsed.positionals[0];
      if (!buildId) throw new CliError('Usage: bastion download <buildId> [--out <dir>]');
      const result = await getBuild(client, buildId);
      if (result.build.status !== 'succeeded')
        throw new CliError(`Build ${result.build.status}; artifacts are not ready.`, 2);
      await downloadArtifacts(
        client,
        buildId,
        result.artifacts,
        stringFlag(parsed.flags, 'out') ?? '.',
        console.log,
      );
      return;
    }
    case 'analyze': {
      const jar = parsed.positionals[0];
      if (!jar) throw new CliError('Usage: bastion analyze <plugin.jar> --target minecraft');
      if (parsed.flags.target && parsed.flags.target !== 'minecraft')
        throw new CliError('Only --target minecraft is supported for local analysis.');
      const { printPluginAnalysis } = await import('./minecraft.js');
      await printPluginAnalysis(jar);
      return;
    }
    case 'test': {
      const jar = parsed.positionals[0];
      if (!jar)
        throw new CliError(
          'Usage: bastion test <plugin.jar> --target minecraft [--server <paper.jar>]',
        );
      const server = stringFlag(parsed.flags, 'server') ?? process.env.BASTION_MC_SERVER_JAR;
      const { runLocalLoadTest } = await import('./minecraft.js');
      await runLocalLoadTest(jar, server, join(tmpdir(), `bastion-mc-test-${Date.now()}`));
      return;
    }
    case undefined:
    case 'help':
    case '--help':
      printHelp();
      return;
    default:
      throw new CliError(
        `Unknown command: ${command}`,
        1,
        'Run `bastion help` to see available commands.',
      );
  }
}

function inferOutput(filePath: string): 'aab' | 'apk' | 'jar' {
  const extension = extname(filePath).toLowerCase();
  if (extension === '.jar' || extension === '.aar') return 'jar';
  if (extension === '.apk') return 'apk';
  return 'aab';
}

function printHelp(): void {
  console.log(`Bastion CLI

Usage:
  bastion login --url <api-url> --key <api-key>
  bastion projects
  bastion profiles <projectId>
  bastion protect <file> [--project <id>] [--profile <id>] [--output aab|apk|jar]
                         [--wait|--no-wait] [--out <dir>] [--fail-on-score <n>]
  bastion build <id>
  bastion logs <id>
  bastion download <buildId> [--out <dir>]

Environment:
  BASTION_API_URL and BASTION_API_KEY override ~/.bastion/config.json.
`);
}

main().catch((error: unknown) => {
  const err =
    error instanceof CliError
      ? error
      : new CliError(error instanceof Error ? error.message : String(error));
  console.error(`Error: ${err.message}`);
  if (err.suggestion) console.error(`Suggestion: ${err.suggestion}`);
  process.exit(err.exitCode);
});
