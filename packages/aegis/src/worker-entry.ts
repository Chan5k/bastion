import { importArtifact } from './frontend.js';
import { analyze } from './engine.js';
import { verifySelective } from './symbolic.js';

// Dedicated process: no application credentials and no customer code execution.
const controller = new AbortController();
let started = false;
process.on(
  'message',
  async (message: {
    kind: string;
    bytes?: Buffer;
    inputKind?: 'source' | 'jar' | 'minecraft';
    timeoutMs?: number;
  }) => {
    if (message.kind === 'cancel') {
      controller.abort();
      return;
    }
    if (message.kind !== 'scan' || started || !message.bytes || !message.inputKind) return;
    started = true;
    try {
      const program = await importArtifact(message.bytes, {
        kind: message.inputKind,
        timeoutMs: message.timeoutMs,
        signal: controller.signal,
      });
      process.send?.({ kind: 'checkpoint', program });
      const report = await verifySelective(
        analyze(program, {
          signal: controller.signal,
          policy: { deadlineMs: message.timeoutMs ?? 30_000 },
        }),
        program,
        controller.signal,
      );
      process.send?.(
        {
          kind: 'result',
          report,
          nodePeakRssBytes: process.resourceUsage().maxRSS * 1024,
        },
        () => process.exit(0),
      );
    } catch (error) {
      process.send?.(
        {
          kind: 'failure',
          code: controller.signal.aborted
            ? 'cancelled'
            : error instanceof Error &&
                'code' in error &&
                error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'
              ? 'parser_output_budget'
              : error instanceof Error &&
                  'code' in error &&
                  typeof error.code === 'string' &&
                  /^[a-z_]+$/.test(error.code)
                ? error.code
                : 'frontend_failed',
        },
        () => process.exit(1),
      );
    }
  },
);
