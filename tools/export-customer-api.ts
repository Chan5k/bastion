import { readFileSync, writeFileSync } from 'node:fs';
import {
  customerOpenApi,
  customerOperations,
  CUSTOMER_PREFIX,
} from '../apps/api/src/lib/customer-contract.js';

const directory = new URL('../docs/api/', import.meta.url);
const catalog = [
  '# Customer API endpoints',
  '',
  'Every route below uses the `/api/v1` prefix. The last field is the required scope or authentication mode.',
  'Credential management and checkout use a dashboard session. Customer resources use bearer keys.',
  'Artifact and job routes use the existing Protect upload and build resource names.',
  'See [OpenAPI](OPENAPI.json) for parameters, schemas, and response codes.',
  '',
  ...customerOperations.map(
    ({ method, path, summary, access }) =>
      `- \`${method} ${CUSTOMER_PREFIX}${path.replace(/:(\w+)/g, '{$1}')}\` — ${summary} (${access}).`,
  ),
  '',
].join('\n');

const outputs = {
  'OPENAPI.json': `${JSON.stringify(customerOpenApi(), null, 2)}\n`,
  'ENDPOINTS.md': catalog,
};
for (const [name, contents] of Object.entries(outputs)) {
  const path = new URL(name, directory);
  if (process.argv.includes('--check')) {
    if (readFileSync(path, 'utf8') !== contents) {
      console.error(`docs/api/${name} is stale. Run npm run api:docs.`);
      process.exitCode = 1;
    }
  } else {
    writeFileSync(path, contents);
  }
}
