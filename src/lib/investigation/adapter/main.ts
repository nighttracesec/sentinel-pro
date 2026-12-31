/**
 * Sentinel: Investigation gateway — MCP stdio entry point.
 *
 * Runs the local adapter as a stdio MCP server for agent hosts (Claude, etc.).
 * The credential is an environment variable owned by THIS process — the AI
 * never sees, reads or forwards it. Point the host at:
 *
 *   npx tsx src/lib/investigation/adapter/main.ts
 *
 * with SENTINEL_INVESTIGATION_TOKEN and SENTINEL_INVESTIGATION_BASE_URL set.
 */
import readline from 'readline';
import { ADAPTER_TOOLS } from './contract';
import { createTransport } from './transport';
import { createMcpServer } from './server';

const token = process.env.SENTINEL_INVESTIGATION_TOKEN ?? '';
const baseUrl = process.env.SENTINEL_INVESTIGATION_BASE_URL ?? 'http://localhost:3000';

if (!token) {
  console.error('SENTINEL_INVESTIGATION_TOKEN is required to start the adapter.');
  process.exit(1);
}

const server = createMcpServer({
  tools: ADAPTER_TOOLS,
  invoke: createTransport({ token, baseUrl }).invoke,
});

const input = readline.createInterface({ input: process.stdin });
input.on('line', async (line: string) => {
  const output = await server.handleLine(line);
  if (output) process.stdout.write(output);
});
input.on('error', () => {
  process.exit(1);
});
