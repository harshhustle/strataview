/**
 * MCP tool input schemas must be ones the Anthropic API accepts: a client that gets one invalid schema drops that
 * tool, and without strataview_upsert an agent cannot write anything back.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TOOLS } from '../src/mcp.ts';

test('no tool schema uses the array form of items (tuples)', () => {
  const bad: string[] = [];
  const walk = (v: any, at: string) => {
    if (!v || typeof v !== 'object') return;
    if (Array.isArray(v.items)) bad.push(at);
    for (const [k, x] of Object.entries(v)) walk(x, `${at}.${k}`);
  };
  for (const t of TOOLS) walk(t.inputSchema, t.name);
  assert.deepEqual(bad, []);
});

test('strataview_upsert still describes change hunks as four integers', () => {
  const up: any = TOOLS.find((t) => t.name === 'strataview_upsert')!.inputSchema;
  const hunks = up.properties.bundle.properties.changes.properties.files.items.properties.hunks.anyOf.find((x: any) => x.type === 'array');
  assert.deepEqual([hunks.items.type, hunks.items.minItems, hunks.items.maxItems, hunks.items.items.type], ['array', 4, 4, 'integer']);
});
