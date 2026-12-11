import test from 'node:test';
import assert from 'node:assert/strict';
import { getAllMatrixModules, queryMatrixModules } from './moduleMatrix';

test('moduleMatrix generates 2,800 distinct indexed technical modules across 10 tracks', () => {
  const all = getAllMatrixModules();
  assert.equal(all.length, 2800);
  const uniqueIds = new Set(all.map((m) => m.id));
  assert.equal(uniqueIds.size, 2800);
});

test('queryMatrixModules filters by track, query, and paginates accurately across emerging domains', () => {
  const mcpRes = queryMatrixModules({
    track: 'Emerging Tech & AI',
    difficulty: 'All',
    query: 'Rug-Pull',
    page: 1,
    pageSize: 12,
  });
  assert.equal(mcpRes.totalMatched, 7);
  assert.ok(mcpRes.items.every((m) => m.title.includes('MCP')));
  assert.ok(mcpRes.items.every((m) => m.targetHostId === 'llm-rag-api'));

  const page2 = queryMatrixModules({
    track: 'All',
    difficulty: 'All',
    query: '',
    page: 2,
    pageSize: 12,
  });
  assert.equal(page2.items.length, 12);
  assert.equal(page2.items[0].code.endsWith('0013'), true);
});
