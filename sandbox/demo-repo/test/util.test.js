import test from 'node:test';
import assert from 'node:assert/strict';
import { add, formatDue } from '../src/util.js';

test('add sums two numbers', () => {
  assert.equal(add(2, 3), 5);
});

test('formatDue formats a UTC deadline as a local date', () => {
  assert.equal(formatDue(new Date('2026-11-30T00:00:00Z')), '2026-11-30');
});

test('add handles zero', () => {
  assert.equal(add(0, 0), 0);
});
