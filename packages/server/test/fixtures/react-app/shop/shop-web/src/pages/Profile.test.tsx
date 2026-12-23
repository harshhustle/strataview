import { test } from 'vitest';

test('profile', async () => {
  await fetch('/api/never-scanned');
});
