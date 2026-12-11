import { useEffect, useState } from 'react';
import { startPoll } from './poll.js';

export function usePoll(path, intervalMs, active = true) {
  const [result, setResult] = useState({ data: null, error: '', loading: true });
  useEffect(() => {
    if (!active || !path) return undefined;
    return startPoll(path, intervalMs, ({ data, error }) => setResult({ data, error, loading: false }));
  }, [path, intervalMs, active]);
  return result;
}
