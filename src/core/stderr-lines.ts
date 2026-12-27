import type { Readable } from 'node:stream';

// Match complete lines so a token split across UTF-8 chunks is still redacted.
export function readStderrLines(stream: Readable | null | undefined, emit: (line: string) => void) {
  if (!stream) return;
  let pending = '';
  let oversized = false;
  const flush = () => {
    const value = oversized ? '[REDACTED:LONG_STDERR_LINE]' : pending.trimEnd();
    if (value) emit(value);
    pending = '';
    oversized = false;
  };
  stream.setEncoding('utf8');
  stream.on('data', (chunk: string) => {
    const parts = chunk.split('\n');
    for (const [i, part] of parts.entries()) {
      if (i) flush();
      if (pending.length + part.length > 64 * 1024) oversized = true;
      if (!oversized) pending += part;
    }
  });
  stream.once('end', flush);
}
