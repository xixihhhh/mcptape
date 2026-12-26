import { spawn, type ChildProcess } from 'node:child_process';

export interface SpawnOptions {
  command: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
}

/**
 * Spawns an MCP stdio child process safely across macOS, Linux, and Windows.
 */
export function spawnMcpChild(opts: SpawnOptions): ChildProcess {
  const mergedEnv: NodeJS.ProcessEnv = {
    ...process.env,
    ...(opts.env ?? {}),
  };

  return spawn(opts.command, opts.args ?? [], {
    cwd: opts.cwd,
    env: mergedEnv,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
}

/**
 * Gracefully terminates a child process (stdin close -> SIGTERM -> SIGKILL fallback)
 * to ensure zero orphan child processes.
 */
export async function terminateChildGracefully(
  child: ChildProcess,
  graceMs = 1500
): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return;
  }

  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(killTimer);
      resolve();
    };

    child.once('exit', finish);
    child.once('close', finish);

    try {
      child.stdin?.end();
    } catch {
      // ignore
    }

    try {
      child.kill('SIGTERM');
    } catch {
      finish();
      return;
    }

    const killTimer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
      finish();
    }, graceMs);
    killTimer.unref();
  });
}
