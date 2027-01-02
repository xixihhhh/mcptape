import { runGuardProxy, type GuardProxyOptions } from '../guard/proxy.js';

export type GuardCommandOptions = GuardProxyOptions;

export async function runGuardCommand(opts: GuardCommandOptions): Promise<number> {
  return await runGuardProxy(opts);
}
