import type { TapeRecord } from '../types.js';
import { redactRecord } from './tape.js';
import { redactString, type CustomRule } from './redact.js';

const LAYERS = ['wire-tools', 'mcp-tools', 'client-tools', 'template', 'rendered'] as const;
type Layer = typeof LAYERS[number];
type Snapshot = unknown[];
type Timeline = Record<Layer, Snapshot[]>;
const NO_BILLING = '无账单证据，不估算美元差异。No billing evidence. No dollar estimate.';

export interface PrefixChange {
  layer: Layer;
  snapshotIndex: number;
  index: number;
  kind: 'order' | 'name' | 'added' | 'removed' | 'newline' | 'field' | 'key-order';
  field: string;
  /** Offset in the first differing field, measured in UTF-8 bytes. */
  byteOffset: number;
  leftTool?: string;
  rightTool?: string;
}

function object(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function extract(records: TapeRecord[], rules: readonly CustomRule[]): Timeline {
  const layers: Timeline = { 'wire-tools': [], 'mcp-tools': [], 'client-tools': [], template: [], rendered: [] };
  for (const raw of records) {
    const record = redactRecord(raw, rules);
    const payload = object(record.payload);
    const result = object(payload.result);
    const params = object(payload.params);
    const prefix = object(record.meta?.prefix);
    // Keep upstream declarations separate from the delivered, possibly compressed or sorted list.
    if (Array.isArray(record.wireTools)) layers['wire-tools'].push(record.wireTools);
    if (Array.isArray(result.tools) && (!record.method || record.method === 'tools/list')) {
      layers['mcp-tools'].push(result.tools);
    }
    if (Array.isArray(prefix.clientTools)) layers['client-tools'].push(prefix.clientTools);
    const template = prefix.template ?? record.meta?.template ?? params.template ?? result.template ??
      params.messages ?? result.messages ?? params.prompt ?? result.instructions;
    if (template !== undefined) layers.template.push(Array.isArray(template) ? template : [template]);
    if (Array.isArray(prefix.renderedBlocks)) layers.rendered.push(prefix.renderedBlocks);
  }
  return layers;
}

function utf8Offset(left: string, right: string) {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  let index = 0;
  while (index < a.length && index < b.length && a[index] === b[index]) index++;
  return { index, newline: a[index] === 10 || a[index] === 13 || b[index] === 10 || b[index] === 13 };
}

type Difference = Pick<PrefixChange, 'kind' | 'field' | 'byteOffset'>;
function firstField(left: unknown, right: unknown, field = ''): Difference | undefined {
  if (left === right) return;
  if (left === undefined || right === undefined) {
    return { kind: left === undefined ? 'added' : 'removed', field: field || 'block', byteOffset: 0 };
  }
  if (typeof left === 'object' && left && typeof right === 'object' && right &&
      Array.isArray(left) === Array.isArray(right)) {
    const a = Object.entries(left);
    const b = Object.entries(right);
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const key = a[i]?.[0] ?? b[i]![0];
      const label = Array.isArray(left) ? `${field}[${i}]` : field ? `${field}.${key}` : key;
      if (a[i] && b[i] && a[i]![0] !== b[i]![0]) {
        return { kind: Object.hasOwn(right, key) ? 'key-order' : 'field', field: field || 'keys', byteOffset: 0 };
      }
      const nested = firstField(a[i]?.[1], b[i]?.[1], label);
      if (nested) return nested;
    }
    return;
  }
  const text = (value: unknown) => typeof value === 'string' ? value : JSON.stringify(value);
  const diff = utf8Offset(text(left), text(right));
  return { kind: diff.newline ? 'newline' : 'field', field: field || 'block', byteOffset: diff.index };
}

function compare(layer: Layer, a: Snapshot[], b: Snapshot[]): PrefixChange | undefined {
  for (let snapshotIndex = 0; snapshotIndex < Math.max(a.length, b.length); snapshotIndex++) {
    const left = a[snapshotIndex];
    const right = b[snapshotIndex];
    if (!left || !right) {
      return { layer, snapshotIndex, index: 0, kind: left ? 'removed' : 'added', field: 'snapshot', byteOffset: 0 };
    }
    const toolName = (value: unknown) => {
      const name = typeof value === 'string' ? value : object(value).name;
      return typeof name === 'string' ? name : undefined;
    };
    for (let index = 0; index < Math.max(left.length, right.length); index++) {
      const where = { layer, snapshotIndex, index };
      if (layer.endsWith('-tools')) {
        const l = toolName(left[index]);
        const r = toolName(right[index]);
        if (l !== r) {
          const reordered = l && r && left.some(t => toolName(t) === r) && right.some(t => toolName(t) === l);
          return { ...where, field: 'name', leftTool: l, rightTool: r,
            kind: !l ? 'added' : !r ? 'removed' : reordered ? 'order' : 'name',
            byteOffset: utf8Offset(l ?? '', r ?? '').index };
        }
      }
      const diff = firstField(left[index], right[index]);
      if (diff) return { ...where, ...diff };
    }
  }
}

export function diffPrefix(left: TapeRecord[], right: TapeRecord[], rules: readonly CustomRule[] = []) {
  const a = extract(left, rules);
  const b = extract(right, rules);
  const layers = LAYERS.map(layer => {
    const observed = a[layer].length > 0 && b[layer].length > 0;
    const first = observed ? compare(layer, a[layer], b[layer]) : undefined;
    if (first) first.field = redactString(first.field, rules).value.replace(/[\u0000-\u001f\u007f]/g, '');
    return { layer, leftSnapshots: a[layer].length, rightSnapshots: b[layer].length,
      status: !observed ? 'unavailable' : first ? 'different' : 'equal', first };
  });
  const first = layers.find(l => l.first)?.first ?? null;
  return {
    status: first ? 'different' : layers.every(l => l.status === 'unavailable') ? 'unavailable' : 'equal-observed',
    first, layers,
    tokenization: 'unobserved', cacheHit: 'unobserved', billing: { evidence: false, usdDelta: null, note: NO_BILLING },
  };
}

export function formatPrefixDiff(report: ReturnType<typeof diffPrefix>): string {
  const { first } = report;
  const lines = [first
    ? `First difference · ${first.layer} · snapshot[${first.snapshotIndex}] block[${first.index}] · ${first.kind} · ${first.field} · byte ${first.byteOffset}`
    : report.status === 'unavailable' ? 'No comparable prefix layers.' : 'No difference in the observed layers.'];
  if (first?.leftTool || first?.rightTool) {
    lines.push(`Tools ${JSON.stringify(first.leftTool ?? null)} → ${JSON.stringify(first.rightTool ?? null)}`);
  }
  for (const layer of report.layers) {
    lines.push(`${layer.layer} · ${layer.status} (${layer.leftSnapshots} / ${layer.rightSnapshots} snapshots)`);
  }
  return [...lines, 'Model tokenization and cache hits are unobserved.', NO_BILLING].join('\n');
}
