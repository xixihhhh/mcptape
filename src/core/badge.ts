import type { SkillAuditReport } from './skill-audit-rules.js';

export type SkillBadgeStyle = 'flat' | 'instrument';

export interface SkillBadgeOptions {
  label?: string;
  style?: SkillBadgeStyle;
}

function escapeXml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function estimateMonoTextWidth(text: string, charPx = 6.7): number {
  let width = 0;
  for (const ch of text) {
    if (ch === ' ') width += charPx * 0.58;
    else if (ch === '·' || ch === '|' || ch === '.' || ch === ':') width += charPx * 0.55;
    else if (/[A-Z0-9]/.test(ch)) width += charPx * 1.05;
    else width += charPx * 0.94;
  }
  return Math.ceil(width);
}

function gradePalette(grade: SkillAuditReport['grade']): {
  bg: string;
  fg: string;
  accent: string;
  border: string;
} {
  switch (grade) {
    case 'A':
      return { bg: '#16A34A', fg: '#FFFFFF', accent: '#22C55E', border: '#15803D' };
    case 'B':
      return { bg: '#22C55E', fg: '#052E16', accent: '#4ADE80', border: '#16A34A' };
    case 'C':
      return { bg: '#D97706', fg: '#FFFFFF', accent: '#F59E0B', border: '#B45309' };
    case 'D':
      return { bg: '#EA580C', fg: '#FFFFFF', accent: '#FB923C', border: '#C2410C' };
    case 'F':
      return { bg: '#DC2626', fg: '#FFFFFF', accent: '#EF4444', border: '#B91C1C' };
  }
}

/**
 * Renders a self-contained, zero-CDN SVG status badge (e.g. `SkillGate | A · 100/100`)
 * from a SkillGate audit report.
 */
export function renderSkillBadgeSvg(
  report: Pick<SkillAuditReport, 'score' | 'grade' | 'passed'>,
  opts: SkillBadgeOptions = {}
): string {
  const label = (opts.label ?? 'SkillGate').trim() || 'SkillGate';
  const style: SkillBadgeStyle = opts.style === 'instrument' ? 'instrument' : 'flat';
  const valueText = `${report.grade} · ${report.score}/100`;
  const palette = gradePalette(report.grade);

  const font = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';
  const sans = 'Verdana, Geneva, DejaVu Sans, -apple-system, sans-serif';

  if (style === 'instrument') {
    const height = 28;
    const iconSpace = 24;
    const leftTextW = estimateMonoTextWidth(label, 6.9);
    const leftW = Math.max(82, iconSpace + leftTextW + 14);
    const rightTextW = estimateMonoTextWidth(valueText, 7.1);
    const rightW = Math.max(86, rightTextW + 20);
    const totalW = leftW + rightW;
    const leftCenterX = iconSpace + (leftW - iconSpace) / 2 - 2;
    const rightCenterX = leftW + rightW / 2;
    const aria = `${label}: ${valueText}`;

    return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="${height}" viewBox="0 0 ${totalW} ${height}" role="img" aria-label="${escapeXml(aria)}">
  <title>${escapeXml(aria)}</title>
  <rect x="0.5" y="0.5" width="${totalW - 1}" height="${height - 1}" rx="4" fill="#09090B" stroke="#27272A" stroke-width="1"/>
  <path d="M ${leftW} 1 H ${totalW - 4} A 3.5 3.5 0 0 1 ${totalW - 0.5} 4.5 V ${height - 4.5} A 3.5 3.5 0 0 1 ${totalW - 4} ${height - 1} H ${leftW} Z" fill="${palette.bg}" fill-opacity="0.18"/>
  <line x1="${leftW}" y1="1" x2="${leftW}" y2="${height - 1}" stroke="#27272A" stroke-width="1"/>
  <g transform="translate(8, 6)">
    <path d="M7 1L2 3.2V7.2C2 10.6 4.1 13.6 7 14.8C9.9 13.6 12 10.6 12 7.2V3.2L7 1Z" fill="none" stroke="#F59E0B" stroke-width="1.35" stroke-linejoin="round"/>
    <circle cx="5.2" cy="7.5" r="1.2" fill="#FAFAFA"/>
    <circle cx="8.8" cy="7.5" r="1.2" fill="#FAFAFA"/>
    <line x1="5.2" y1="9.5" x2="8.8" y2="9.5" stroke="#F59E0B" stroke-width="1.2" stroke-linecap="round"/>
  </g>
  <text x="${leftCenterX.toFixed(1)}" y="18" text-anchor="middle" fill="#FAFAFA" font-family="${font}" font-size="11" font-weight="700">${escapeXml(label)}</text>
  <text x="${rightCenterX.toFixed(1)}" y="18" text-anchor="middle" fill="${palette.accent}" font-family="${font}" font-size="11" font-weight="700">${escapeXml(valueText)}</text>
</svg>
`;
  }

  // Classic crisp flat badge (22px tall, GitHub README & docs ready)
  const height = 22;
  const iconSpace = 22;
  const leftTextW = estimateMonoTextWidth(label, 6.4);
  const leftW = Math.max(76, iconSpace + leftTextW + 12);
  const rightTextW = estimateMonoTextWidth(valueText, 6.6);
  const rightW = Math.max(78, rightTextW + 16);
  const totalW = leftW + rightW;
  const leftCenterX = iconSpace + (leftW - iconSpace) / 2 - 2;
  const rightCenterX = leftW + rightW / 2;
  const aria = `${label}: ${valueText}`;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="${height}" viewBox="0 0 ${totalW} ${height}" role="img" aria-label="${escapeXml(aria)}">
  <title>${escapeXml(aria)}</title>
  <defs>
    <clipPath id="skillgate-badge-clip">
      <rect width="${totalW}" height="${height}" rx="3.5" fill="#fff"/>
    </clipPath>
    <linearGradient id="skillgate-badge-gloss" x2="0" y2="100%">
      <stop offset="0" stop-color="#ffffff" stop-opacity=".08"/>
      <stop offset="1" stop-color="#000000" stop-opacity=".12"/>
    </linearGradient>
  </defs>
  <g clip-path="url(#skillgate-badge-clip)">
    <rect width="${leftW}" height="${height}" fill="#18181B"/>
    <rect x="${leftW}" width="${rightW}" height="${height}" fill="${palette.bg}"/>
    <rect width="${totalW}" height="${height}" fill="url(#skillgate-badge-gloss)"/>
  </g>
  <g transform="translate(6.5, 4)">
    <path d="M6 0.8L1.6 2.7V6.2C1.6 9.1 3.5 11.7 6 12.8C8.5 11.7 10.4 9.1 10.4 6.2V2.7L6 0.8Z" fill="none" stroke="#F59E0B" stroke-width="1.25" stroke-linejoin="round"/>
    <circle cx="4.4" cy="6.4" r="1.05" fill="#FAFAFA"/>
    <circle cx="7.6" cy="6.4" r="1.05" fill="#FAFAFA"/>
    <line x1="4.4" y1="8.3" x2="7.6" y2="8.3" stroke="#F59E0B" stroke-width="1.15" stroke-linecap="round"/>
  </g>
  <g text-anchor="middle" font-family="${sans}" font-size="11">
    <text x="${leftCenterX.toFixed(1)}" y="15.2" fill="#09090B" fill-opacity=".35" font-weight="600">${escapeXml(label)}</text>
    <text x="${leftCenterX.toFixed(1)}" y="14.4" fill="#FAFAFA" font-weight="600">${escapeXml(label)}</text>
    <text x="${rightCenterX.toFixed(1)}" y="15.2" fill="#09090B" fill-opacity=".3" font-family="${font}" font-weight="700">${escapeXml(valueText)}</text>
    <text x="${rightCenterX.toFixed(1)}" y="14.4" fill="${palette.fg}" font-family="${font}" font-weight="700">${escapeXml(valueText)}</text>
  </g>
</svg>
`;
}
