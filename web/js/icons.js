// Matches an issuer name to a bundled brand icon, or falls back to a monogram.
import { ICONS, ALIASES } from '../core/issuer-icons.js';
import { esc } from './ui.js';

const squash = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
const byTitle = new Map(Object.entries(ICONS).map(([slug, i]) => [squash(i.t), slug]));

function lookup(term) {
  const t = term.toLowerCase().trim();
  if (!t) return null;
  if (ALIASES[t]) return ICONS[ALIASES[t]];
  const k = squash(t);
  if (ICONS[k]) return ICONS[k];
  if (byTitle.has(k)) return ICONS[byTitle.get(k)];
  return null;
}

export function findIcon(issuer) {
  const name = String(issuer ?? '').trim();
  if (!name) return null;
  return (
    lookup(name) ||
    lookup(name.replace(/\.(com|org|net|io|dev|app|co|me)$/i, '')) ||
    lookup(name.split(/[\s(:@/,]+/)[0].replace(/\.(com|org|net|io|dev|app|co|me)$/i, '')) ||
    null
  );
}

function luminance(hex) {
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function hash(s) {
  let h = 2166136261;
  for (const ch of s) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
  return h >>> 0;
}

export function issuerGlyph(name, size = '') {
  const icon = findIcon(name);
  if (icon) {
    const L = luminance(icon.h);
    const tone = L < 0.06 ? 'ink-dark' : L > 0.75 ? 'ink-light' : '';
    return `<span class="glyph brand ${tone} ${size}" style="--brand:#${esc(icon.h)}" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="${esc(icon.p)}"/></svg></span>`;
  }
  const label = String(name ?? '').trim();
  const letter = ([...label][0] || '?').toUpperCase();
  return `<span class="glyph mono ${size}" style="--h:${hash(label.toLowerCase()) % 360}" aria-hidden="true">${esc(letter)}</span>`;
}
