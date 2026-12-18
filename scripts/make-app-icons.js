// Renders the Signet mark (a seal: ring + core on an ink tile) to PNG app
// icons with a tiny anti-aliased rasterizer and a hand-rolled PNG encoder.
// Run: npm run build:icons

import { writeFileSync, mkdirSync } from 'node:fs';
import { deflateSync } from 'node:zlib';

const INK = [12, 13, 16];
const PAPER = [244, 245, 247];

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function png(size, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0)),
  ]);
}

const clamp = (v) => Math.max(0, Math.min(1, v));
// Signed distance to a rounded square centred at 0.5 (coords in 0..1).
function sdRoundRect(x, y, half, r) {
  const qx = Math.abs(x - 0.5) - half + r;
  const qy = Math.abs(y - 0.5) - half + r;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r;
}

function render(size, { maskable }) {
  const buf = Buffer.alloc(size * size * 4);
  const aa = 1 / size;
  const scale = maskable ? 0.78 : 1; // keep the mark inside the maskable safe zone
  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      const x = (px + 0.5) / size;
      const y = (py + 0.5) / size;
      const tile = maskable ? 1 : clamp(0.5 - sdRoundRect(x, y, 0.5, 0.225) / aa);
      const d = Math.hypot(x - 0.5, y - 0.5) / scale;
      const ring = clamp(0.5 - (Math.abs(d - 0.255) - 0.035) / (aa / scale));
      const core = clamp(0.5 - (d - 0.105) / (aa / scale));
      const mark = Math.max(ring, core);
      const i = (py * size + px) * 4;
      for (let c = 0; c < 3; c++) buf[i + c] = Math.round(INK[c] * (1 - mark) + PAPER[c] * mark);
      buf[i + 3] = Math.round(255 * tile);
    }
  }
  return png(size, buf);
}

const dir = new URL('../web/icons/', import.meta.url);
mkdirSync(dir, { recursive: true });
for (const [name, size, maskable] of [
  ['icon-192.png', 192, false], ['icon-512.png', 512, false],
  ['maskable-512.png', 512, true], ['apple-touch-icon.png', 180, true],
  // Browser extension toolbar and store sizes
  ['icon-16.png', 16, false], ['icon-32.png', 32, false], ['icon-48.png', 48, false], ['icon-128.png', 128, false],
]) {
  writeFileSync(new URL(name, dir), render(size, { maskable }));
}
writeFileSync(
  new URL('icon.svg', dir),
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14.4" fill="#0c0d10"/><circle cx="32" cy="32" r="16.3" fill="none" stroke="#f4f5f7" stroke-width="4.5"/><circle cx="32" cy="32" r="6.7" fill="#f4f5f7"/></svg>\n`,
);
// Desktop (Tauri) icons, including a Windows .ico that embeds PNG frames.
const desk = new URL('../desktop/icons/', import.meta.url);
mkdirSync(desk, { recursive: true });
const frames = [16, 24, 32, 48, 64, 128, 256].map((size) => [size, render(size, { maskable: false })]);
for (const [size, data] of frames) if ([32, 128, 256].includes(size)) writeFileSync(new URL(size === 256 ? 'icon.png' : `${size}x${size}.png`, desk), data);
writeFileSync(new URL('128x128@2x.png', desk), render(256, { maskable: false }));
const header = Buffer.alloc(6);
header.writeUInt16LE(1, 2);
header.writeUInt16LE(frames.length, 4);
let offset = 6 + 16 * frames.length;
const entries = frames.map(([size, data]) => {
  const e = Buffer.alloc(16);
  e[0] = size === 256 ? 0 : size;
  e[1] = size === 256 ? 0 : size;
  e.writeUInt16LE(1, 4);
  e.writeUInt16LE(32, 6);
  e.writeUInt32LE(data.length, 8);
  e.writeUInt32LE(offset, 12);
  offset += data.length;
  return e;
});
writeFileSync(new URL('icon.ico', desk), Buffer.concat([header, ...entries, ...frames.map(([, d]) => d)]));
console.log('Wrote app icons to web/icons/ and desktop/icons/');
