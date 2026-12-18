// QR encoding helpers on top of the vendored qrcode-generator (MIT).
import qrcode from '../vendor/qrcode.esm.js';

/** Returns the QR module matrix (array of rows of booleans) for text. */
export function qrMatrix(text, ecLevel = 'M') {
  const qr = qrcode(0, ecLevel); // 0 = smallest version that fits
  qr.addData(String(text), 'Byte');
  qr.make();
  const n = qr.getModuleCount();
  return Array.from({ length: n }, (_, r) => Array.from({ length: n }, (_, c) => qr.isDark(r, c)));
}

/** SVG markup for a QR code; colors come from CSS (currentColor on a light tile). */
export function qrSvg(text, { margin = 4, ecLevel = 'M', label = 'QR code' } = {}) {
  const m = qrMatrix(text, ecLevel);
  const size = m.length + margin * 2;
  let d = '';
  m.forEach((row, y) => {
    let x = 0;
    while (x < row.length) {
      if (!row[x]) { x++; continue; }
      let run = 1;
      while (x + run < row.length && row[x + run]) run++;
      d += `M${x + margin} ${y + margin}h${run}v1h-${run}z`;
      x += run;
    }
  });
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges" role="img" aria-label="${label.replace(/"/g, '&quot;')}"><rect width="${size}" height="${size}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}

/** Renders a QR code for a terminal using half-block characters (two rows per line). */
export function qrTerminal(text, { margin = 2, ecLevel = 'L' } = {}) {
  const m = qrMatrix(text, ecLevel);
  const n = m.length + margin * 2;
  const dark = (r, c) => r >= margin && c >= margin && r < n - margin && c < n - margin && m[r - margin][c - margin];
  const lines = [];
  for (let r = 0; r < n; r += 2) {
    let line = '';
    for (let c = 0; c < n; c++) {
      const top = dark(r, c);
      const bottom = r + 1 < n && dark(r + 1, c);
      // Light modules are drawn, so it scans on dark terminals: █ ▀ ▄ space.
      line += !top && !bottom ? '█' : !top ? '▀' : !bottom ? '▄' : ' ';
    }
    lines.push(line);
  }
  return lines.join('\n');
}
