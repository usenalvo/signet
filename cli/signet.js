#!/usr/bin/env node
// Signet CLI: reads an encrypted Signet backup (.signet) and prints live codes.
// Shares its crypto and OTP code with the web app (web/core). Read-only: it
// never writes to the vault file, and it never prints secret keys.

import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { decryptExport } from '../web/core/vault-crypto.js';
import { codeForAccount, secondsRemaining, selfTest } from '../web/core/otp.js';

const HELP = `Signet CLI

Usage
  signet <vault.signet> [options]      Live codes (refreshes every second)
  signet codes <vault.signet> [options]
  signet list <vault.signet>           Accounts only, no codes
  signet selftest                      Check the RFC 4226 / RFC 6238 test vectors

Options
  -f, --filter <text>   Only accounts whose issuer, name or tag contains <text>
  -1, --once            Print codes once and exit (default when not a terminal)
      --json            Print codes once as JSON (implies --once)
  -h, --help            Show this help

While live, press 1-9 to copy that row's code to the clipboard, q to quit.

The passphrase is read from the SIGNET_PASSPHRASE environment variable if set,
otherwise prompted for without echo.`;

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code) => (s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const dim = c('2');
const bold = c('1');
const red = c('31');
const green = c('32');

function parseArgs(argv) {
  const opts = { cmd: 'codes', file: null, filter: '', once: false, json: false };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '-1' || a === '--once') opts.once = true;
    else if (a === '--json') opts.json = opts.once = true;
    else if (a === '-f' || a === '--filter') opts.filter = argv[++i] ?? '';
    else if (a.startsWith('--filter=')) opts.filter = a.slice(9);
    else if (a.startsWith('-')) throw new Error(`Unknown option ${a}`);
    else rest.push(a);
  }
  if (['codes', 'list', 'selftest'].includes(rest[0])) opts.cmd = rest.shift();
  opts.file = rest[0] ?? null;
  return opts;
}

function promptHidden(question) {
  return new Promise((resolve, reject) => {
    const { stdin, stderr } = process;
    if (!stdin.isTTY) return reject(new Error('No terminal to prompt on. Set SIGNET_PASSPHRASE.'));
    stderr.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') {
          cleanup();
          stderr.write('\n');
          return resolve(value);
        }
        if (ch === '\u0003') {
          cleanup();
          stderr.write('\n');
          process.exit(130);
        }
        if (ch === '\u007f' || ch === '\b') value = value.slice(0, -1);
        else if (ch >= ' ') value += ch;
      }
    };
    const cleanup = () => {
      stdin.off('data', onData);
      stdin.setRawMode(false);
      stdin.pause();
    };
    stdin.on('data', onData);
  });
}

function copyToClipboard(text) {
  const candidates =
    process.platform === 'win32' ? [['clip']] :
    process.platform === 'darwin' ? [['pbcopy']] :
    [['wl-copy'], ['xclip', '-selection', 'clipboard'], ['xsel', '--clipboard', '--input']];
  return new Promise((resolve) => {
    const tryNext = (i) => {
      if (i >= candidates.length) return resolve(false);
      const [cmd, ...args] = candidates[i];
      const p = spawn(cmd, args, { stdio: ['pipe', 'ignore', 'ignore'] });
      p.on('error', () => tryNext(i + 1));
      p.on('close', (code) => (code === 0 ? resolve(true) : tryNext(i + 1)));
      p.stdin.end(text);
    };
    tryNext(0);
  });
}

const name = (a) => a.issuer || a.account;
const fmtCode = (code) => {
  const cut = code.length === 8 ? 4 : 3;
  return `${code.slice(0, cut)} ${code.slice(cut)}`;
};
const pad = (s, n) => {
  const str = String(s);
  return str.length > n ? str.slice(0, n - 1) + '…' : str + ' '.repeat(n - str.length);
};

function bar(remaining, period, width = 10) {
  const filled = Math.round((remaining / period) * width);
  return '█'.repeat(filled) + dim('░'.repeat(width - filled));
}

async function snapshot(accounts, now = Date.now()) {
  return Promise.all(
    accounts.map(async (a) => ({
      issuer: a.issuer,
      account: a.account,
      type: a.type,
      code: await codeForAccount(a, now),
      remaining: a.type === 'totp' ? Math.ceil(secondsRemaining(now, a.period)) : null,
      period: a.period,
      counter: a.type === 'hotp' ? a.counter : undefined,
    })),
  );
}

function renderRows(rows, { numbered }) {
  const cols = Math.max(60, process.stdout.columns || 80);
  const nameW = Math.min(22, Math.max(8, ...rows.map((r) => name(r).length)) + 1);
  const acctW = Math.max(8, Math.min(28, cols - nameW - 40));
  const codeW = Math.max(...rows.map((r) => fmtCode(r.code).length));
  return rows
    .map((r, i) => {
      const idx = numbered ? dim(String(i + 1).padStart(3)) + '  ' : '';
      const text = fmtCode(r.code).padStart(codeW);
      const code = r.remaining !== null && r.remaining <= 5 ? red(bold(text)) : bold(text);
      const tail = r.type === 'totp' ? `${bar(r.remaining, r.period)} ${dim(String(r.remaining).padStart(2) + 's')}` : dim(`counter ${r.counter}`);
      return `${idx}${pad(name(r), nameW)}${dim(pad(r.issuer ? r.account : '', acctW))}  ${code}   ${tail}`;
    })
    .join('\n');
}

async function live(accounts) {
  const out = process.stdout;
  let message = '';
  let messageUntil = 0;
  let rows = [];
  const draw = async () => {
    rows = await snapshot(accounts);
    const header = `${bold('Signet')}  ${dim(`${accounts.length} account${accounts.length === 1 ? '' : 's'}`)}`;
    const footer = Date.now() < messageUntil ? message : dim('1-9 copy   q quit');
    out.write(`\x1b[H\x1b[2J${header}\n\n${renderRows(rows, { numbered: true })}\n\n${footer}\n`);
  };
  const quit = () => {
    out.write('\x1b[?25h\x1b[?1049l');
    process.exit(0);
  };
  out.write('\x1b[?1049h\x1b[?25l'); // alternate screen, hide cursor
  process.on('SIGINT', quit);
  process.on('SIGTERM', quit);
  if (process.stdin.isTTY) {
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', async (key) => {
      if (key === 'q' || key === '\u0003' || key === '\u001b') quit();
      const n = Number(key);
      if (Number.isInteger(n) && n >= 1 && n <= Math.min(9, rows.length)) {
        const ok = await copyToClipboard(rows[n - 1].code);
        message = ok ? green(`Copied code for ${name(rows[n - 1])}`) : red('No clipboard tool found (clip, pbcopy, wl-copy, xclip or xsel)');
        messageUntil = Date.now() + 2000;
        draw();
      }
    });
  }
  await draw();
  // Align redraws to wall-clock seconds so countdowns tick in step.
  setTimeout(() => {
    draw();
    setInterval(draw, 1000);
  }, 1000 - (Date.now() % 1000) + 5);
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`${e.message}\n\n${HELP}`);
    process.exit(2);
  }
  if (opts.help) return console.log(HELP);

  // The algorithm is checked on every run; codes are never shown if it fails.
  const test = await selfTest();
  if (opts.cmd === 'selftest') {
    if (test.ok) console.log(green(`All ${test.total} RFC 4226 and RFC 6238 test vectors pass.`));
    else console.error(red(`Self-test failed:\n  ${test.failures.join('\n  ')}`));
    process.exit(test.ok ? 0 : 1);
  }
  if (!test.ok) {
    console.error(red('Self-test failed; refusing to show codes. Run `signet selftest` for details.'));
    process.exit(1);
  }
  if (!opts.file) {
    console.error(HELP);
    process.exit(2);
  }

  let envelope;
  try {
    envelope = JSON.parse(await readFile(opts.file, 'utf8'));
  } catch (e) {
    console.error(`Couldn’t read ${opts.file}: ${e.code === 'ENOENT' ? 'file not found' : e.message}`);
    process.exit(1);
  }
  const passphrase = process.env.SIGNET_PASSPHRASE ?? (await promptHidden('Backup passphrase: '));
  let payload;
  try {
    payload = await decryptExport(envelope, passphrase);
  } catch (e) {
    console.error(red(e.message));
    process.exit(1);
  }

  const q = opts.filter.toLowerCase();
  const accounts = (payload.accounts ?? [])
    .filter((a) => !a.deletedAt)
    .filter((a) => !q || [a.issuer, a.account, ...(a.tags ?? [])].some((s) => String(s).toLowerCase().includes(q)))
    .sort((a, b) => (b.pinned - a.pinned) || (a.order - b.order));

  if (!accounts.length) {
    console.error(q ? `No accounts match “${opts.filter}”.` : 'This backup has no accounts.');
    process.exit(1);
  }

  if (opts.cmd === 'list') {
    for (const a of accounts) {
      const meta = a.type === 'hotp' ? `HOTP, ${a.algorithm}, ${a.digits} digits` : `${a.algorithm}, ${a.digits} digits, ${a.period}s`;
      console.log(`${pad(name(a), 24)}${dim(pad(a.issuer ? a.account : '', 30))}${dim(meta)}${a.tags?.length ? '  ' + a.tags.map((t) => `#${t}`).join(' ') : ''}`);
    }
    return;
  }

  if (opts.json) {
    const rows = await snapshot(accounts);
    console.log(JSON.stringify(rows.map(({ issuer, account, type, code, remaining, counter }) => ({ issuer, account, type, code, remaining, counter })), null, 2));
    return;
  }
  if (opts.once || !process.stdout.isTTY) {
    console.log(renderRows(await snapshot(accounts), { numbered: false }));
    return;
  }
  await live(accounts);
}

main();
