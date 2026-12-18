// Service worker: auto-lock, the fill shortcut, and clipboard clearing.
import { codeForAccount } from './core/otp.js';
import { lock, session, settings } from './lib/vault.js';
import { matchesFor } from './lib/match.js';
import { fillOtp } from './lib/fill.js';

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'autolock') lock();
  if (alarm.name === 'clear-clipboard') clearClipboard();
});

// Lock when the computer locks.
chrome.idle.onStateChanged.addListener((state) => {
  if (state === 'locked') lock();
});

chrome.commands.onCommand.addListener((command, tab) => {
  if (command === 'fill-code' && tab) fillFromShortcut(tab);
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || msg?.target === 'offscreen') return;
  if (msg.type === 'copied') {
    settings().then((s) => {
      chrome.alarms.clear('clear-clipboard');
      // 30 seconds is the shortest alarm Chrome allows.
      if (s.clearClipboard) chrome.alarms.create('clear-clipboard', { delayInMinutes: 0.5 });
      reply(true);
    });
    return true;
  }
});

async function fillFromShortcut(tab) {
  const s = await session();
  if (!s) return openPopup();
  const matches = matchesFor(s.accounts, tab.url);
  // Fill only when the match is unambiguous; otherwise let the user pick.
  if (matches.length !== 1) return openPopup();
  const code = await codeForAccount(matches[0], Date.now());
  try {
    const results = await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, func: fillOtp, args: [code] });
    if (!results.some((r) => r.result?.ok)) {
      flash('?');
      openPopup();
    }
  } catch {
    flash('!');
  }
}

async function openPopup() {
  try {
    await chrome.action.openPopup();
  } catch {
    flash('•');
  }
}

function flash(text) {
  chrome.action.setBadgeBackgroundColor({ color: '#0c0d10' });
  chrome.action.setBadgeText({ text });
  setTimeout(() => chrome.action.setBadgeText({ text: '' }), 2500);
}

async function clearClipboard() {
  // Service workers have no clipboard; an offscreen document does.
  const url = chrome.runtime.getURL('offscreen.html');
  const existing = await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'], documentUrls: [url] });
  if (!existing.length) {
    await chrome.offscreen.createDocument({ url, reasons: ['CLIPBOARD'], justification: 'Clear a copied two-factor code from the clipboard.' });
  }
  await chrome.runtime.sendMessage({ target: 'offscreen', type: 'clear-clipboard' });
  await chrome.offscreen.closeDocument();
}
