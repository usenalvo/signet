// Injected into the page only when the user asks (popup Fill button or the
// keyboard shortcut), through chrome.scripting with activeTab. It must stay
// self-contained: Chrome serializes the function, so no closures or imports.

export function fillOtp(code) {
  const usable = (el) =>
    !el.disabled && !el.readOnly && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
  const TYPES = ['text', 'tel', 'number', 'password', ''];
  const inputs = [...document.querySelectorAll('input')].filter((i) => TYPES.includes(i.type) && usable(i));
  if (!inputs.length) return { ok: false, reason: 'no-field' };

  const setValue = (el, value) => {
    el.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(el, value);
    el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: value }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  // Split boxes: one input per character, grouped under a shared container.
  const singles = inputs.filter((i) => i.maxLength === 1);
  if (singles.length >= code.length) {
    const groups = new Map();
    for (const el of singles) {
      const box = el.closest('form, fieldset, [role="group"]') ?? el.parentElement?.parentElement ?? document.body;
      if (!groups.has(box)) groups.set(box, []);
      groups.get(box).push(el);
    }
    const group = [...groups.values()].find((g) => g.length === code.length) ?? [...groups.values()].find((g) => g.length > code.length);
    if (group) {
      [...code].forEach((ch, i) => setValue(group[i], ch));
      return { ok: true, how: 'split' };
    }
  }

  const label = (el) =>
    [el.name, el.id, el.placeholder, el.getAttribute('aria-label'), el.className, el.labels?.[0]?.textContent]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
  const score = (el) => {
    const text = label(el);
    let s = 0;
    if (el.autocomplete === 'one-time-code') s += 10;
    if (/\b(otp|totp|mfa|2fa|tfa)\b|one.?time|two.?factor|verification|verify|authenticat|security.?code|passcode|\bpin\b|\btoken\b/.test(text)) s += 6;
    else if (/code/.test(text)) s += 3;
    if (el.inputMode === 'numeric' || el.type === 'tel' || el.type === 'number') s += 2;
    if (el.maxLength >= 5 && el.maxLength <= 10) s += 2;
    if (el === document.activeElement) s += 3;
    if (/user|email|login|search|phone|mobile|card|zip|postal|captcha/.test(text)) s -= 10;
    if (el.type === 'password' && s < 6) s -= 4;
    return s;
  };
  const best = inputs.map((el) => [score(el), el]).sort((a, b) => b[0] - a[0])[0];
  if (!best || best[0] < 3) return { ok: false, reason: 'no-match' };
  setValue(best[1], code);
  return { ok: true, how: 'single' };
}
