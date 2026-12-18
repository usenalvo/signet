// Matches vault accounts to the site in the active tab by issuer name.
// Heuristic on purpose: we never store which sites you visit.

const SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go']);
const norm = (s) => String(s ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');

/** The name-like part of a hostname: accounts.google.com -> google, bbc.co.uk -> bbc. */
export function siteName(hostname) {
  const labels = String(hostname).toLowerCase().replace(/^www\./, '').split('.').filter(Boolean);
  if (labels.length < 2) return labels[0] ?? '';
  const sld = labels[labels.length - 2];
  if (labels.length >= 3 && SECOND_LEVEL.has(sld) && labels.at(-1).length === 2) return labels[labels.length - 3];
  return sld;
}

export function matchScore(account, url) {
  let host;
  try {
    const u = new URL(url);
    if (!/^https?:$/.test(u.protocol)) return 0;
    host = u.hostname;
  } catch {
    return 0;
  }
  const site = norm(siteName(host));
  const issuer = norm(account.issuer);
  if (!site || !issuer) return 0;
  if (issuer === site || issuer === norm(host)) return 3;
  // "Google Workspace" on google.com; "Microsoft" on login.microsoftonline.com
  if (issuer.startsWith(site) && site.length >= 3) return 2;
  if (norm(host).includes(issuer) && issuer.length >= 4) return 2;
  if (site.startsWith(issuer) && issuer.length >= 4) return 1;
  return 0;
}

export function matchesFor(accounts, url) {
  return accounts
    .map((a) => [matchScore(a, url), a])
    .filter(([s]) => s > 0)
    .sort((x, y) => y[0] - x[0])
    .map(([, a]) => a);
}
