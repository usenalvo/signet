import { test } from 'node:test';
import assert from 'node:assert/strict';
import { siteName, matchesFor } from '../extension/lib/match.js';

test('extension: site name from hostname', () => {
  assert.equal(siteName('github.com'), 'github');
  assert.equal(siteName('accounts.google.com'), 'google');
  assert.equal(siteName('www.bbc.co.uk'), 'bbc');
  assert.equal(siteName('login.microsoftonline.com'), 'microsoftonline');
  assert.equal(siteName('localhost'), 'localhost');
});

test('extension: accounts matched to the current site by issuer', () => {
  const accounts = [
    { id: 1, issuer: 'GitHub' }, { id: 2, issuer: 'Google' }, { id: 3, issuer: 'Google Workspace' },
    { id: 4, issuer: 'AWS' }, { id: 5, issuer: 'Git' }, { id: 6, issuer: '' },
  ];
  const ids = (url) => matchesFor(accounts, url).map((a) => a.id);
  assert.deepEqual(ids('https://github.com/sessions/two-factor'), [1]);
  assert.deepEqual(ids('https://accounts.google.com/signin'), [2, 3]);
  assert.deepEqual(ids('https://signin.aws.amazon.com/'), []);
  assert.deepEqual(ids('chrome://settings'), []);
  assert.deepEqual(ids('not a url'), []);
});
