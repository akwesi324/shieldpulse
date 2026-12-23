'use strict';
/**
 * Console sign-in (Masked Group). One password for this console, chosen the first time it opens.
 * Stored only as a scrypt hash at %LOCALAPPDATA%\SecurityLabs\console\console-auth.json, outside the repo.
 * Sessions live in this process's memory (an HttpOnly, SameSite=Strict cookie), so restarting the
 * console signs everyone out. Wrong passwords are limited to 10 tries in 15 minutes.
 * © Masked Group 2026. All rights reserved.
 */
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const FILE = process.env.LAB_CONSOLE_AUTH_FILE
  || path.join(process.env.LOCALAPPDATA || os.homedir(), 'SecurityLabs', 'console', 'console-auth.json');
const COOKIE = 'sp_session';
const HOURS = 12;
const sessions = new Map(); // sha256(token) -> expires (ms)
let tries = [];

const scrypt = (pw, salt) => new Promise((resolve, reject) =>
  crypto.scrypt(pw.normalize('NFKC'), salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }, (e, k) => (e ? reject(e) : resolve(k))));
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function stored() { try { return JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { return null; } }
const hasPassword = () => Boolean(stored()?.hash);

function tokenFrom(req) { return new RegExp(`(?:^|;\\s*)${COOKIE}=([\\w-]{43})`).exec(req.headers.cookie || '')?.[1]; }
function signedIn(req) {
  const t = tokenFrom(req); if (!t) return false;
  const exp = sessions.get(sha(t));
  if (!exp || exp < Date.now()) { sessions.delete(sha(t)); return false; }
  sessions.set(sha(t), Date.now() + HOURS * 3600e3); // stays signed in while in use
  return true;
}
function newSession() {
  const token = crypto.randomBytes(32).toString('base64url');
  sessions.set(sha(token), Date.now() + HOURS * 3600e3);
  return `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${HOURS * 3600}`;
}
function limited() {
  const now = Date.now(); tries = tries.filter((t) => now - t < 15 * 60e3);
  if (tries.length >= 10) return true; tries.push(now); return false;
}

/** First run: choose the password. Refused once one exists. */
async function setup(password) {
  if (hasPassword()) throw Object.assign(new Error('A console password already exists. Sign in with it.'), { status: 409 });
  const pw = String(password || '');
  if (pw.length < 10) throw Object.assign(new Error('Use a password of at least 10 characters.'), { status: 400 });
  if (pw.length > 200) throw Object.assign(new Error('That password is too long.'), { status: 400 });
  const salt = crypto.randomBytes(16);
  const key = await scrypt(pw, salt);
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  fs.writeFileSync(FILE, JSON.stringify({ hash: `scrypt$16384$8$1$${salt.toString('base64')}$${key.toString('base64')}`, createdAt: new Date().toISOString() }), { mode: 0o600 });
  return newSession();
}

async function signin(password) {
  if (limited()) throw Object.assign(new Error('Too many tries. Wait 15 minutes, then try again.'), { status: 429 });
  const s = stored(); if (!s?.hash) throw Object.assign(new Error('No console password yet. Create one first.'), { status: 409 });
  const [, , , , salt, want] = s.hash.split('$');
  const got = await scrypt(String(password || ''), Buffer.from(salt, 'base64'));
  if (!crypto.timingSafeEqual(got, Buffer.from(want, 'base64'))) throw Object.assign(new Error('That password is not right.'), { status: 401 });
  return newSession();
}

function signout(req) { const t = tokenFrom(req); if (t) sessions.delete(sha(t)); return `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`; }

module.exports = { hasPassword, signedIn, setup, signin, signout, FILE };
