'use strict';
// Society dashboard, server side. Runs on Vercel, never in the visitor's browser.
// It reads what the bot shares, and leaves save requests for the bot to check.
const crypto = require('node:crypto');

const CLIENT_ID = '1588140487439556751'; // public, same as in the invite link
const WEEK = 7 * 24 * 60 * 60;
const PAGE = '/dashboard.html';
const AGENT = 'DiscordBot (https://vercel.com, 1.0)';

const secretKey = () => process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SECRET_KEY || '';
const send = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify(body));
};
const go = (res, url, cookies) => {
  res.statusCode = 302;
  if (cookies) res.setHeader('Set-Cookie', cookies);
  res.setHeader('Location', url);
  res.end();
};
const cookie = (name, value, age) => `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;
const readCookie = (req, name) => new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(req.headers.cookie || '')?.[1];

// The login cookie is signed, so nobody can edit it to become someone else.
const mac = data => crypto.createHmac('sha256', `society-session:${process.env.DISCORD_CLIENT_SECRET}`).update(data).digest('base64url');
const seal = value => {
  const data = Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${data}.${mac(data)}`;
};
function unseal(token) {
  const [data, signature] = String(token || '').split('.');
  if (!data || !signature) return null;
  const want = Buffer.from(mac(data));
  const got = Buffer.from(signature);
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
  const value = JSON.parse(Buffer.from(data, 'base64url').toString());
  return value.exp > Date.now() ? value : null;
}

async function db(query, init = {}) {
  const key = secretKey();
  const headers = { apikey: key, 'Content-Type': 'application/json', ...init.headers };
  if (key.startsWith('eyJ')) headers.Authorization = `Bearer ${key}`;
  const url = process.env.SUPABASE_URL.replace(/\/+$/, '');
  const res = await fetch(`${url}/rest/v1/society_docs${query}`, { ...init, headers });
  if (!res.ok) throw new Error(`database ${res.status} ${await res.text()}`);
  return init.method === 'POST' ? null : res.json();
}

// Only the server owner, or someone on /trust who isn't quarantined.
const allowed = (meta, userId) => Boolean(meta) &&
  (meta.ownerId === userId || (meta.trusted.includes(userId) && !meta.blocked.includes(userId)));

async function readBody(req) {
  if (req.body !== undefined) return typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
  let text = '';
  for await (const chunk of req) {
    text += chunk;
    if (text.length > 5000) throw new Error('Request too big');
  }
  return JSON.parse(text || '{}');
}

async function finishLogin(req, res, query, redirect) {
  const state = readCookie(req, 'state');
  const failed = () => go(res, `${PAGE}?error=login`, cookie('state', '', 0));
  if (!query.get('code') || !state || query.get('state') !== state) return failed();
  const token = await (await fetch('https://discord.com/api/v10/oauth2/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': AGENT },
    body: new URLSearchParams({
      client_id: CLIENT_ID, client_secret: process.env.DISCORD_CLIENT_SECRET,
      grant_type: 'authorization_code', code: query.get('code'), redirect_uri: redirect,
    }).toString(),
  })).json();
  if (!token.access_token) { console.error('Discord refused the login:', token); return failed(); }
  const me = await (await fetch('https://discord.com/api/v10/users/@me', {
    headers: { Authorization: `Bearer ${token.access_token}`, 'User-Agent': AGENT },
  })).json();
  if (!me.id) return failed();
  const session = seal({ id: me.id, name: me.global_name || me.username, exp: Date.now() + WEEK * 1000 });
  return go(res, PAGE, [cookie('state', '', 0), cookie('session', session, WEEK)]);
}

async function route(req, res) {
  const { searchParams: query } = new URL(req.url, 'https://society.invalid');
  const action = query.get('do');
  const redirect = `https://${req.headers.host}/api/dash`; // must match the Discord portal

  const missing = [
    !process.env.DISCORD_CLIENT_SECRET && 'DISCORD_CLIENT_SECRET',
    !process.env.SUPABASE_URL && 'SUPABASE_URL',
    !secretKey() && 'SUPABASE_SERVICE_ROLE_KEY',
  ].filter(Boolean);
  if (missing.length) {
    if (action === 'login') return go(res, `${PAGE}?error=setup`);
    return send(res, 500, { error: `Add ${missing.join(', ')} in Vercel, then redeploy.` });
  }

  if (query.has('code') || query.has('error')) return finishLogin(req, res, query, redirect);

  if (action === 'login') {
    const state = crypto.randomBytes(16).toString('hex');
    const params = new URLSearchParams({ response_type: 'code', client_id: CLIENT_ID, scope: 'identify', state, redirect_uri: redirect });
    return go(res, `https://discord.com/oauth2/authorize?${params}`, cookie('state', state, 600));
  }
  if (action === 'logout') return go(res, PAGE, cookie('session', '', 0));

  const user = unseal(readCookie(req, 'session'));
  if (!user) return send(res, 401, { error: 'Log in first.' });

  if (action === 'servers') {
    const owned = await db(`?key=eq.meta&value->>ownerId=eq.${user.id}&select=guild_id,value`);
    const trusted = await db(`?key=eq.meta&value=cs.${encodeURIComponent(JSON.stringify({ trusted: [user.id] }))}&select=guild_id,value`);
    const unique = new Map([...owned, ...trusted].filter(r => allowed(r.value, user.id)).map(r => [r.guild_id, r.value]));
    return send(res, 200, { user: user.name, servers: [...unique].map(([id, m]) => ({ id, name: m.name, icon: m.icon })) });
  }

  const id = query.get('id') || '';
  if (!/^\d{5,21}$/.test(id)) return send(res, 400, { error: 'Pick a server.' });
  const meta = (await db(`?guild_id=eq.${id}&key=eq.meta&select=value`))[0]?.value;
  if (!allowed(meta, user.id)) return send(res, 403, { error: "You can't manage that server." });

  if (action === 'server' && req.method === 'GET') {
    return send(res, 200, {
      name: meta.name, channels: meta.channels, settings: meta.settings,
      online: Date.now() - meta.updatedAt < 180_000, results: meta.results || [],
    });
  }

  if (action === 'save' && req.method === 'POST') {
    // Only this website's own page may send saves.
    let from = '';
    try { from = new URL(req.headers.origin).host; } catch { /* no origin */ }
    if (from !== req.headers.host || !String(req.headers['content-type']).startsWith('application/json')) {
      return send(res, 403, { error: 'Blocked.' });
    }
    const { changes } = await readBody(req);
    const entries = changes && typeof changes === 'object' && !Array.isArray(changes) ? Object.entries(changes) : [];
    const simple = v => v === null || ['boolean', 'number'].includes(typeof v) || (typeof v === 'string' && v.length <= 30);
    if (!entries.length || entries.length > 40 || !entries.every(([, v]) => simple(v))) return send(res, 400, { error: 'Nothing to save.' });
    const request = crypto.randomBytes(8).toString('hex');
    await db('', {
      method: 'POST', headers: { Prefer: 'return=minimal' },
      body: JSON.stringify({ guild_id: id, key: `req:${request}`, value: { by: user.id, changes, at: Date.now() } }),
    });
    return send(res, 200, { request });
  }
  return send(res, 404, { error: 'Nothing here.' });
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try { await route(req, res); }
  catch (e) {
    console.error(e);
    send(res, 500, { error: "The website couldn't do that. The Vercel logs say why." });
  }
};
