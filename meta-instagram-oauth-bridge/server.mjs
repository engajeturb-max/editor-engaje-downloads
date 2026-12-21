import http from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const LOCAL_INSTAGRAM_CALLBACK = 'http://127.0.0.1:47321/auth/meta/callback';
const LOCAL_FACEBOOK_CALLBACK = 'http://127.0.0.1:47321/auth/facebook-pages/callback';
const LOCAL_THREADS_CALLBACK = 'http://127.0.0.1:47321/auth/threads/callback';
const REQUIRED_PAGE_SCOPES = ['pages_show_list', 'pages_read_engagement', 'pages_manage_posts', 'business_management'];
const OPTIONAL_PAGE_SCOPES = ['read_insights'];
const OAUTH_STATE = /^[a-f0-9]{48}$/u;
const HANDOFF_ID = /^[A-Za-z0-9_-]{43}$/u;
const HANDOFF_TTL_MS = 3 * 60_000;
const MAX_BODY_BYTES = 16_384;

function secureHeaders() {
  return {
    'cache-control': 'no-store, max-age=0',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'content-security-policy': "default-src 'none'; frame-ancestors 'none'"
  };
}

function reply(res, status, body, type = 'text/plain; charset=utf-8') {
  res.writeHead(status, { ...secureHeaders(), 'content-type': type });
  res.end(body);
}

function json(res, status, value) {
  reply(res, status, JSON.stringify(value), 'application/json; charset=utf-8');
}

async function readJson(req) {
  let bytes = 0;
  const chunks = [];
  for await (const chunk of req) {
    bytes += chunk.length;
    if (bytes > MAX_BODY_BYTES) throw new Error('Payload inválido.');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
}

function graphUrl(version, pathname, params) {
  const url = new URL(`https://graph.facebook.com/${version}${pathname}`);
  for (const [key, value] of Object.entries(params || {})) {
    if (value !== undefined && value !== null) url.searchParams.set(key, String(value));
  }
  return url;
}

function proofFor(token, secret) {
  return crypto.createHmac('sha256', secret).update(token).digest('hex');
}

async function graphGet({ version, pathname, token, secret, fetchImpl, params = {} }) {
  const url = graphUrl(version, pathname, { ...params, access_token: token, appsecret_proof: proofFor(token, secret) });
  const response = await fetchImpl(url, { signal: AbortSignal.timeout(25_000), headers: { 'Cache-Control': 'no-cache' } });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || data.error) throw new Error(data.error?.message || `A Meta respondeu ${response.status} durante o login.`);
  return data;
}

async function exchangeCode({ code, redirectUri, appId, appSecret, version, fetchImpl }) {
  const response = await fetchImpl(graphUrl(version, '/oauth/access_token'), {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'cache-control': 'no-cache' },
    body: new URLSearchParams({ client_id: appId, client_secret: appSecret, redirect_uri: redirectUri, code }),
    signal: AbortSignal.timeout(25_000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.access_token) throw new Error(data.error?.message || `A Meta recusou a troca do código (${response.status}).`);
  return data.access_token;
}

async function exchangeLongLivedToken({ token, appId, appSecret, version, fetchImpl }) {
  const response = await fetchImpl(graphUrl(version, '/oauth/access_token', {
    grant_type: 'fb_exchange_token', client_id: appId, client_secret: appSecret, fb_exchange_token: token
  }), { signal: AbortSignal.timeout(25_000), headers: { 'Cache-Control': 'no-cache' } });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.access_token) throw new Error(data.error?.message || `A Meta não prolongou a sessão (${response.status}).`);
  return data.access_token;
}

async function listPages({ userToken, appSecret, version, fetchImpl }) {
  const pages = [];
  let after = '';
  for (let pageNumber = 0; pageNumber < 25; pageNumber += 1) {
    const params = { fields: 'id,name,access_token,picture{url},tasks', limit: '100' };
    if (after) params.after = after;
    const pageData = await graphGet({ version, pathname: '/me/accounts', token: userToken, secret: appSecret, fetchImpl, params });
    if (Array.isArray(pageData.data)) pages.push(...pageData.data);
    const next = String(pageData.paging?.cursors?.after || '');
    if (!pageData.paging?.next || !next) return pages;
    after = next;
  }
  throw new Error('A Meta retornou uma lista excessivamente grande de Páginas.');
}

function cleanProviderError(params) {
  const value = String(params.get('error_description') || params.get('error_reason') || params.get('error') || 'A autorização foi cancelada.');
  return value.replace(/[\r\n<>]/gu, ' ').slice(0, 400);
}

export function createBridgeServer({
  appId,
  appSecret,
  threadsAppId,
  threadsAppSecret,
  graphVersion = 'v26.0',
  fetchImpl = globalThis.fetch,
  now = Date.now
}) {
  const pendingHandoffs = new Map();
  const version = String(graphVersion || 'v26.0').replace(/^\/+|\/+$/gu, '');
  const appIdentifier = String(appId || '').trim();
  const secret = String(appSecret || '').trim();
  const threadsIdentifier = String(threadsAppId || '').trim();
  const threadsSecret = String(threadsAppSecret || '').trim();
  const threadsConfigured = /^\d{8,30}$/u.test(threadsIdentifier) && threadsSecret.length >= 10;
  const cleanupTimer = setInterval(() => {
    for (const [key, handoff] of pendingHandoffs) if (now() - handoff.createdAt > HANDOFF_TTL_MS) pendingHandoffs.delete(key);
  }, 30_000);
  cleanupTimer.unref?.();

  function localRedirect(path, params) {
    const callback = path === 'instagram' ? LOCAL_INSTAGRAM_CALLBACK
      : path === 'threads' ? LOCAL_THREADS_CALLBACK : LOCAL_FACEBOOK_CALLBACK;
    const target = new URL(callback);
    for (const [key, value] of params) target.searchParams.set(key, value);
    return target.toString();
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'https://callback.invalid');
    if (req.method === 'GET' && url.pathname === '/healthz') return reply(res, 200, 'ok');

    if (req.method === 'GET' && url.pathname === '/healthz/threads') {
      return json(res, threadsConfigured ? 200 : 503, { configured: threadsConfigured, app_id: threadsConfigured ? threadsIdentifier : null });
    }

    if (req.method === 'GET' && url.pathname === '/auth/threads/callback') {
      if (url.search.length > 8192) return reply(res, 400, 'Invalid callback');
      const params = new URLSearchParams();
      for (const [key, value] of url.searchParams) {
        if (!['code', 'state', 'error', 'error_reason', 'error_description', 'error_message'].includes(key) || params.has(key)) return reply(res, 400, 'Invalid callback');
        params.set(key, value);
      }
      const state = params.get('state') || '';
      const code = params.get('code') || '';
      const hasError = ['error', 'error_reason', 'error_description', 'error_message'].some((key) => params.has(key));
      if (!OAUTH_STATE.test(state) || (!code && !hasError) || code.length > 4096) return reply(res, 400, 'Invalid callback');
      if (hasError) {
        res.writeHead(303, { ...secureHeaders(), location: localRedirect('threads', [['state', state], ['error', cleanProviderError(params)]]) });
        return res.end();
      }
      if (!threadsConfigured) {
        res.writeHead(303, { ...secureHeaders(), location: localRedirect('threads', [['state', state], ['error', 'O serviço seguro do Threads ainda não foi configurado.']]) });
        return res.end();
      }
      try {
        const shortResponse = await fetchImpl('https://graph.threads.com/oauth/access_token', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded', 'cache-control': 'no-cache' },
          body: new URLSearchParams({
            client_id: threadsIdentifier,
            client_secret: threadsSecret,
            grant_type: 'authorization_code',
            redirect_uri: 'https://engaje-meta-instagram-oauth-bridge.onrender.com/auth/threads/callback',
            code
          }),
          signal: AbortSignal.timeout(25_000)
        });
        const shortToken = await shortResponse.json().catch(() => ({}));
        if (!shortResponse.ok || !shortToken.access_token) throw new Error(shortToken.error_message || shortToken.error?.message || `Threads recusou a troca do código (${shortResponse.status}).`);

        const longUrl = new URL('https://graph.threads.com/access_token');
        longUrl.searchParams.set('grant_type', 'th_exchange_token');
        longUrl.searchParams.set('client_secret', threadsSecret);
        longUrl.searchParams.set('access_token', shortToken.access_token);
        const longResponse = await fetchImpl(longUrl, { signal: AbortSignal.timeout(25_000), headers: { 'cache-control': 'no-cache' } });
        const longToken = await longResponse.json().catch(() => ({}));
        if (!longResponse.ok || !longToken.access_token) throw new Error(longToken.error_message || longToken.error?.message || `Threads não liberou token de longa duração (${longResponse.status}).`);

        const profileUrl = new URL('https://graph.threads.com/v1.0/me');
        profileUrl.searchParams.set('fields', 'id,username,threads_profile_picture_url');
        profileUrl.searchParams.set('access_token', longToken.access_token);
        const profileResponse = await fetchImpl(profileUrl, { signal: AbortSignal.timeout(25_000), headers: { 'cache-control': 'no-cache' } });
        const profile = await profileResponse.json().catch(() => ({}));
        if (!profileResponse.ok || !(profile.id || shortToken.user_id)) throw new Error(profile.error_message || profile.error?.message || `Threads não retornou o perfil (${profileResponse.status}).`);
        const handoffId = crypto.randomBytes(32).toString('base64url');
        for (const [key, value] of pendingHandoffs) if (now() - value.createdAt > HANDOFF_TTL_MS) pendingHandoffs.delete(key);
        if (pendingHandoffs.size >= 1000) pendingHandoffs.delete(pendingHandoffs.keys().next().value);
        pendingHandoffs.set(handoffId, {
          state,
          provider: 'threads',
          accessToken: longToken.access_token,
          expiresIn: Number(longToken.expires_in) || null,
          profile: { ...profile, id: String(profile.id || shortToken.user_id) },
          createdAt: now()
        });
        res.writeHead(303, { ...secureHeaders(), location: localRedirect('threads', [['state', state], ['handoff_id', handoffId]]) });
        return res.end();
      } catch (error) {
        const safe = String(error?.message || 'Threads recusou a conexão.').replace(/[\r\n<>]/gu, ' ').slice(0, 400);
        res.writeHead(303, { ...secureHeaders(), location: localRedirect('threads', [['state', state], ['error', safe]]) });
        return res.end();
      }
    }

    if (req.method === 'POST' && url.pathname === '/auth/threads/redeem') {
      if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') return json(res, 415, { error: 'Formato de confirmação inválido.' });
      let body;
      try { body = await readJson(req); } catch { return json(res, 400, { error: 'Confirmação de conexão inválida.' }); }
      const handoffId = String(body.handoff_id || '');
      const state = String(body.state || '');
      if (!HANDOFF_ID.test(handoffId) || !OAUTH_STATE.test(state)) return json(res, 400, { error: 'A confirmação temporária expirou ou é inválida. Conecte o Threads novamente.' });
      const handoff = pendingHandoffs.get(handoffId);
      pendingHandoffs.delete(handoffId);
      if (!handoff || handoff.provider !== 'threads' || handoff.state !== state || now() - handoff.createdAt > HANDOFF_TTL_MS) return json(res, 410, { error: 'A confirmação temporária expirou ou já foi usada. Conecte o Threads novamente.' });
      return json(res, 200, { profile: handoff.profile, access_token: handoff.accessToken, expires_in: handoff.expiresIn });
    }

    if (req.method === 'POST' && url.pathname === '/auth/facebook-pages/redeem') {
      if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') return json(res, 415, { error: 'Formato de confirmação inválido.' });
      let body;
      try { body = await readJson(req); } catch { return json(res, 400, { error: 'Confirmação de conexão inválida.' }); }
      const handoffId = String(body.handoff_id || '');
      const state = String(body.state || '');
      if (!HANDOFF_ID.test(handoffId) || !OAUTH_STATE.test(state)) return json(res, 400, { error: 'A confirmação temporária expirou ou é inválida. Conecte a Página novamente.' });
      const handoff = pendingHandoffs.get(handoffId);
      pendingHandoffs.delete(handoffId);
      if (!handoff || handoff.state !== state || now() - handoff.createdAt > HANDOFF_TTL_MS) return json(res, 410, { error: 'A confirmação temporária expirou ou já foi usada. Conecte a Página novamente.' });
      return json(res, 200, { pages: handoff.pages });
    }

    if (req.method !== 'GET' || url.pathname !== '/auth/facebook-pages/callback') {
      if (req.method !== 'GET' || url.pathname !== '/auth/meta/callback') return reply(res, 404, 'Not found');
      if (url.search.length > 8192) return reply(res, 400, 'Invalid callback');
      const params = new URLSearchParams();
      for (const [key, value] of url.searchParams) {
        if (!['code', 'state', 'error', 'error_reason', 'error_description'].includes(key) || params.has(key)) return reply(res, 400, 'Invalid callback');
        params.set(key, value);
      }
      const state = params.get('state') || '';
      const hasError = params.has('error') || params.has('error_reason');
      if (!OAUTH_STATE.test(state) || (!hasError && !(params.get('code') || '').slice(0, 4097))) return reply(res, 400, 'Invalid callback');
      if ((params.get('code') || '').length > 4096) return reply(res, 400, 'Invalid callback');
      res.writeHead(303, { ...secureHeaders(), location: localRedirect('instagram', params) });
      return res.end();
    }

    if (url.search.length > 8192) return reply(res, 400, 'Invalid callback');
    const params = new URLSearchParams();
    for (const [key, value] of url.searchParams) {
      if (!['code', 'state', 'error', 'error_reason', 'error_description'].includes(key) || params.has(key)) return reply(res, 400, 'Invalid callback');
      params.set(key, value);
    }
    const state = params.get('state') || '';
    const code = params.get('code') || '';
    if (!OAUTH_STATE.test(state) || (!code && !params.has('error') && !params.has('error_reason')) || code.length > 4096) return reply(res, 400, 'Invalid callback');
    if (params.has('error') || params.has('error_reason')) {
      res.writeHead(303, { ...secureHeaders(), location: localRedirect('facebook', [['state', state], ['error', cleanProviderError(params)]]) });
      return res.end();
    }
    if (!appIdentifier || !secret || !/^\d{8,30}$/u.test(appIdentifier)) return reply(res, 503, 'Facebook Pages OAuth is not configured.');

    try {
      const shortToken = await exchangeCode({ code, redirectUri: 'https://engaje-meta-instagram-oauth-bridge.onrender.com/auth/facebook-pages/callback', appId: appIdentifier, appSecret: secret, version, fetchImpl });
      const userToken = await exchangeLongLivedToken({ token: shortToken, appId: appIdentifier, appSecret: secret, version, fetchImpl });
      const permissionData = await graphGet({ version, pathname: '/me/permissions', token: userToken, secret, fetchImpl });
      const granted = new Set((Array.isArray(permissionData.data) ? permissionData.data : [])
        .filter((entry) => String(entry.status || '').toLowerCase() === 'granted')
        .map((entry) => String(entry.permission || '')));
      const missing = REQUIRED_PAGE_SCOPES.filter((scope) => !granted.has(scope));
      if (missing.length) throw new Error(`Permissões não concedidas: ${missing.join(', ')}. Escolha “Editar configurações”, selecione as Páginas e conceda as permissões solicitadas.`);

      const rawPages = await listPages({ userToken, appSecret: secret, version, fetchImpl });
      const pages = rawPages.map((page) => {
        const pageToken = String(page.access_token || '');
        const pageId = String(page.id || '');
        const name = String(page.name || '').trim();
        if (!/^\d{1,30}$/u.test(pageId) || !name || name.length > 200 || !pageToken || pageToken.length > 4096) return null;
        return {
          id: pageId,
          name,
          access_token: pageToken,
          appsecret_proof: proofFor(pageToken, secret),
          tasks: Array.isArray(page.tasks) ? page.tasks.map((task) => String(task).trim().toUpperCase()).filter(Boolean) : [],
          granted_permissions: [...REQUIRED_PAGE_SCOPES, ...OPTIONAL_PAGE_SCOPES].filter((scope) => granted.has(scope)),
          picture_url: /^https:\/\//iu.test(String(page.picture?.data?.url || '')) ? String(page.picture.data.url) : null
        };
      }).filter(Boolean);
      if (!pages.length) throw new Error('A Meta não listou Páginas acessíveis. No login, selecione as Páginas em “Editar configurações”, conceda pages_show_list, pages_read_engagement, pages_manage_posts e business_management, e confirme que o perfil tem função no negócio associado. Para publicar, a Página precisa da tarefa “Criar conteúdo” (CREATE_CONTENT). Para métricas, a autorização também precisa conceder read_insights e a Página precisa da tarefa “Analisar” (ANALYZE).');

      const handoffId = crypto.randomBytes(32).toString('base64url');
      for (const [key, value] of pendingHandoffs) if (now() - value.createdAt > HANDOFF_TTL_MS) pendingHandoffs.delete(key);
      if (pendingHandoffs.size >= 1000) pendingHandoffs.delete(pendingHandoffs.keys().next().value);
      pendingHandoffs.set(handoffId, { state, pages, createdAt: now() });
      res.writeHead(303, { ...secureHeaders(), location: localRedirect('facebook', [['state', state], ['handoff_id', handoffId]]) });
      return res.end();
    } catch (error) {
      const safe = String(error?.message || 'A Meta recusou a conexão.').replace(/[\r\n<>]/gu, ' ').slice(0, 400);
      res.writeHead(303, { ...secureHeaders(), location: localRedirect('facebook', [['state', state], ['error', safe]]) });
      return res.end();
    }
  });

  server.on('close', () => clearInterval(cleanupTimer));
  server.pendingHandoffs = pendingHandoffs;
  return server;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = createBridgeServer({
    appId: process.env.META_APP_ID,
    appSecret: process.env.META_APP_SECRET,
    threadsAppId: process.env.THREADS_APP_ID,
    threadsAppSecret: process.env.THREADS_APP_SECRET,
    graphVersion: process.env.META_GRAPH_VERSION || 'v26.0'
  });
  const port = Number(process.env.PORT || 10000);
  server.listen(port, '0.0.0.0', () => console.log(`Meta OAuth bridge listening on ${port}`));
}

