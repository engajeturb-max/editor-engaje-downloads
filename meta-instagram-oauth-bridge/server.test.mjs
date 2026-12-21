import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createBridgeServer } from './server.mjs';

async function runServer(server, run) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try { await run(`http://127.0.0.1:${port}`); }
  finally { await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())); }
}

test('exchanges Facebook OAuth server-side and redeems a short-lived one-time Page handoff', async () => {
  const appId = '123456789012345';
  const secret = 'test-secret-not-output';
  const state = 'c'.repeat(48);
  const expectedUserProof = crypto.createHmac('sha256', secret).update('long-user-token').digest('hex');
  const expectedPageProof = crypto.createHmac('sha256', secret).update('page-token-123').digest('hex');
  const seen = [];
  const fetchImpl = async (input, options = {}) => {
    const url = new URL(String(input));
    seen.push({ url: new URL(url), options });
    if (url.pathname.endsWith('/oauth/access_token') && options.method === 'POST') {
      const body = new URLSearchParams(options.body);
      assert.equal(body.get('client_id'), appId);
      assert.equal(body.get('client_secret'), secret);
      assert.equal(body.get('redirect_uri'), 'https://engaje-meta-instagram-oauth-bridge.onrender.com/auth/facebook-pages/callback');
      return Response.json({ access_token: 'short-user-token' });
    }
    if (url.pathname.endsWith('/oauth/access_token')) return Response.json({ access_token: 'long-user-token' });
    if (url.pathname.endsWith('/me/permissions')) {
      assert.equal(url.searchParams.get('appsecret_proof'), expectedUserProof);
      return Response.json({ data: ['pages_show_list', 'pages_read_engagement', 'pages_manage_posts', 'business_management', 'read_insights'].map((permission) => ({ permission, status: 'granted' })) });
    }
    if (url.pathname.endsWith('/me/accounts')) {
      assert.equal(url.searchParams.get('appsecret_proof'), expectedUserProof);
      if (url.searchParams.get('after') === 'cursor-page-2') { return Response.json({ data: [{ id: '987655', name: 'Segunda Página teste', access_token: 'page-token-456', tasks: ['CREATE_CONTENT'] }] }); }
      return Response.json({ data: [{ id: '987654', name: 'Página teste', access_token: 'page-token-123', tasks: ['CREATE_CONTENT'], picture: { data: { url: 'https://cdn.example.test/page.png' } } }], paging: { next: 'https://graph.facebook.com/v26.0/me/accounts?after=cursor-page-2', cursors: { after: 'cursor-page-2' } } });
    }
    throw new Error(`Unexpected Graph request ${url.pathname}`);
  };
  const server = createBridgeServer({ appId, appSecret: secret, fetchImpl });

  await runServer(server, async (baseUrl) => {
    const callback = await fetch(`${baseUrl}/auth/facebook-pages/callback?code=meta-one-time-code&state=${state}`, { redirect: 'manual' });
    assert.equal(callback.status, 303);
    const redirect = new URL(callback.headers.get('location'));
    assert.equal(redirect.origin, 'http://127.0.0.1:47321');
    assert.equal(redirect.pathname, '/auth/facebook-pages/callback');
    assert.equal(redirect.searchParams.get('state'), state);
    assert.match(redirect.searchParams.get('handoff_id'), /^[A-Za-z0-9_-]{43}$/u);
    assert.equal(redirect.searchParams.has('code'), false);
    assert.equal(redirect.searchParams.has('access_token'), false);

    const redeemed = await fetch(`${baseUrl}/auth/facebook-pages/redeem`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ handoff_id: redirect.searchParams.get('handoff_id'), state })
    });
    assert.equal(redeemed.status, 200);
    const data = await redeemed.json();
    assert.equal(data.pages.length, 2);
    assert.equal(data.pages[0].id, '987654');
    assert.equal(data.pages[0].access_token, 'page-token-123');
    assert.equal(data.pages[0].appsecret_proof, expectedPageProof);
    assert.deepEqual(data.pages[0].tasks, ['CREATE_CONTENT']);
    assert.deepEqual(data.pages[0].granted_permissions, ['pages_show_list', 'pages_read_engagement', 'pages_manage_posts', 'business_management', 'read_insights']);
    assert.equal(data.pages[1].id, '987655');
    assert.equal(data.pages[1].name, 'Segunda Página teste');
    assert.equal(data.pages[1].access_token, 'page-token-456');

    const replay = await fetch(`${baseUrl}/auth/facebook-pages/redeem`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ handoff_id: redirect.searchParams.get('handoff_id'), state })
    });
    assert.equal(replay.status, 410);
  });

  assert.equal(seen.length, 5);
  assert.equal(JSON.stringify(seen.map(({ url }) => url.toString())).includes('meta-one-time-code'), false);
});

test('lists and returns every Page when optional read_insights was not granted', async () => {
  const state = 'd'.repeat(48);
  let graphCalls = 0;
  const fetchImpl = async (input, options = {}) => {
    const url = new URL(String(input));
    graphCalls += 1;
    if (url.pathname.endsWith('/oauth/access_token') && options.method === 'POST') return Response.json({ access_token: 'short' });
    if (url.pathname.endsWith('/oauth/access_token')) return Response.json({ access_token: 'long' });
    if (url.pathname.endsWith('/me/permissions')) return Response.json({ data: ['pages_show_list', 'pages_read_engagement', 'pages_manage_posts', 'business_management'].map((permission) => ({ permission, status: 'granted' })) });
    if (url.pathname.endsWith('/me/accounts')) return Response.json({ data: [{ id: '54321', name: 'Página para publicar', access_token: 'page-token', tasks: ['CREATE_CONTENT'] }] });
    throw new Error(`Unexpected Graph request ${url.pathname}`);
  };
  const server = createBridgeServer({ appId: '123456789', appSecret: 'secret', fetchImpl });
  await runServer(server, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/auth/facebook-pages/callback?code=code&state=${state}`, { redirect: 'manual' });
    const redirect = new URL(response.headers.get('location'));
    assert.equal(response.status, 303);
    assert.equal(redirect.searchParams.get('state'), state);
    assert.match(redirect.searchParams.get('handoff_id'), /^[A-Za-z0-9_-]{43}$/u);
    const redeemed = await fetch(`${baseUrl}/auth/facebook-pages/redeem`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ handoff_id: redirect.searchParams.get('handoff_id'), state })
    });
    assert.equal(redeemed.status, 200);
    const payload = await redeemed.json();
    assert.equal(payload.pages.length, 1);
    assert.equal(payload.pages[0].id, '54321');
    assert.deepEqual(payload.pages[0].granted_permissions, ['pages_show_list', 'pages_read_engagement', 'pages_manage_posts', 'business_management']);
    assert.equal(graphCalls, 4);
  });
});

test('blocks the handoff when a required publishing permission was not granted', async () => {
  const state = 'e'.repeat(48);
  const fetchImpl = async (input, options = {}) => {
    const url = new URL(String(input));
    if (url.pathname.endsWith('/oauth/access_token') && options.method === 'POST') return Response.json({ access_token: 'short' });
    if (url.pathname.endsWith('/oauth/access_token')) return Response.json({ access_token: 'long' });
    if (url.pathname.endsWith('/me/permissions')) return Response.json({ data: [
      { permission: 'pages_show_list', status: 'granted' },
      { permission: 'pages_read_engagement', status: 'granted' },
      { permission: 'pages_manage_posts', status: 'declined' },
      { permission: 'business_management', status: 'granted' }
    ] });
    throw new Error(`Unexpected Graph request ${url.pathname}`);
  };
  const server = createBridgeServer({ appId: '123456789', appSecret: 'secret', fetchImpl });
  await runServer(server, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/auth/facebook-pages/callback?code=code&state=${state}`, { redirect: 'manual' });
    const redirect = new URL(response.headers.get('location'));
    assert.equal(response.status, 303);
    assert.equal(redirect.searchParams.has('handoff_id'), false);
    assert.match(redirect.searchParams.get('error'), /pages_manage_posts/u);
  });
});

test('does not claim a complete Page list when business_management is missing', async () => {
  const state = 'f'.repeat(48);
  let pageListRequested = false;
  const fetchImpl = async (input, options = {}) => {
    const url = new URL(String(input));
    if (url.pathname.endsWith('/oauth/access_token') && options.method === 'POST') return Response.json({ access_token: 'short' });
    if (url.pathname.endsWith('/oauth/access_token')) return Response.json({ access_token: 'long' });
    if (url.pathname.endsWith('/me/permissions')) return Response.json({ data: [
      { permission: 'pages_show_list', status: 'granted' },
      { permission: 'pages_read_engagement', status: 'granted' },
      { permission: 'pages_manage_posts', status: 'granted' },
      { permission: 'business_management', status: 'declined' }
    ] });
    if (url.pathname.endsWith('/me/accounts')) pageListRequested = true;
    throw new Error(`Unexpected Graph request ${url.pathname}`);
  };
  const server = createBridgeServer({ appId: '123456789', appSecret: 'secret', fetchImpl });
  await runServer(server, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/auth/facebook-pages/callback?code=code&state=${state}`, { redirect: 'manual' });
    const redirect = new URL(response.headers.get('location'));
    assert.equal(response.status, 303);
    assert.equal(redirect.searchParams.has('handoff_id'), false);
    assert.match(redirect.searchParams.get('error'), /business_management/u);
  });
  assert.equal(pageListRequested, false);
});

test('rejects malformed OAuth state before calling Meta', async () => {
  let called = false;
  const server = createBridgeServer({ appId: '123456789', appSecret: 'secret', fetchImpl: async () => { called = true; } });
  await runServer(server, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/auth/facebook-pages/callback?code=code&state=bad`, { redirect: 'manual' });
    assert.equal(response.status, 400);
    assert.equal(called, false);
  });
});

test('exchanges Threads OAuth server-side and redeems a short-lived one-time handoff', async () => {
  const appId = '1770521367367196';
  const secret = 'threads-test-secret';
  const state = 'a'.repeat(48);
  const seen = [];
  const fetchImpl = async (input, options = {}) => {
    const url = new URL(String(input));
    seen.push({ url: new URL(url), options });
    if (url.pathname === '/oauth/access_token' && options.method === 'POST') {
      const body = new URLSearchParams(options.body);
      assert.equal(body.get('client_id'), appId);
      assert.equal(body.get('client_secret'), secret);
      assert.equal(body.get('grant_type'), 'authorization_code');
      assert.equal(body.get('redirect_uri'), 'https://engaje-meta-instagram-oauth-bridge.onrender.com/auth/threads/callback');
      assert.equal(body.get('code'), 'threads-one-time-code');
      return Response.json({ access_token: 'short-threads-token', user_id: '424242' });
    }
    if (url.pathname === '/access_token') {
      assert.equal(url.searchParams.get('client_secret'), secret);
      assert.equal(url.searchParams.get('grant_type'), 'th_exchange_token');
      assert.equal(url.searchParams.get('access_token'), 'short-threads-token');
      return Response.json({ access_token: 'long-threads-token', expires_in: 5184000 });
    }
    if (url.pathname === '/v1.0/me') {
      assert.equal(url.searchParams.get('access_token'), 'long-threads-token');
      assert.equal(url.searchParams.get('fields'), 'id,username,threads_profile_picture_url');
      return Response.json({ id: '424242', username: 'threads_test', name: 'Threads Test', threads_profile_picture_url: 'https://cdn.example.test/avatar.jpg' });
    }
    throw new Error(`Unexpected Threads request ${url.pathname}`);
  };
  const server = createBridgeServer({ threadsAppId: appId, threadsAppSecret: secret, fetchImpl });
  await runServer(server, async (baseUrl) => {
    const health = await fetch(`${baseUrl}/healthz/threads`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { configured: true, app_id: appId });

    const response = await fetch(`${baseUrl}/auth/threads/callback?code=threads-one-time-code&state=${state}`, { redirect: 'manual' });
    assert.equal(response.status, 303);
    const redirect = new URL(response.headers.get('location'));
    assert.equal(redirect.origin, 'http://127.0.0.1:47321');
    assert.equal(redirect.pathname, '/auth/threads/callback');
    assert.equal(redirect.searchParams.get('state'), state);
    const handoffId = redirect.searchParams.get('handoff_id');
    assert.match(handoffId, /^[A-Za-z0-9_-]{43}$/u);
    assert.equal(redirect.searchParams.has('code'), false);
    assert.equal(redirect.searchParams.has('access_token'), false);

    const redeemed = await fetch(`${baseUrl}/auth/threads/redeem`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ handoff_id: handoffId, state })
    });
    assert.equal(redeemed.status, 200);
    const payload = await redeemed.json();
    assert.equal(payload.access_token, 'long-threads-token');
    assert.equal(payload.expires_in, 5184000);
    assert.equal(payload.profile.id, '424242');
    assert.equal(payload.profile.username, 'threads_test');

    const replay = await fetch(`${baseUrl}/auth/threads/redeem`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ handoff_id: handoffId, state })
    });
    assert.equal(replay.status, 410);
  });
  assert.equal(seen.length, 3);
  assert.equal(JSON.stringify(seen.map(({ url }) => url.toString())).includes('threads-one-time-code'), false);
});

test('coalesces duplicate Threads callbacks so a one-time authorization code is exchanged once', async () => {
  const state = '9'.repeat(48);
  let shortExchangeCalls = 0;
  const fetchImpl = async (input, options = {}) => {
    const url = new URL(String(input));
    if (url.pathname === '/oauth/access_token' && options.method === 'POST') {
      shortExchangeCalls += 1;
      await new Promise((resolve) => setTimeout(resolve, 30));
      return Response.json({ access_token: 'short-threads-token', user_id: '987654321' });
    }
    if (url.pathname === '/access_token') return Response.json({ access_token: 'long-threads-token', expires_in: 5184000 });
    if (url.pathname === '/v1.0/me') return Response.json({ id: '987654321', username: 'threads_duplicate_test' });
    throw new Error(`Unexpected Threads request ${url.pathname}`);
  };
  const server = createBridgeServer({ threadsAppId: '1770521367367196', threadsAppSecret: 'threads-test-secret', fetchImpl });
  await runServer(server, async (baseUrl) => {
    const callbackUrl = `${baseUrl}/auth/threads/callback?code=one-time-code&state=${state}`;
    const responses = await Promise.all([
      fetch(callbackUrl, { redirect: 'manual' }),
      fetch(callbackUrl, { redirect: 'manual' })
    ]);
    assert.deepEqual(responses.map((response) => response.status), [303, 303]);
    const locations = responses.map((response) => response.headers.get('location'));
    assert.equal(locations[0], locations[1]);
    assert.equal(shortExchangeCalls, 1);

    const redirect = new URL(locations[0]);
    assert.match(redirect.searchParams.get('handoff_id'), /^[A-Za-z0-9_-]{43}$/u);
    const redeemed = await fetch(`${baseUrl}/auth/threads/redeem`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ handoff_id: redirect.searchParams.get('handoff_id'), state })
    });
    assert.equal(redeemed.status, 200);
    assert.equal((await redeemed.json()).profile.username, 'threads_duplicate_test');
  });
});

test('does not reflect the Threads app secret in an OAuth error redirect', async () => {
  const appId = '1770521367367196';
  const secret = 'do-not-reflect-this-secret';
  const state = 'c'.repeat(48);
  const server = createBridgeServer({
    threadsAppId: appId,
    threadsAppSecret: secret,
    fetchImpl: async () => Response.json({ error_message: `Invalid client_secret: ${secret}` }, { status: 400 })
  });
  await runServer(server, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/auth/threads/callback?code=one-time-code&state=${state}`, { redirect: 'manual' });
    assert.equal(response.status, 303);
    const redirect = new URL(response.headers.get('location'));
    assert.equal(redirect.pathname, '/auth/threads/callback');
    assert.equal(redirect.searchParams.get('error'), 'A Meta rejeitou o segredo do app Threads. Atualize a credencial privada do app e tente novamente.');
    assert.equal(redirect.toString().includes(secret), false);
  });
});

test('reports Threads readiness only when its separate App ID and secret are configured', async () => {
  const missing = createBridgeServer({ appId: '', appSecret: '' });
  await runServer(missing, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/healthz/threads`);
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { configured: false, app_id: null });
  });

  const configured = createBridgeServer({ threadsAppId: '1770521367367196', threadsAppSecret: 'threads-test-secret' });
  await runServer(configured, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/healthz/threads`);
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { configured: true, app_id: '1770521367367196' });
  });
});

test('serves Threads deletion instructions and validates Meta deauthorization signatures', async () => {
  const appId = '1770521367367196';
  const secret = 'threads-lifecycle-test-secret';
  const server = createBridgeServer({ threadsAppId: appId, threadsAppSecret: secret });
  await runServer(server, async (baseUrl) => {
    const instructions = await fetch(`${baseUrl}/threads/data-deletion`);
    assert.equal(instructions.status, 200);
    assert.match(instructions.headers.get('content-type'), /text\/html/u);
    const payload = Buffer.from(JSON.stringify({ algorithm: 'HMAC-SHA256', issued_at: Math.floor(Date.now() / 1000), user_id: 'threads-user-987' })).toString('base64url');
    const signature = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
    const signedRequest = `${signature}.${payload}`;
    const valid = await fetch(`${baseUrl}/auth/threads/deauthorize`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ signed_request: signedRequest })
    });
    assert.equal(valid.status, 200);
    assert.deepEqual(await valid.json(), { success: true });

    const deletion = await fetch(`${baseUrl}/threads/data-deletion`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ signed_request: signedRequest })
    });
    assert.equal(deletion.status, 200);
    const deletionResult = await deletion.json();
    assert.match(deletionResult.confirmation_code, /^[a-f0-9]{24}$/u);
    assert.equal(deletionResult.url, `https://engaje-meta-instagram-oauth-bridge.onrender.com/threads/data-deletion?request=${deletionResult.confirmation_code}`);
    assert.equal(JSON.stringify(deletionResult).includes('threads-user-987'), false);

    const status = await fetch(`${baseUrl}/threads/data-deletion?request=${deletionResult.confirmation_code}`);
    assert.equal(status.status, 200);
    const html = await status.text();
    assert.match(html, new RegExp(deletionResult.confirmation_code, 'u'));
    assert.match(html, /Excluir conta/u);
    assert.match(html, /engajeturb@gmail\.com/u);
    assert.match(html, /histórico local de publicações concluídas pode permanecer/u);

    const invalid = await fetch(`${baseUrl}/auth/threads/deauthorize`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ signed_request: `invalid.${payload}` })
    });
    assert.equal(invalid.status, 400);
    assert.deepEqual(await invalid.json(), { error: 'Invalid signed request.' });

    const invalidDeletion = await fetch(`${baseUrl}/threads/data-deletion`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ signed_request: `invalid.${payload}` })
    });
    assert.equal(invalidDeletion.status, 400);
    assert.deepEqual(await invalidDeletion.json(), { error: 'Invalid signed request.' });

    const wrongContentType = await fetch(`${baseUrl}/auth/threads/deauthorize`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}'
    });
    assert.equal(wrongContentType.status, 415);
  });
});

test('forwards Threads OAuth cancellation safely and rejects invalid state', async () => {
  const server = createBridgeServer({ threadsAppId: '', threadsAppSecret: '', fetchImpl: async () => { throw new Error('Threads cancellation must not call Graph.'); } });
  await runServer(server, async (baseUrl) => {
    const failed = await fetch(`${baseUrl}/auth/threads/callback?error=access_denied&error_description=User%20cancelled&state=${'b'.repeat(48)}`, { redirect: 'manual' });
    assert.equal(failed.status, 303);
    const redirect = new URL(failed.headers.get('location'));
    assert.equal(redirect.pathname, '/auth/threads/callback');
    assert.equal(redirect.searchParams.get('state'), 'b'.repeat(48));
    assert.match(redirect.searchParams.get('error') || '', /User cancelled/u);
    assert.equal(redirect.searchParams.has('code'), false);

    const malformed = await fetch(`${baseUrl}/auth/threads/callback?code=code&state=bad`, { redirect: 'manual' });
    assert.equal(malformed.status, 400);
  });
});

