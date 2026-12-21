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

test('forwards a Threads OAuth success to the local callback without changing Instagram or Facebook callbacks', async () => {
  const state = 'a'.repeat(48);
  const server = createBridgeServer({ appId: '', appSecret: '', fetchImpl: async () => { throw new Error('Threads bridge must not exchange the code.'); } });
  await runServer(server, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/auth/threads/callback?code=threads-one-time-code&state=${state}`, { redirect: 'manual' });
    assert.equal(response.status, 303);
    const redirect = new URL(response.headers.get('location'));
    assert.equal(redirect.origin, 'http://127.0.0.1:47321');
    assert.equal(redirect.pathname, '/auth/threads/callback');
    assert.equal(redirect.searchParams.get('code'), 'threads-one-time-code');
    assert.equal(redirect.searchParams.get('state'), state);
    assert.equal(redirect.searchParams.has('access_token'), false);
  });
});

test('forwards Threads OAuth errors safely and rejects invalid state', async () => {
  const server = createBridgeServer({ appId: '', appSecret: '', fetchImpl: async () => { throw new Error('Threads bridge must not exchange the code.'); } });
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

