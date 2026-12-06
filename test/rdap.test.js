import assert from 'node:assert/strict';
import test from 'node:test';

import { lookupRdap } from '../dangling-domain-check.js';

const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';

function createFetch(routes) {
    const calls = [];
    const fetchImpl = async (url, options) => {
        calls.push({ url: String(url), options });
        const route = routes[String(url)];
        if (!route) return new Response('', { status: 404 });
        const { status = 200, body = '', headers = {} } = route;
        return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers });
    };
    return { fetchImpl, calls };
}

const routes = {
    [BOOTSTRAP_URL]: { body: { services: [[['com', 'net'], ['http://insecure.example/', 'https://rdap.example/']]] } },
    'https://rdap.example/domain/registered.com': {
        body: {
            status: ['Active', 'Client Transfer Prohibited'],
            events: [{ eventAction: 'expiration', eventDate: '2027-01-02T03:04:05Z' }]
        }
    },
    'https://rdap.example/domain/redirected.com': { status: 301, headers: { location: 'http://127.0.0.1/' } },
    'https://rdap.example/domain/huge.com': { body: { status: ['active'], padding: 'x'.repeat(600 * 1024) } }
};
const { fetchImpl, calls } = createFetch(routes);

test('同時に届いた RDAP の問い合わせでも bootstrap の取得は 1 回だけ行う', async () => {
    const results = await Promise.all(['registered.com', 'unregistered.net', 'example.jp'].map(domain => lookupRdap(domain, { fetchImpl })));
    assert.deepEqual(results.map(result => result.status), ['FOUND', 'NOT_FOUND', 'UNSUPPORTED']);
    assert.equal(calls.filter(call => call.url === BOOTSTRAP_URL).length, 1);
});

test('RDAP は bootstrap の HTTPS の URL に問い合わせ、状態と有効期限を返す', async () => {
    const result = await lookupRdap('registered.com', { fetchImpl });
    assert.deepEqual(result, {
        status: 'FOUND',
        url: 'https://rdap.example/domain/registered.com',
        statuses: ['active', 'client transfer prohibited'],
        expiration: '2027-01-02T03:04:05.000Z'
    });
    const domainCall = calls.find(call => call.url.endsWith('/registered.com'));
    assert.equal(domainCall.options.redirect, 'manual');
});

test('RDAP の 404 は登録なし、bootstrap にない TLD は未対応とする', async () => {
    assert.equal((await lookupRdap('unregistered.net', { fetchImpl })).status, 'NOT_FOUND');
    assert.deepEqual(await lookupRdap('example.jp', { fetchImpl }), { status: 'UNSUPPORTED' });
    // bootstrap は 1 回だけ取得する。
    assert.equal(calls.filter(call => call.url === BOOTSTRAP_URL).length, 1);
});

test('RDAP のリダイレクトはたどらず、大きすぎる応答は読み込まない', async () => {
    const redirected = await lookupRdap('redirected.com', { fetchImpl });
    assert.equal(redirected.status, 'ERROR');
    assert.equal(redirected.detail, 'HTTP 301');
    assert.equal(calls.some(call => call.url.startsWith('http://127.0.0.1')), false);

    const huge = await lookupRdap('huge.com', { fetchImpl });
    assert.equal(huge.status, 'ERROR');
    assert.equal(huge.detail, 'FETCH_FAILED');
});
