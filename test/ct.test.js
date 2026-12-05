import assert from 'node:assert/strict';
import test from 'node:test';

import { lookupCt, parseCtNames, searchCertSpotter } from '../dangling-domain-check.js';

function createFetch(handler) {
    const calls = [];
    const fetchImpl = async (url, options) => {
        calls.push({ url: String(url), options });
        return handler(String(url));
    };
    return { fetchImpl, calls };
}

const json = (body, status = 200) => new Response(JSON.stringify(body), { status });

test('CT ログの名前は、入力した名前の下のホスト名だけを新しい順に取り出す', () => {
    const names = parseCtNames([
        { name_value: 'old.example.com\n*.wild.example.com', entry_timestamp: '2020-01-01T00:00:00' },
        { name_value: 'new.example.com\nexample.com\nuser@example.com', entry_timestamp: '2024-01-01T00:00:00' },
        { name_value: 'OLD.example.com\nexample.org\nnotexample.com\nbad_name.example.com', entry_timestamp: '2022-06-01T00:00:00' },
        { name_value: 5 },
        null
    ], 'example.com');

    assert.deepEqual(names, ['new.example.com', 'old.example.com', 'wild.example.com']);
    assert.deepEqual(parseCtNames({ not: 'an array' }, 'example.com'), []);
});

test('CT ログは crt.sh に問い合わせ、結果をキャッシュする', async () => {
    const { fetchImpl, calls } = createFetch(() => json([{ name_value: 'a.cache-test.com', entry_timestamp: '2024-01-01T00:00:00' }]));
    const first = await lookupCt('cache-test.com', { fetchImpl });
    const second = await lookupCt('cache-test.com', { fetchImpl });

    assert.deepEqual(first, { status: 'OK', source: 'crt.sh', names: ['a.cache-test.com'] });
    assert.deepEqual(second, first);
    assert.equal(calls.length, 1);
    const url = new URL(calls[0].url);
    assert.equal(url.origin, 'https://crt.sh');
    assert.equal(url.searchParams.get('q'), '%.cache-test.com');
    assert.equal(calls[0].options.redirect, 'manual');
});

test('crt.sh が失敗したら Cert Spotter で代替し、ページ数の上限に達したら一部のみとして示す', async () => {
    const { fetchImpl, calls } = createFetch(url => {
        if (url.startsWith('https://crt.sh/')) return json({}, 502);
        const after = new URL(url).searchParams.get('after');
        if (after === '2') return json([{ id: '3', dns_names: ['c.fallback.com'], not_before: '2024-03-01T00:00:00Z' }]);
        if (after === '1') return json([{ id: '2', dns_names: ['b.fallback.com'], not_before: '2024-02-01T00:00:00Z' }]);
        return json([{ id: '1', dns_names: ['a.fallback.com', '*.w.fallback.com'], not_before: '2024-01-01T00:00:00Z' }]);
    });
    const result = await lookupCt('fallback.com', { fetchImpl });

    assert.deepEqual(result, { status: 'OK', source: 'certspotter', names: ['c.fallback.com', 'b.fallback.com', 'a.fallback.com', 'w.fallback.com'], partial: true });
    assert.equal(calls.length, 4);
    assert.ok(calls.slice(1).every(call => call.url.startsWith('https://api.certspotter.com/v1/issuances?domain=fallback.com&include_subdomains=true')));
});

test('crt.sh の不正な JSON 形状は失敗として扱い、Cert Spotter に代替する', async () => {
    const { fetchImpl, calls } = createFetch(url => {
        if (url.startsWith('https://crt.sh/')) return json({ error: 'temporarily unavailable' });
        return json([]);
    });
    const result = await lookupCt('invalid-shape.com', { fetchImpl });

    assert.deepEqual(result, { status: 'OK', source: 'certspotter', names: [] });
    assert.equal(calls.length, 2);
});

test('Cert Spotter は空のページで最後までたどったものとして扱う', async () => {
    const { fetchImpl } = createFetch(url => {
        if (url.startsWith('https://crt.sh/')) return json({}, 504);
        return new URL(url).searchParams.has('after') ? json([]) : json([{ id: '1', dns_names: ['a.complete.com'], not_before: '2024-01-01T00:00:00Z' }]);
    });
    assert.deepEqual(await lookupCt('complete.com', { fetchImpl }), { status: 'OK', source: 'certspotter', names: ['a.complete.com'] });
});

test('Cert Spotter の不正応答は失敗、最終 ID 欠落は部分結果として扱う', async () => {
    const invalid = await lookupCt('invalid-certspotter.com', {
        fetchImpl: createFetch(url => url.startsWith('https://crt.sh/') ? json({}, 502) : json({ error: 'bad response' })).fetchImpl
    });
    assert.deepEqual(invalid, { status: 'ERROR', detail: 'crt.sh HTTP 502, certspotter INVALID_RESPONSE' });

    const missingId = await lookupCt('missing-id.com', {
        fetchImpl: createFetch(url => url.startsWith('https://crt.sh/')
            ? json({}, 502)
            : json([{ dns_names: ['a.missing-id.com'], not_before: '2024-01-01T00:00:00Z' }])).fetchImpl
    });
    assert.deepEqual(missingId, {
        status: 'OK',
        source: 'certspotter',
        names: ['a.missing-id.com'],
        partial: true
    });
});

test('Cert Spotter の複数ページでタイムアウトを共有する', async () => {
    let calls = 0;
    const fetchImpl = async (url, { signal }) => {
        calls++;
        if (calls === 1) return json([{ id: '1', dns_names: ['a.timeout.com'], not_before: '2024-01-01T00:00:00Z' }]);
        return new Promise((resolve, reject) => {
            signal.addEventListener('abort', () => reject(signal.reason), { once: true });
        });
    };
    const keepAlive = setTimeout(() => {}, 100);
    let result;
    try {
        result = await searchCertSpotter('timeout.com', undefined, fetchImpl, 20);
    } finally {
        clearTimeout(keepAlive);
    }

    assert.equal(calls, 2);
    assert.deepEqual(result, {
        entries: [{ name_value: 'a.timeout.com', entry_timestamp: '2024-01-01T00:00:00Z' }],
        partial: true
    });
});

test('CT ログの取得失敗は、状態を示す ERROR として返す', async () => {
    const http = await lookupCt('http-error.com', { fetchImpl: createFetch(() => json({}, 502)).fetchImpl });
    assert.deepEqual(http, { status: 'ERROR', detail: 'crt.sh HTTP 502, certspotter HTTP 502' });

    const redirect = await lookupCt('redirect.com', {
        fetchImpl: createFetch(() => new Response('', { status: 302, headers: { location: 'http://127.0.0.1/' } })).fetchImpl
    });
    assert.deepEqual(redirect, { status: 'ERROR', detail: 'crt.sh HTTP 302, certspotter HTTP 302' });

    const invalid = await lookupCt('invalid-json.com', { fetchImpl: createFetch(() => new Response('<html>', { status: 200 })).fetchImpl });
    assert.deepEqual(invalid, { status: 'ERROR', detail: 'crt.sh FETCH_FAILED, certspotter FETCH_FAILED' });

    const huge = await lookupCt('huge.com', {
        fetchImpl: createFetch(() => new Response('[]', { status: 200, headers: { 'content-length': String(9 * 1024 * 1024) } })).fetchImpl
    });
    assert.deepEqual(huge, { status: 'ERROR', detail: 'crt.sh FETCH_FAILED, certspotter FETCH_FAILED' });
});
