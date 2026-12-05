import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { once } from 'node:events';
import test from 'node:test';

import { createApp } from '../dangling-domain-check.js';
import { buildWorld } from './fake-dns.js';

async function withServer(dependencies, callback) {
    const server = createApp(dependencies).listen(0, '127.0.0.1');
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
        await callback(base);
    } finally {
        server.close();
    }
}

const { dependencies } = buildWorld({
    comDelegations: { 'example.com': [{ ns: 'ns1.old-dns.net' }] },
    extraZones: [{ name: 'example.com', ip: '198.51.100.10', records: [] }]
});

test('POST /api/check は検査結果を返す', async () => {
    await withServer(dependencies, async base => {
        const response = await fetch(`${base}/api/check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: 'https://Example.com/' })
        });
        assert.equal(response.status, 200);
        const result = await response.json();
        assert.equal(result.success, true);
        assert.equal(result.target, 'example.com');
        assert.equal(result.severity, 'danger');
    });
});

test('不正なドメイン名と不正な JSON は 400 を返す', async () => {
    await withServer(dependencies, async base => {
        for (const body of [JSON.stringify({ domain: 'bad_name!' }), JSON.stringify({ domain: 1 }), '{']) {
            const response = await fetch(`${base}/api/check`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body
            });
            assert.equal(response.status, 400);
            const result = await response.json();
            assert.equal(result.success, false);
            assert.equal(Object.hasOwn(result, 'stack'), false);
        }
    });
});

test('subdomains と ct は入力したドメイン名の下の名前と真偽値だけを受け付ける', async () => {
    await withServer(dependencies, async base => {
        const post = body => fetch(`${base}/api/check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });
        for (const extra of [
            { subdomains: ['www.example.org'] },
            { subdomains: ['example.com'] },
            { subdomains: 'a.example.com' },
            { subdomains: Array.from({ length: 101 }, (_, index) => `h${index}.example.com`) },
            { ct: 'yes' }
        ]) {
            const response = await post({ domain: 'example.com', ...extra });
            assert.equal(response.status, 400);
            assert.equal((await response.json()).error, 'INVALID_SUBDOMAINS');
        }

        const response = await post({ domain: 'example.com', subdomains: ['A.example.com', 'a.example.com'] });
        assert.equal(response.status, 200);
        const result = await response.json();
        assert.deepEqual(result.subdomains, { candidates: 1, checked: 1, skipped: 0, ct: { status: 'NOT_REQUESTED' } });
    });
});

test('画面は日本語と英語で返し、インラインスクリプトを CSP のハッシュで許可する', async () => {
    const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
    const hash = crypto.createHash('sha256').update(script, 'utf8').digest('base64');

    await withServer(dependencies, async base => {
        const ja = await fetch(`${base}/`);
        const jaHtml = await ja.text();
        assert.match(jaHtml, /<html lang="ja">/);
        assert.match(jaHtml, /<title>DNS参照先の失効・放置チェッカー<\/title>/);
        const csp = ja.headers.get('content-security-policy');
        assert.match(csp, new RegExp(`'sha256-${hash.replace(/[+/]/g, '\\$&')}'`));
        assert.doesNotMatch(csp, /unsafe-inline'[^;]*script|script-src[^;]*unsafe-inline/);

        const en = await (await fetch(`${base}/en/`)).text();
        assert.match(en, /<html lang="en">/);
        assert.match(en, /<title>DNS Reference Expiration and Abandonment Checker<\/title>/);
    });
});
