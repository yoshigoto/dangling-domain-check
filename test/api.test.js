import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { once } from 'node:events';
import test from 'node:test';

import { createApp } from '../dangling-domain-check.js';
import { buildWorld } from './fake-dns.js';

async function withServer(dependencies, callback, options = {}) {
    const server = createApp({ ...dependencies, ...options }).listen(0, '127.0.0.1');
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
        assert.equal(result.severity, 'warning');
        assert.equal(result.registrationIncomplete, true);
        assert.equal(result.domains.find(domain => domain.domain === 'old-dns.net').registrationStatus, 'UNKNOWN');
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

test('登録単位を求められない入力は DNS 問い合わせ前に拒否する', async () => {
    const world = buildWorld();
    await withServer(world.dependencies, async base => {
        for (const domain of ['com', 'https://COM/', 'co.jp', '192.0.2.1']) {
            const response = await fetch(`${base}/api/check`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain })
            });
            assert.equal(response.status, 400, domain);
            assert.deepEqual(await response.json(), { success: false, error: 'INVALID_DOMAIN' });
        }
        assert.deepEqual(world.queries, []);
        const response = await fetch(`${base}/api/check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: 'foo.co.jp' })
        });
        assert.equal(response.status, 200);
        const result = await response.json();
        assert.equal(result.targetRegistrable, 'foo.co.jp');
        assert.ok(result.domains.some(domain => domain.domain === 'foo.co.jp'));

        const unknownTld = await fetch(`${base}/api/check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: 'example.cmo' })
        });
        assert.equal(unknownTld.status, 200);
        const unknownResult = await unknownTld.json();
        assert.equal(unknownResult.domains.find(domain => domain.domain === 'example.cmo').dns.status, 'TLD_NOT_FOUND');
        assert.equal(unknownResult.severity, 'warning');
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
        assert.deepEqual(result.subdomains, {
            candidates: 1,
            checked: 0,
            skipped: 0,
            failed: [{ name: 'a.example.com', error: 'NO_NS_ADDRESS', sources: [{ type: 'REQUESTED' }] }],
            ct: { status: 'NOT_REQUESTED' }
        });
        assert.equal(result.incomplete, true);
    }, { subdomainCheckEnabled: true });
});

test('最大長に近い名前を100件含む有効なリクエストを受け付ける', async () => {
    const longName = `h${'a'.repeat(62)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(45)}.example.com`;
    const body = JSON.stringify({ domain: 'example.com', subdomains: Array(100).fill(longName) });
    assert.ok(Buffer.byteLength(body) > 16 * 1024);
    await withServer(dependencies, async base => {
        const response = await fetch(`${base}/api/check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body
        });
        assert.equal(response.status, 200);
        const result = await response.json();
        assert.deepEqual(result.subdomains, {
            candidates: 1,
            checked: 0,
            skipped: 0,
            failed: [{ name: longName, error: 'NO_NS_ADDRESS', sources: [{ type: 'REQUESTED' }] }],
            ct: { status: 'NOT_REQUESTED' }
        });
    }, { subdomainCheckEnabled: true });
});

test('サブドメイン検査が無効なら、CT と直接指定の両方を API で拒否し、画面にも状態を示す', async () => {
    await withServer(dependencies, async base => {
        for (const extra of [{ ct: true }, { subdomains: ['www.example.com'] }]) {
            const response = await fetch(`${base}/api/check`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain: 'example.com', ...extra })
            });
            assert.equal(response.status, 403);
            assert.deepEqual(await response.json(), { success: false, error: 'SUBDOMAIN_CHECK_DISABLED' });
        }

        const html = await (await fetch(base)).text();
        assert.match(html, /data-subdomain-check-enabled="false"/);
        assert.match(html, /id="include-subdomains-control" hidden/);
        assert.match(html, /label\.checkbox-label\[hidden\]\s*\{\s*display:\s*none;\s*\}/);
        assert.match(html, /data-http-check-enabled="false"/);
        assert.match(html, /id="include-http-check-control" hidden/);
        assert.doesNotMatch(html, /subdomain-check-disabled-note|http-check-disabled-note/);
        assert.doesNotMatch(html, /このサーバーでは (サブドメイン検査|HTTP\/HTTPS 検査) が無効です。/);
    });
});

test('サブドメイン検査を有効にした画面ではチェック項目を表示する', async () => {
    await withServer(dependencies, async base => {
        const html = await (await fetch(base)).text();
        assert.match(html, /data-subdomain-check-enabled="true"/);
        assert.match(html, /id="include-subdomains-control"/);
        assert.doesNotMatch(html, /id="include-subdomains-control" hidden/);
        assert.match(html, /<div class="domain-input-row">\s*<input type="text" id="domain"[^>]*>\s*<button id="start-btn"[^>]*>調査スタート<\/button>/);
        assert.match(html, /data-http-check-enabled="false"/);
        assert.match(html, /id="include-http-check-control" hidden/);
        assert.doesNotMatch(html, /subdomain-check-disabled-note|http-check-disabled-note/);
    }, { subdomainCheckEnabled: true });
});

test('HTTP 検査は明示的に有効化され、許可ドメイン以外を拒否する', async () => {
    await withServer(dependencies, async base => {
        const post = body => fetch(`${base}/api/check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });
        const disabled = await post({ domain: 'example.com', http: true });
        assert.equal(disabled.status, 403);
        assert.deepEqual(await disabled.json(), { success: false, error: 'HTTP_CHECK_DISABLED' });

        const invalid = await post({ domain: 'example.com', http: 'yes' });
        assert.equal(invalid.status, 400);
        assert.deepEqual(await invalid.json(), { success: false, error: 'INVALID_HTTP_CHECK' });
    });

    await withServer(dependencies, async base => {
        const response = await fetch(`${base}/api/check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: 'notexample.com', http: true })
        });
        assert.equal(response.status, 403);
        assert.deepEqual(await response.json(), { success: false, error: 'HTTP_CHECK_NOT_ALLOWED' });
    }, { httpCheckEnabled: true, httpCheckAllowedDomains: ['example.com'] });

    await withServer(dependencies, async base => {
        const response = await fetch(`${base}/api/check`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: 'example.com', http: true })
        });
        assert.equal(response.status, 200);
        const result = await response.json();
        assert.deepEqual(result.httpChecks, {
            candidates: 0,
            checked: 0,
            skipped: 0,
            failed: [],
            results: []
        });
    }, { httpCheckEnabled: true, httpCheckAllowedDomains: ['example.com'] });
});

test('HTTP 検査を有効にした画面では項目を表示し、許可リストなしの設定は拒否する', async () => {
    await withServer(dependencies, async base => {
        const html = await (await fetch(base)).text();
        assert.match(html, /data-http-check-enabled="true"/);
        assert.match(html, /id="include-http-check-control"/);
        assert.doesNotMatch(html, /id="include-http-check-control" hidden/);
        assert.doesNotMatch(html, /subdomain-check-disabled-note|http-check-disabled-note/);
    }, { httpCheckEnabled: true, httpCheckAllowedDomains: ['example.com'] });

    assert.throws(
        () => createApp({ httpCheckEnabled: true }),
        /HTTP_CHECK_ENABLED requires HTTP_CHECK_ALLOWED_DOMAINS/
    );
    assert.throws(
        () => createApp({ httpCheckEnabled: true, httpCheckAllowedDomains: ['com'] }),
        /HTTP_CHECK_ALLOWED_DOMAINS must contain registrable domain names/
    );
    assert.throws(
        () => createApp({ httpCheckEnabled: true, httpCheckAllowedDomains: ['github.io'] }),
        /HTTP_CHECK_ALLOWED_DOMAINS must contain registrable domain names/
    );
});

test('画面は日本語と英語で返し、インラインスクリプトを CSP のハッシュで許可する', async () => {
    const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
    const hash = crypto.createHash('sha256').update(script, 'utf8').digest('base64');

    await withServer(dependencies, async base => {
        const ja = await fetch(`${base}/`);
        const jaHtml = await ja.text();
        assert.match(jaHtml, /<html lang="ja" data-subdomain-check-enabled="false" data-http-check-enabled="false">/);
        assert.match(jaHtml, /<title>DNS参照先の失効・放置チェッカー<\/title>/);
        const csp = ja.headers.get('content-security-policy');
        assert.match(csp, new RegExp(`'sha256-${hash.replace(/[+/]/g, '\\$&')}'`));
        assert.doesNotMatch(csp, /unsafe-inline'[^;]*script|script-src[^;]*unsafe-inline/);

        const en = await (await fetch(`${base}/en/`)).text();
        assert.match(en, /<html lang="en" data-subdomain-check-enabled="false" data-http-check-enabled="false">/);
        assert.match(en, /<title>DNS Reference Expiration and Abandonment Checker<\/title>/);
    });
});
