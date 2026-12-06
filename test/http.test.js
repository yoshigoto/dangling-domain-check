import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { once } from 'node:events';
import test from 'node:test';

import { findHttpFingerprint, probeHttpHostname, requestHttpStatus } from '../dangling-domain-check.js';

test('HTTP 検査は解決結果に非公開アドレスが混じる場合、接続せずブロックする', async () => {
    let requestCount = 0;
    const result = await probeHttpHostname('www.example.com', {
        lookupHttpAddresses: async () => [
            { address: '8.8.8.8', family: 4 },
            { address: '10.0.0.1', family: 4 }
        ],
        requestHttpStatus: async () => {
            requestCount++;
            return { status: 'RESPONSE', statusCode: 200 };
        }
    });

    assert.equal(requestCount, 0);
    assert.deepEqual(result, {
        name: 'www.example.com',
        http: { status: 'BLOCKED', error: 'NON_PUBLIC_ADDRESS' },
        https: { status: 'BLOCKED', error: 'NON_PUBLIC_ADDRESS' }
    });
});

test('HTTP 検査はグローバル到達可能ではない特殊用途アドレスをブロックする', async () => {
    for (const address of ['198.18.0.1', 'fec0::1', '2001:2::1']) {
        let requestCount = 0;
        const result = await probeHttpHostname('www.example.com', {
            lookupHttpAddresses: async () => [{ address, family: address.includes(':') ? 6 : 4 }],
            requestHttpStatus: async () => {
                requestCount++;
                return { status: 'RESPONSE', statusCode: 200 };
            }
        });

        assert.equal(requestCount, 0, address);
        assert.deepEqual(result.http, { status: 'BLOCKED', error: 'NON_PUBLIC_ADDRESS' }, address);
        assert.deepEqual(result.https, { status: 'BLOCKED', error: 'NON_PUBLIC_ADDRESS' }, address);
    }
});

test('HTTP 検査の中断時は名前解決も行わない', async () => {
    const controller = new AbortController();
    controller.abort();
    let lookupCount = 0;
    const result = await probeHttpHostname('www.example.com', {
        lookupHttpAddresses: async () => {
            lookupCount++;
            return [];
        }
    }, controller.signal);

    assert.equal(lookupCount, 0);
    assert.deepEqual(result, {
        name: 'www.example.com',
        http: { status: 'ERROR', error: 'ABORTED' },
        https: { status: 'ERROR', error: 'ABORTED' }
    });
});

test('HTTP 検査は 101 Switching Protocols を返し、アップグレードソケットを閉じる', async () => {
    let acceptedSocket;
    let resolveSocketClosed;
    const socketClosed = new Promise(resolve => {
        resolveSocketClosed = resolve;
    });
    const server = net.createServer(socket => {
        acceptedSocket = socket;
        socket.once('close', resolveSocketClosed);
        socket.once('data', () => {
            socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n');
        });
    }).listen(0, '127.0.0.1');
    await once(server, 'listening');

    try {
        const result = await requestHttpStatus(
            'allowed.example.com',
            'http',
            { address: '127.0.0.1', family: 4 },
            undefined,
            { httpPorts: { http: server.address().port } }
        );
        assert.deepEqual(result, { status: 'RESPONSE', statusCode: 101 });
        await socketClosed;
    } finally {
        acceptedSocket?.destroy();
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    }
});

test('HTTP 検査は最初のアドレスで失敗した場合、次の公開アドレスも試す', async () => {
    const addresses = [
        { address: '2001:4860:4860::8888', family: 6 },
        { address: '8.8.8.8', family: 4 }
    ];
    const attempts = [];
    const result = await probeHttpHostname('www.example.com', {
        lookupHttpAddresses: async () => addresses,
        requestHttpStatus: async (_hostname, scheme, address) => {
            attempts.push({ scheme, address: address.address });
            if (address.address === addresses[0].address) {
                return { status: 'ERROR', error: 'CONNECTION_ERROR' };
            }
            return { status: 'RESPONSE', statusCode: scheme === 'http' ? 200 : 204 };
        }
    });

    assert.deepEqual(result.http, { status: 'RESPONSE', statusCode: 200 });
    assert.deepEqual(result.https, { status: 'RESPONSE', statusCode: 204 });
    for (const scheme of ['http', 'https']) {
        assert.deepEqual(
            attempts.filter(attempt => attempt.scheme === scheme).map(attempt => attempt.address),
            addresses.map(address => address.address)
        );
    }
});

test('HTTP アドレスの再試行はプロトコルごとの合計タイムアウトを共有する', async () => {
    const timeouts = [];
    const result = await probeHttpHostname('www.example.com', {
        lookupHttpAddresses: async () => [
            { address: '8.8.8.8', family: 4 },
            { address: '1.1.1.1', family: 4 }
        ],
        httpRequestTimeoutMs: 200,
        requestHttpStatus: async (_hostname, _scheme, _address, _signal, dependencies) => {
            timeouts.push(dependencies.httpRequestTimeoutMs);
            await new Promise(resolve => setTimeout(resolve, dependencies.httpRequestTimeoutMs));
            return { status: 'ERROR', error: 'TIMEOUT' };
        }
    });

    assert.deepEqual(result.http, { status: 'ERROR', error: 'TIMEOUT' });
    assert.deepEqual(result.https, { status: 'ERROR', error: 'TIMEOUT' });
    assert.ok(timeouts.length >= 2 && timeouts.length <= 4);
    assert.ok(timeouts.every(timeout => timeout <= 100));
});

test('HTTP 検査は HEAD だけを送り、リダイレクトを追わずステータスコードを返す', async () => {
    const requests = [];
    const server = http.createServer((request, response) => {
        requests.push({ method: request.method, path: request.url });
        response.writeHead(302, { Location: 'http://127.0.0.1/internal' }).end('not read');
    }).listen(0, '127.0.0.1');
    await once(server, 'listening');

    try {
        const result = await requestHttpStatus(
            'allowed.example.com',
            'http',
            { address: '127.0.0.1', family: 4 },
            undefined,
            { httpPorts: { http: server.address().port } }
        );
        assert.deepEqual(result, { status: 'RESPONSE', statusCode: 302 });
        assert.deepEqual(requests, [{ method: 'HEAD', path: '/' }]);
    } finally {
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    }
});

test('HTTP 検査はテイクオーバーの判別時だけ GET で本文の先頭を読み、本文は結果に含めない', async () => {
    const requests = [];
    const server = http.createServer((request, response) => {
        requests.push(request.method);
        response.writeHead(404, { 'Content-Type': 'text/html' });
        response.write('<p>Repository not found</p>');
        response.end('x'.repeat(200 * 1024));
    }).listen(0, '127.0.0.1');
    await once(server, 'listening');

    try {
        const status = await requestHttpStatus('allowed.example.com', 'http', { address: '127.0.0.1', family: 4 }, undefined,
            { httpPorts: { http: server.address().port }, httpReadBody: true });
        assert.equal(status.statusCode, 404);
        assert.equal(Buffer.byteLength(status.body), 64 * 1024);

        const fingerprint = findHttpFingerprint('team.bitbucket.io');
        const result = await probeHttpHostname('allowed.example.com', {
            lookupHttpAddresses: async () => [{ address: '8.8.8.8', family: 4 }],
            requestHttpStatus: (hostname, scheme, _address, signal, dependencies) => scheme === 'http'
                ? requestHttpStatus(hostname, scheme, { address: '127.0.0.1', family: 4 }, signal,
                    { ...dependencies, httpPorts: { http: server.address().port } })
                : { status: 'ERROR', error: 'CONNECTION_ERROR' }
        }, undefined, fingerprint);
        assert.deepEqual(result, {
            name: 'allowed.example.com',
            http: { status: 'RESPONSE', statusCode: 404 },
            https: { status: 'ERROR', error: 'CONNECTION_ERROR' },
            fingerprint: { service: 'Bitbucket', matched: true, scheme: 'http' }
        });

        assert.deepEqual(requests, ['GET', 'GET']);
    } finally {
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    }
});

test('本文が両方で一致した場合はエラー応答を優先し、未確認を不一致としない', async () => {
    const fingerprint = findHttpFingerprint('team.bitbucket.io');
    const base = { lookupHttpAddresses: async () => [{ address: '8.8.8.8', family: 4 }] };
    const matched = await probeHttpHostname('allowed.example.com', {
        ...base,
        requestHttpStatus: async (_hostname, scheme) => ({
            status: 'RESPONSE', statusCode: scheme === 'http' ? 404 : 200, body: 'Repository not found'
        })
    }, undefined, fingerprint);
    assert.deepEqual(matched.fingerprint, { service: 'Bitbucket', matched: true, scheme: 'http' });
    const unknown = await probeHttpHostname('allowed.example.com', {
        ...base,
        requestHttpStatus: async (_hostname, scheme) => scheme === 'http'
            ? { status: 'RESPONSE', statusCode: 200, body: 'ok' }
            : { status: 'ERROR', error: 'TIMEOUT' }
    }, undefined, fingerprint);
    assert.deepEqual(unknown.fingerprint, { service: 'Bitbucket', matched: null });
    const notMatched = await probeHttpHostname('allowed.example.com', {
        ...base,
        requestHttpStatus: async () => ({ status: 'RESPONSE', statusCode: 200, body: 'ok' })
    }, undefined, fingerprint);
    assert.deepEqual(notMatched.fingerprint, { service: 'Bitbucket', matched: false });
});
