import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import test from 'node:test';

import { probeHttpHostname, requestHttpStatus } from '../dangling-domain-check.js';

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
