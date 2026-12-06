import assert from 'node:assert/strict';
import test from 'node:test';

import { checkDomain, evaluateZone, findTakeoverService, getRegistrableDomain } from '../dangling-domain-check.js';
import { buildWorld } from './fake-dns.js';

const NOW = Date.parse('2026-12-01T00:00:00Z');
const DAY = 24 * 60 * 60 * 1000;

const exampleZone = (records = []) => ({
    name: 'example.com',
    ip: '198.51.100.10',
    records: [
        { type: 'A', name: 'example.com', data: '192.0.2.1' },
        ...records
    ]
});
const dnsHostZone = {
    name: 'dns-host.net',
    ip: '203.0.113.53',
    records: [
        { type: 'NS', name: 'dns-host.net', data: 'ns.dns-host.net' },
        { type: 'A', name: 'ns.dns-host.net', data: '203.0.113.53' },
        { type: 'A', name: 'cdn.dns-host.net', data: '192.0.2.80' }
    ]
};
const dnsHostDelegation = { 'dns-host.net': [{ ns: 'ns.dns-host.net', ip: '203.0.113.53' }] };

function healthyWorld({ exampleNs = ['ns1.dns-host.net'], wwwTarget = 'cdn.dns-host.net', exampleRecords = [], comDelegations = {}, netDelegations = {}, extraZones = [] } = {}) {
    return buildWorld({
        comDelegations: { 'example.com': exampleNs.map(ns => ({ ns })), ...comDelegations },
        netDelegations: { ...dnsHostDelegation, ...netDelegations },
        extraZones: [
            exampleZone([
                ...exampleNs.map(ns => ({ type: 'NS', name: 'example.com', data: ns })),
                { type: 'CNAME', name: 'www.example.com', data: wwwTarget },
                ...exampleRecords
            ]),
            dnsHostZone,
            ...extraZones
        ],
        nameserverAddresses: { 'ns1.dns-host.net': ['198.51.100.10'] }
    });
}

function byDomain(result) {
    return Object.fromEntries(result.domains.map(domain => [domain.domain, domain]));
}

test('getRegistrableDomain は ICANN セクションの登録単位を返す', () => {
    assert.equal(getRegistrableDomain('ns1.old-example.co.jp'), 'old-example.co.jp');
    assert.equal(getRegistrableDomain('NS1.Example.COM.'), 'example.com');
    // 私的なサフィックスはレジストリの登録単位ではないため使わない。
    assert.equal(getRegistrableDomain('someone.github.io'), 'github.io');
    assert.equal(getRegistrableDomain('com'), null);
});

test('登録単位を求められない対象は直接検査できない', async () => {
    const world = buildWorld();
    for (const target of ['com', 'co.jp', '192.0.2.1']) {
        await assert.rejects(checkDomain(target, world.dependencies), { message: 'INVALID_DOMAIN' });
    }
    assert.deepEqual(world.queries, []);
});

test('参照先がすべて正常なら ok を返し、NS と CNAME の参照を集める', async () => {
    const { dependencies } = healthyWorld();
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });

    assert.equal(result.severity, 'ok');
    assert.equal(result.zone.apex, 'example.com');
    assert.deepEqual(result.zone.parentNs, ['ns1.dns-host.net']);
    assert.deepEqual(result.zone.childNs, ['ns1.dns-host.net']);
    assert.deepEqual(
        result.references.map(reference => `${reference.type}:${reference.owner}->${reference.value}`),
        [
            'TARGET:example.com->example.com',
            'NS_PARENT:example.com->ns1.dns-host.net',
            'NS_CHILD:example.com->ns1.dns-host.net',
            'CNAME:www.example.com->cdn.dns-host.net'
        ]
    );
    const domains = byDomain(result);
    assert.equal(domains['example.com'].isTarget, true);
    assert.equal(domains['dns-host.net'].dns.status, 'DELEGATED');
    assert.deepEqual(domains['dns-host.net'].referenceTypes, ['NS_PARENT', 'NS_CHILD', 'CNAME']);
    assert.equal(result.references.at(-1).targetOutcome, 'ANSWER');
    assert.equal(result.incomplete, false);
});

test('入力名と www の CNAME 連鎖で失敗した名前と理由を返し、不完全な結果にする', async () => {
    for (const failedName of ['example.com', 'www.example.com']) {
        const world = healthyWorld();
        const query = world.dependencies.queryDirectlyUDP;
        world.dependencies.queryDirectlyUDP = async (name, serverIp, cache, qType, options) => {
            if (name === failedName && qType === 'A') return { error: 'TIMEOUT', name, serverIp, qType };
            return query(name, serverIp, cache, qType, options);
        };
        const result = await checkDomain('example.com', { ...world.dependencies, now: () => NOW });

        assert.deepEqual(result.cnameChecks.failed, [{ name: failedName, error: 'TIMEOUT' }]);
        assert.equal(result.severity, 'ok');
        assert.equal(result.incomplete, true);
    }
});

test('最初の NS 探索に失敗した場合、ゾーンと www の未確認を示す', async () => {
    const world = healthyWorld();
    const query = world.dependencies.queryDirectlyUDP;
    let failed = false;
    world.dependencies.queryDirectlyUDP = async (name, serverIp, cache, qType, options) => {
        if (!failed && name === 'example.com' && qType === 'NS') {
            failed = true;
            return { error: 'TIMEOUT', name, serverIp, qType };
        }
        return query(name, serverIp, cache, qType, options);
    };
    const result = await checkDomain('example.com', { ...world.dependencies, now: () => NOW });
    assert.equal(result.zone.targetError, 'TIMEOUT');
    assert.equal(result.zone.apex, null);
    assert.deepEqual(result.cnameChecks.skipped, [{ name: 'www.example.com', reason: 'ZONE_UNKNOWN' }]);
    assert.equal(result.incomplete, true);
    assert.equal(world.queries.some(query => query.includes('|www.example.com|A')), false);
});

test('親ゾーンの委任後に NS 探索が失敗した場合も www を未確認とする', async () => {
    const world = healthyWorld({
        exampleRecords: [{ type: 'A', name: 'dev.example.com', data: '192.0.2.9' }]
    });
    const query = world.dependencies.queryDirectlyUDP;
    let failed = false;
    world.dependencies.queryDirectlyUDP = async (name, serverIp, cache, qType, options) => {
        if (!failed && name === 'dev.example.com' && serverIp === '198.51.100.10' && qType === 'NS') {
            failed = true;
            return { error: 'TIMEOUT', name, serverIp, qType };
        }
        return query(name, serverIp, cache, qType, options);
    };
    const result = await checkDomain('dev.example.com', { ...world.dependencies, now: () => NOW });
    assert.equal(result.zone.apex, 'example.com');
    assert.equal(result.zone.targetError, 'TIMEOUT');
    assert.deepEqual(result.cnameChecks.skipped, [{ name: 'www.dev.example.com', reason: 'ZONE_UNKNOWN' }]);
    assert.equal(result.incomplete, true);
    assert.equal(world.queries.some(query => query.includes('|www.dev.example.com|A')), false);
});

test('NS 探索が成功して入力名がゾーン頂点でなければ www は未確認にしない', async () => {
    const world = healthyWorld({
        exampleRecords: [{ type: 'A', name: 'dev.example.com', data: '192.0.2.9' }]
    });
    const result = await checkDomain('dev.example.com', { ...world.dependencies, now: () => NOW });
    assert.equal(result.zone.apex, 'example.com');
    assert.notEqual(result.zone.targetOutcome, 'ERROR');
    assert.deepEqual(result.cnameChecks.skipped, []);
});

test('入力名への委任後に NS 探索が失敗しても www を検査する', async () => {
    const world = healthyWorld();
    const query = world.dependencies.queryDirectlyUDP;
    let failed = false;
    world.dependencies.queryDirectlyUDP = async (name, serverIp, cache, qType, options) => {
        if (!failed && name === 'example.com' && serverIp === '198.51.100.10' && qType === 'NS') {
            failed = true;
            return { error: 'TIMEOUT', name, serverIp, qType };
        }
        return query(name, serverIp, cache, qType, options);
    };
    const result = await checkDomain('example.com', { ...world.dependencies, now: () => NOW });
    assert.equal(result.zone.apex, 'example.com');
    assert.equal(result.zone.targetError, 'TIMEOUT');
    assert.deepEqual(result.cnameChecks.skipped, []);
    assert.ok(world.queries.some(query => query.includes('|www.example.com|A')));
    assert.equal(result.incomplete, true);
});

test('NS のドメインが DNS に存在せず登録状態が不明の場合は warning とする', async () => {
    // old-dns.net は net ゾーンに委任がなく NXDOMAIN になる。NS 名も解決できない。
    const { dependencies } = buildWorld({
        comDelegations: { 'example.com': [{ ns: 'ns1.old-dns.net' }] },
        extraZones: [exampleZone()]
    });
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });
    const domains = byDomain(result);

    assert.equal(result.severity, 'warning');
    assert.equal(domains['old-dns.net'].dns.status, 'NXDOMAIN');
    assert.equal(domains['old-dns.net'].severity, 'warning');
    assert.deepEqual(domains['old-dns.net'].reasons, ['NXDOMAIN']);
    assert.deepEqual(domains['old-dns.net'].rdap, { status: 'DISABLED' });
    // 委任先が応答しないため、入力したドメイン自体は lame になる。
    assert.equal(domains['example.com'].dns.status, 'LAME');
    assert.equal(result.zone.childStatus, 'NO_NS_ADDRESS');
    assert.deepEqual(result.zone.parentNs, ['ns1.old-dns.net']);
});

test('CNAME の参照先ドメインが DNS に存在せず登録状態が不明の場合は warning とする', async () => {
    const { dependencies } = healthyWorld({ wwwTarget: 'shop.gone-saas.com' });
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });
    const domains = byDomain(result);

    assert.equal(result.severity, 'warning');
    assert.equal(domains['gone-saas.com'].severity, 'warning');
    assert.deepEqual(domains['gone-saas.com'].referenceTypes, ['CNAME']);
    const cname = result.references.find(reference => reference.type === 'CNAME');
    assert.equal(cname.value, 'shop.gone-saas.com');
    assert.equal(cname.targetOutcome, 'NXDOMAIN');
    // ドメイン単位で判定済みのため、参照単位の判定は付けない。
    assert.equal(cname.severity, undefined);
});

test('findTakeoverService はサフィックスより下の名前だけに一致する', () => {
    assert.equal(findTakeoverService('gone-app.azurewebsites.net'), 'Microsoft Azure');
    assert.equal(findTakeoverService('GONE.ElasticBeanstalk.com.'), 'AWS Elastic Beanstalk');
    assert.equal(findTakeoverService('azurewebsites.net'), null);
    assert.equal(findTakeoverService('notazurewebsites.net'), null);
});

test('既知サービスの NXDOMAIN は要確認の警告とし、HTTP の状態コードでは重大度を変えない', async () => {
    const { dependencies } = healthyWorld({
        wwwTarget: 'gone-app.azurewebsites.net',
        netDelegations: { 'azurewebsites.net': [{ ns: 'ns.azurewebsites.net', ip: '203.0.113.90' }] },
        extraZones: [{
            name: 'azurewebsites.net', ip: '203.0.113.90',
            records: [
                { type: 'NS', name: 'azurewebsites.net', data: 'ns.azurewebsites.net' },
                { type: 'A', name: 'live-app.azurewebsites.net', data: '192.0.2.120' }
            ]
        }]
    });
    for (const httpCheck of [false, true]) {
        const result = await checkDomain('example.com', {
            ...dependencies, now: () => NOW, httpCheck,
            httpCheckEnabled: true, httpCheckAllowedDomains: ['example.com'],
            probeHttpHostname: async name => ({
                name, http: { status: 'RESPONSE', statusCode: 404 }, https: { status: 'RESPONSE', statusCode: 404 }
            })
        });
        const cname = result.references.find(reference => reference.type === 'CNAME');

        assert.equal(byDomain(result)['azurewebsites.net'].severity, 'ok');
        assert.equal(cname.targetOutcome, 'NXDOMAIN');
        assert.equal(cname.severity, 'warning');
        assert.equal(cname.reason, 'TAKEOVER_SERVICE');
        assert.equal(cname.service, 'Microsoft Azure');
        assert.equal(result.severity, 'warning');
    }
});

test('他者のドメインで参照先が NXDOMAIN の CNAME は warning とする', async () => {
    const { dependencies } = healthyWorld({ wwwTarget: 'missing.dns-host.net' });
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });
    const cname = result.references.find(reference => reference.type === 'CNAME');

    assert.equal(cname.severity, 'warning');
    assert.equal(cname.reason, 'DANGLING_CNAME');
    assert.equal(cname.service, undefined);
    assert.equal(result.severity, 'warning');
});

test('同じドメイン内で参照先が NXDOMAIN の CNAME は caution とする', async () => {
    const { dependencies } = healthyWorld({ wwwTarget: 'old.example.com' });
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });
    const cname = result.references.find(reference => reference.type === 'CNAME');

    assert.equal(cname.severity, 'caution');
    assert.equal(cname.reason, 'DANGLING_CNAME_INTERNAL');
    assert.equal(result.severity, 'caution');
});

test('既定と指定サブドメインの CNAME 循環は設定異常として警告する', async () => {
    for (const [start, other, requestedSubdomains] of [
        ['www.example.com', 'alias.example.com', []],
        ['shop.example.com', 'shop.example.com', ['shop.example.com']]
    ]) {
        const world = healthyWorld({
            wwwTarget: start === 'www.example.com' ? other : 'cdn.dns-host.net',
            exampleRecords: start === other
                ? [{ type: 'CNAME', name: start, data: start }]
                : [{ type: 'CNAME', name: other, data: start }]
        });
        const result = await checkDomain('example.com', { ...world.dependencies, requestedSubdomains, now: () => NOW });
        const loop = result.references.find(reference => reference.reason === 'CNAME_LOOP');
        assert.equal(loop?.targetOutcome, 'CNAME_LOOP');
        assert.equal(loop.severity, 'warning');
        assert.equal(result.severity, 'warning');
        assert.equal(result.incomplete, false);
        assert.deepEqual(result.cnameChecks.failed, []);
        if (result.subdomains) assert.deepEqual(result.subdomains.failed, []);
    }
});

test('CNAME の連鎖では、参照先が内部かどうかを入力したドメイン名と比べて判定する', async () => {
    const aliasZone = target => ({
        name: 'alias-host.net', ip: '203.0.113.60',
        records: [
            { type: 'NS', name: 'alias-host.net', data: 'ns.alias-host.net' },
            { type: 'CNAME', name: 'alias.alias-host.net', data: target }
        ]
    });
    const world = target => healthyWorld({
        wwwTarget: 'alias.alias-host.net',
        netDelegations: { 'alias-host.net': [{ ns: 'ns.alias-host.net', ip: '203.0.113.60' }] },
        extraZones: [aliasZone(target)]
    });
    const lastCname = result => result.references.filter(reference => reference.type === 'CNAME').at(-1);

    // 途中の名前と同じドメインでも、入力したドメイン名から見れば第三者のドメイン。
    const external = lastCname(await checkDomain('example.com', { ...world('missing.alias-host.net').dependencies, now: () => NOW }));
    assert.equal(external.owner, 'alias.alias-host.net');
    assert.equal(external.targetOutcome, 'NXDOMAIN');
    assert.equal(external.severity, 'warning');
    assert.equal(external.reason, 'DANGLING_CNAME');

    // 第三者のドメインを経由しても、最後の参照先が入力したドメイン内なら内部。
    const internal = lastCname(await checkDomain('example.com', { ...world('old.example.com').dependencies, now: () => NOW }));
    assert.equal(internal.value, 'old.example.com');
    assert.equal(internal.targetOutcome, 'NXDOMAIN');
    assert.equal(internal.severity, 'caution');
    assert.equal(internal.reason, 'DANGLING_CNAME_INTERNAL');
});

test('同じゾーン内で存在しない参照先は、CNAME を含む NXDOMAIN 応答でも CNAME の参照先として扱う', async () => {
    const aliasZone = {
        name: 'alias-host.net', ip: '203.0.113.60',
        records: [
            { type: 'NS', name: 'alias-host.net', data: 'ns.alias-host.net' },
            { type: 'CNAME', name: 'alias.alias-host.net', data: 'missing.alias-host.net' }
        ]
    };
    const { dependencies } = healthyWorld({
        wwwTarget: 'alias.alias-host.net',
        netDelegations: { 'alias-host.net': [{ ns: 'ns.alias-host.net', ip: '203.0.113.60' }] },
        extraZones: [aliasZone]
    });
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });
    const cnames = result.references.filter(reference => reference.type === 'CNAME');

    assert.deepEqual(cnames.map(reference => [reference.owner, reference.value]), [
        ['www.example.com', 'alias.alias-host.net'],
        ['alias.alias-host.net', 'missing.alias-host.net']
    ]);
    assert.equal(cnames[0].targetOutcome, 'CNAME');
    assert.equal(cnames[1].targetOutcome, 'NXDOMAIN');
    assert.equal(cnames[1].reason, 'DANGLING_CNAME');
    assert.equal(result.severity, 'warning');
});

test('入力した名前が同じゾーン内の存在しない名前への CNAME でも、宙に浮いた参照として検出する', async () => {
    const { dependencies } = buildWorld({
        comDelegations: { 'example.com': [{ ns: 'ns.example.com', ip: '198.51.100.10' }] },
        extraZones: [{
            name: 'example.com', ip: '198.51.100.10',
            records: [
                { type: 'NS', name: 'example.com', data: 'ns.example.com' },
                { type: 'A', name: 'ns.example.com', data: '198.51.100.10' },
                { type: 'CNAME', name: 'shop.example.com', data: 'old.example.com' }
            ]
        }]
    });
    const result = await checkDomain('shop.example.com', { ...dependencies, now: () => NOW });
    const cname = result.references.find(reference => reference.type === 'CNAME');

    assert.equal(cname.value, 'old.example.com');
    assert.equal(cname.targetOutcome, 'NXDOMAIN');
    assert.equal(cname.reason, 'DANGLING_CNAME_INTERNAL');
    assert.equal(result.severity, 'caution');
});

test('CNAME の連鎖をたどり、それぞれの参照先を調べる', async () => {
    const { dependencies } = healthyWorld({
        wwwTarget: 'alias.dns-host.net',
        netDelegations: { 'second-hop.net': [{ ns: 'ns.second-hop.net', ip: '203.0.113.70' }] },
        extraZones: [{
            name: 'second-hop.net', ip: '203.0.113.70',
            records: [
                { type: 'NS', name: 'second-hop.net', data: 'ns.second-hop.net' },
                { type: 'A', name: 'final.second-hop.net', data: '192.0.2.99' }
            ]
        }]
    });
    dnsHostZone.records.push({ type: 'CNAME', name: 'alias.dns-host.net', data: 'final.second-hop.net' });
    try {
        const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });
        const chain = result.references.filter(reference => reference.type === 'CNAME');
        assert.deepEqual(chain.map(reference => `${reference.owner}->${reference.value}:${reference.targetOutcome}`), [
            'www.example.com->alias.dns-host.net:CNAME',
            'alias.dns-host.net->final.second-hop.net:ANSWER'
        ]);
        assert.equal(byDomain(result)['second-hop.net'].severity, 'ok');
    } finally {
        dnsHostZone.records.pop();
    }
});

test('委任先が応答しないドメインは lame として warning にする', async () => {
    const { dependencies } = healthyWorld({
        exampleNs: ['ns1.dns-host.net', 'ns.lame-host.net'],
        netDelegations: { 'lame-host.net': [{ ns: 'ns.lame-host.net', ip: '203.0.113.99' }] },
        extraZones: [{ name: 'lame-host.net', ip: '203.0.113.99', rcode: 'REFUSED' }]
    });
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });
    const lame = byDomain(result)['lame-host.net'];

    assert.equal(result.severity, 'warning');
    assert.equal(lame.dns.status, 'LAME');
    assert.equal(lame.dns.error, 'REFUSED');
    assert.deepEqual(lame.dns.nameservers, ['ns.lame-host.net']);
    assert.deepEqual(lame.reasons, ['LAME']);
});

test('委任されたゾーンの権威サーバーが応答しない場合は、ネームサーバーのドメインが正常でも warning とする', async () => {
    const { dependencies } = buildWorld({
        comDelegations: { 'example.com': [{ ns: 'ns.example.com', ip: '198.51.100.10' }] },
        extraZones: [
            {
                name: 'example.com', ip: '198.51.100.10',
                delegations: { 'sub.example.com': [{ ns: 'ns.sub.example.com', ip: '203.0.113.9' }] },
                records: [
                    { type: 'NS', name: 'example.com', data: 'ns.example.com' },
                    { type: 'A', name: 'ns.example.com', data: '198.51.100.10' }
                ]
            },
            { name: 'sub.example.com', ip: '203.0.113.9', rcode: 'REFUSED' }
        ]
    });
    const result = await checkDomain('www.sub.example.com', { ...dependencies, now: () => NOW });

    assert.equal(result.zone.apex, 'sub.example.com');
    assert.equal(result.zone.childStatus, 'REFUSED');
    assert.equal(result.zone.severity, 'warning');
    assert.equal(result.zone.reason, 'ZONE_LAME');
    assert.equal(result.severity, 'warning');
    assert.ok(result.domains.every(domain => domain.severity === 'ok'));
});

test('親の NS 名ごとに監査し、一部の委任先だけが無応答でも注意を示す', async () => {
    const world = buildWorld({
        comDelegations: { 'example.com': [
            { ns: 'ns1.example.com', ip: '198.51.100.10' },
            { ns: 'ns2.example.com', ip: '198.51.100.11' }
        ] },
        extraZones: [exampleZone([
            { type: 'NS', name: 'example.com', data: 'ns1.example.com' },
            { type: 'NS', name: 'example.com', data: 'ns2.example.com' }
        ])]
    });
    const result = await checkDomain('example.com', { ...world.dependencies, now: () => NOW });

    assert.deepEqual(result.zone.nameserverChecks.map(({ nsName, status, error }) => ({ nsName, status, error })), [
        { nsName: 'ns1.example.com', status: 'OK', error: undefined },
        { nsName: 'ns2.example.com', status: 'UNREACHABLE', error: 'TIMEOUT' }
    ]);
    assert.equal(result.zone.childStatus, 'ANSWER');
    assert.equal(result.zone.reason, 'ZONE_NS_UNREACHABLE');
    assert.equal(result.severity, 'caution');
    assert.equal(result.incomplete, false);
});

test('同じ NS 名のアドレスは権威応答があるまで試し、上限で残ったものは未確認にする', async () => {
    const records = [
        { ns: 'ns1.example.com', ip: '198.51.100.11' },
        { ns: 'ns1.example.com', ip: '198.51.100.10' },
        { ns: 'ns2.example.com', ip: '198.51.100.12' },
        { ns: 'ns2.example.com', ip: '198.51.100.13' },
        { ns: 'ns2.example.com', ip: '198.51.100.14' }
    ];
    const world = buildWorld({
        comDelegations: { 'example.com': records },
        extraZones: [exampleZone([{ type: 'NS', name: 'example.com', data: 'ns1.example.com' }])]
    });
    const result = await checkDomain('example.com', { ...world.dependencies, now: () => NOW });

    assert.deepEqual(result.zone.nameserverChecks.map(({ nsName, status, error }) => ({ nsName, status, error })), [
        { nsName: 'ns1.example.com', status: 'OK', error: undefined },
        { nsName: 'ns2.example.com', status: 'UNKNOWN', error: 'ADDRESS_LIMIT' }
    ]);
    assert.equal(result.zone.severity, undefined);
    assert.equal(result.incomplete, true);
});

test('NS の問い合わせ数の上限を超えた名前は未確認とし、権威応答なしと区別する', async () => {
    const names = Array.from({ length: 9 }, (_, i) => `ns${i}.example.com`);
    const world = buildWorld({
        comDelegations: { 'example.com': names.map((ns, i) => ({ ns, ip: `198.51.100.${10 + i}` })) },
        extraZones: names.map((ns, i) => ({
            name: 'example.com', ip: `198.51.100.${10 + i}`,
            records: [{ type: 'NS', name: 'example.com', data: ns }]
        }))
    });
    const result = await checkDomain('example.com', { ...world.dependencies, now: () => NOW });
    assert.equal(result.zone.nameserverChecks.filter(check => check.status === 'OK').length, 8);
    assert.deepEqual(result.zone.nameserverChecks[8], { side: 'PARENT', nsName: names[8], status: 'UNKNOWN', error: 'NAMESERVER_LIMIT' });
    assert.equal(result.incomplete, true);
    assert.equal(result.zone.severity, undefined);
});

function subZoneWorld({ glue }) {
    return buildWorld({
        comDelegations: { 'example.com': [{ ns: 'ns.example.com', ip: '198.51.100.10' }] },
        extraZones: [
            {
                name: 'example.com', ip: '198.51.100.10',
                delegations: { 'sub.example.com': [glue ? { ns: 'ns.sub.example.com', ip: '203.0.113.9' } : { ns: 'ns.other-host.net' }] },
                records: [
                    { type: 'NS', name: 'example.com', data: 'ns.example.com' },
                    { type: 'A', name: 'ns.example.com', data: '198.51.100.10' }
                ]
            },
            {
                name: 'sub.example.com', ip: '203.0.113.9',
                records: [
                    { type: 'NS', name: 'sub.example.com', data: 'ns.sub.example.com' },
                    { type: 'A', name: 'ns.sub.example.com', data: '203.0.113.9' }
                ]
            }
        ]
    });
}

test('委任先が権威を持たずに NS を返す場合は、ゾーンを提供していないものとして warning とする', async () => {
    const { dependencies } = subZoneWorld({ glue: true });
    const query = dependencies.queryDirectlyUDP;
    dependencies.queryDirectlyUDP = async (...args) => {
        const response = await query(...args);
        return args[1] === '203.0.113.9' ? { ...response, flags: 0 } : response;
    };
    const result = await checkDomain('sub.example.com', { ...dependencies, now: () => NOW });

    assert.equal(result.zone.childStatus, 'NOT_AUTHORITATIVE');
    assert.deepEqual(result.zone.nameserverChecks, [{ side: 'PARENT', nsName: 'ns.sub.example.com', ip: '203.0.113.9', status: 'LAME', error: 'NOT_AUTHORITATIVE' }]);
    assert.equal(result.zone.reason, 'ZONE_LAME');
    assert.equal(result.severity, 'warning');
});

test('NS が NODATA でも権威応答があれば委任先を正常に確認したとする', async () => {
    const world = buildWorld({
        comDelegations: { 'example.com': [{ ns: 'ns.example.com', ip: '198.51.100.10' }] },
        extraZones: [exampleZone()]
    });
    const result = await checkDomain('example.com', { ...world.dependencies, now: () => NOW });
    assert.equal(result.zone.childStatus, 'NODATA');
    assert.deepEqual(result.zone.nameserverChecks, [{ side: 'PARENT', nsName: 'ns.example.com', ip: '198.51.100.10', status: 'OK' }]);
    assert.equal(result.zone.severity, undefined);
    assert.equal(result.incomplete, false);
});

test('glue のない NS 名もそれぞれ確認する', async () => {
    const names = Array.from({ length: 5 }, (_, i) => `ns${i}.example.com`);
    const world = buildWorld({
        comDelegations: { 'example.com': names.map(ns => ({ ns })) },
        extraZones: [exampleZone([{ type: 'NS', name: 'example.com', data: names[0] }])],
        nameserverAddresses: Object.fromEntries(names.map(name => [name, ['198.51.100.10']]))
    });
    const result = await checkDomain('example.com', { ...world.dependencies, now: () => NOW });
    assert.equal(result.zone.nameserverChecks.filter(check => check.status === 'OK').length, 5);
    assert.equal(result.incomplete, false);
});

test('ネームサーバー名の解決中に中断された場合は、ゾーンを lame とは判定しない', async () => {
    const { dependencies } = subZoneWorld({ glue: false });
    const controller = new AbortController();
    dependencies.resolveServerIPs = async () => {
        controller.abort();
        return [];
    };
    const result = await checkDomain('sub.example.com', { ...dependencies, signal: controller.signal, now: () => NOW });

    assert.equal(result.zone.childStatus, 'ABORTED');
    assert.deepEqual(result.zone.nameserverChecks, [{ side: 'PARENT', nsName: 'ns.other-host.net', status: 'UNKNOWN', error: 'ABORTED' }]);
    assert.equal(result.zone.severity, undefined);
    assert.equal(result.aborted, true);
    assert.equal(result.abortedAt, 'ZONE_LOOKUP');
    assert.equal(result.incomplete, true);
    assert.ok(!result.domains.some(domain => domain.reasons.includes('LAME')));
});

test('apex の NS をルートからたどり直す途中で失敗した場合は、委任先に問い合わせていないため lame とは判定しない', async () => {
    const { dependencies } = subZoneWorld({ glue: true });
    const query = dependencies.queryDirectlyUDP;
    dependencies.queryDirectlyUDP = async (name, serverIp, ...rest) =>
        serverIp === '192.5.6.30' && name === 'sub.example.com'
            ? { error: 'TIMEOUT', name, serverIp }
            : query(name, serverIp, ...rest);
    const result = await checkDomain('www.sub.example.com', { ...dependencies, now: () => NOW });

    assert.equal(result.zone.apex, 'sub.example.com');
    assert.equal(result.zone.childStatus, 'TIMEOUT');
    assert.equal(result.zone.severity, undefined);
    assert.deepEqual(result.zone.nameserverChecks, [{ side: 'PARENT', nsName: 'ns.sub.example.com', status: 'UNKNOWN', error: 'NOT_REACHED' }]);
    assert.equal(result.incomplete, true);
});

test('ゾーンの確認が中断された場合は、lame とは判定しない', () => {
    assert.deepEqual(evaluateZone({ apex: 'example.com', childStatus: 'ABORTED' }), {});
    assert.deepEqual(evaluateZone({ apex: 'example.com', childStatus: 'QUERY_LIMIT_EXCEEDED' }), {});
    assert.deepEqual(evaluateZone({ apex: 'example.com', childStatus: 'MAX_DEPTH' }), {});
    assert.deepEqual(evaluateZone({ apex: 'example.com', childStatus: 'ANSWER' }), {});
    assert.deepEqual(evaluateZone({ apex: null, childStatus: null }), {});
});

test('NS の確認が未完了なら、失敗した子ゾーンを lame と判定しない', () => {
    assert.deepEqual(evaluateZone({
        apex: 'example.com',
        childStatus: 'REFUSED',
        nameserverChecks: [{ side: 'PARENT', nsName: 'ns.example.com', status: 'UNKNOWN', error: 'NAMESERVER_LIMIT' }]
    }), {});
});

function multiNsWorld(secondNs) {
    return buildWorld({
        comDelegations: { 'example.com': [{ ns: 'ns.example.com', ip: '198.51.100.10' }, { ns: 'ns2.example.com', ip: '203.0.113.77' }] },
        extraZones: [
            {
                name: 'example.com', ip: '198.51.100.10',
                records: [
                    { type: 'NS', name: 'example.com', data: 'ns.example.com' },
                    { type: 'NS', name: 'example.com', data: 'ns2.example.com' },
                    { type: 'A', name: 'ns.example.com', data: '198.51.100.10' },
                    { type: 'A', name: 'example.com', data: '192.0.2.1' }
                ]
            },
            ...(secondNs ? [{ name: 'example.com', ip: '203.0.113.77', ...secondNs }] : [])
        ]
    });
}

test('ゾーンのネームサーバーの一部だけが権威を持って応答しない場合は、部分的な lame として warning とする', async () => {
    const { dependencies } = multiNsWorld({ rcode: 'REFUSED' });
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });

    assert.equal(result.zone.childStatus, 'ANSWER');
    assert.equal(result.zone.severity, 'warning');
    assert.equal(result.zone.reason, 'ZONE_PARTIALLY_LAME');
    assert.deepEqual(result.zone.nameserverChecks.map(({ nsName, status, error }) => ({ nsName, status, error })), [
        { nsName: 'ns.example.com', status: 'OK', error: undefined },
        { nsName: 'ns2.example.com', status: 'LAME', error: 'REFUSED' }
    ]);
    assert.equal(result.severity, 'warning');
});

test('ネームサーバーの一部に到達できないだけの場合は caution とする', async () => {
    const { dependencies } = multiNsWorld(null);
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });

    assert.equal(result.zone.reason, 'ZONE_NS_UNREACHABLE');
    assert.equal(result.zone.severity, 'caution');
    assert.equal(result.zone.nameserverChecks.find(server => server.nsName === 'ns2.example.com').status, 'UNREACHABLE');
});

function delegatedSubzoneWorld({ delegation, zones, wwwCname = true }) {
    return buildWorld({
        comDelegations: { 'example.com': [{ ns: 'ns.example.com', ip: '198.51.100.10' }] },
        netDelegations: dnsHostDelegation,
        extraZones: [
            {
                name: 'example.com', ip: '198.51.100.10',
                delegations: { 'dev.example.com': delegation },
                records: [
                    { type: 'NS', name: 'example.com', data: 'ns.example.com' },
                    { type: 'A', name: 'ns.example.com', data: '198.51.100.10' },
                    { type: 'A', name: 'example.com', data: '192.0.2.1' },
                    ...(wwwCname ? [{ type: 'CNAME', name: 'www.example.com', data: 'app.dev.example.com' }] : [])
                ]
            },
            dnsHostZone,
            ...zones
        ],
        nameserverAddresses: { 'ns.dns-host.net': ['203.0.113.60'] }
    });
}

const lameDevZone = {
    delegation: [{ ns: 'ns.dev.example.com', ip: '203.0.113.9' }],
    zones: [{ name: 'dev.example.com', ip: '203.0.113.9', rcode: 'REFUSED' }]
};

test('名前解決の途中で見つかったサブゾーンの委任先が応答しない場合は、サブゾーンの lame として warning とする', async () => {
    const { dependencies } = delegatedSubzoneWorld(lameDevZone);
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });

    assert.equal(result.zone.apex, 'example.com');
    assert.equal(result.zone.severity, undefined);
    assert.equal(result.delegations.length, 1);
    assert.equal(result.delegations[0].zone, 'dev.example.com');
    assert.equal(result.delegations[0].parentZone, 'example.com');
    assert.equal(result.delegations[0].severity, 'warning');
    assert.equal(result.delegations[0].reason, 'ZONE_LAME');
    assert.ok(result.references.some(reference =>
        reference.type === 'NS_SUBZONE' && reference.owner === 'dev.example.com' && reference.value === 'ns.dev.example.com'));
    assert.equal(result.severity, 'warning');
});

test('サブゾーンの確認上限を超えた親側 NS 名は未確認として残す', async () => {
    const names = Array.from({ length: 9 }, (_, i) => `ns${i}.dev.example.com`);
    const world = delegatedSubzoneWorld({
        delegation: names.map((ns, i) => ({ ns, ip: `203.0.113.${10 + i}` })),
        zones: names.map((ns, i) => ({
            name: 'dev.example.com', ip: `203.0.113.${10 + i}`,
            records: [{ type: 'NS', name: 'dev.example.com', data: ns }]
        }))
    });
    const result = await checkDomain('example.com', { ...world.dependencies, now: () => NOW });
    const delegation = result.delegations.find(item => item.zone === 'dev.example.com');
    assert.deepEqual(delegation.nameserverChecks[8], {
        side: 'PARENT', nsName: names[8], status: 'UNKNOWN', error: 'NAMESERVER_LIMIT'
    });
    assert.equal(delegation.skippedNameservers, 1);
    assert.equal(result.incomplete, true);
});

test('指定したサブドメインが lame なサブゾーンの場合も warning とする', async () => {
    const { dependencies } = delegatedSubzoneWorld({ ...lameDevZone, wwwCname: false });
    const withoutSubdomains = await checkDomain('example.com', { ...dependencies, now: () => NOW });
    assert.deepEqual(withoutSubdomains.delegations, []);
    assert.equal(withoutSubdomains.severity, 'ok');

    const result = await checkDomain('example.com', {
        ...dependencies,
        requestedSubdomains: ['dev.example.com'],
        now: () => NOW
    });
    assert.deepEqual(result.delegations.map(({ zone, reason }) => ({ zone, reason })), [{ zone: 'dev.example.com', reason: 'ZONE_LAME' }]);
    assert.equal(result.severity, 'warning');
});

test('サブゾーンの委任先のネームサーバーを 1 台ずつ確認し、そのドメイン名の失効も調べる', async () => {
    const { dependencies } = delegatedSubzoneWorld({
        delegation: [{ ns: 'ns.dns-host.net' }, { ns: 'ns1.gone-dns.com' }],
        zones: [{
            name: 'dev.example.com', ip: '203.0.113.60',
            records: [{ type: 'A', name: 'app.dev.example.com', data: '192.0.2.9' }]
        }]
    });
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });
    const delegation = result.delegations[0];

    assert.equal(delegation.zone, 'dev.example.com');
    assert.equal(delegation.reason, 'ZONE_NS_UNREACHABLE');
    assert.deepEqual(delegation.nameserverChecks.map(({ nsName, status }) => ({ nsName, status })), [
        { nsName: 'ns.dns-host.net', status: 'OK' },
        { nsName: 'ns1.gone-dns.com', status: 'NO_ADDRESS' }
    ]);
    const domains = byDomain(result);
    assert.equal(domains['gone-dns.com'].severity, 'warning');
    assert.deepEqual(domains['gone-dns.com'].referenceTypes, ['NS_SUBZONE']);
    assert.equal(result.severity, 'warning');
});

test('MX・SPF・DMARC が参照するドメイン名を集め、失効を調べる', async () => {
    const { dependencies } = healthyWorld({
        exampleRecords: [
            { type: 'MX', name: 'example.com', data: { preference: 10, exchange: 'mx.gone-mail.com' } },
            { type: 'TXT', name: 'example.com', data: ['v=spf1 include:_spf.dns-host.net a:web.gone-a.com/24 ', 'exists:%{i}.macro.com -all'] },
            { type: 'TXT', name: 'example.com', data: ['google-site-verification=xyz'] },
            { type: 'TXT', name: '_dmarc.example.com', data: ['v=DMARC1; p=reject; rua=mailto:dmarc@reports.gone-report.com!10m,mailto:a@example.com'] }
        ]
    });
    const query = dependencies.queryDirectlyUDP;
    dependencies.queryDirectlyUDP = async (name, serverIp, ...rest) => {
        if (serverIp === '203.0.113.53' && name === '_spf.dns-host.net' && rest[1] === 'TXT') {
            return { rcode: 'NOERROR', flags: 0x400, answers: [{ type: 'TXT', name, data: [Buffer.from('v=spf1 include:spf.gone-spf.com ~all')] }], authorities: [], additionals: [] };
        }
        return query(name, serverIp, ...rest);
    };
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });
    const pick = type => result.references.filter(reference => reference.type === type).map(({ owner, value }) => `${owner}>${value}`);

    assert.deepEqual(pick('MX'), ['example.com>mx.gone-mail.com']);
    assert.deepEqual(pick('SPF'), ['example.com>_spf.dns-host.net', 'example.com>web.gone-a.com', '_spf.dns-host.net>spf.gone-spf.com']);
    assert.deepEqual(pick('DMARC'), ['_dmarc.example.com>reports.gone-report.com', '_dmarc.example.com>example.com']);
    const domains = byDomain(result);
    for (const [domain, type] of [['gone-mail.com', 'MX'], ['gone-a.com', 'SPF'], ['gone-spf.com', 'SPF'], ['gone-report.com', 'DMARC']]) {
        assert.equal(domains[domain].severity, 'warning', domain);
        assert.deepEqual(domains[domain].referenceTypes, [type], domain);
    }
    assert.equal(result.severity, 'warning');
    assert.deepEqual(result.mail, { failed: [], spfLookupLimitReached: false });
    assert.equal(result.incomplete, false);
});

test('null MX は参照として扱わず、SPF の include は上限までたどる', async () => {
    const spfChain = Array.from({ length: 12 }, (_, index) => ({
        type: 'TXT', name: `s${index}.example.com`, data: [`v=spf1 include:s${index + 1}.example.com -all`]
    }));
    const { dependencies } = healthyWorld({
        exampleRecords: [
            { type: 'MX', name: 'example.com', data: { preference: 0, exchange: '.' } },
            { type: 'TXT', name: 'example.com', data: ['v=spf1 include:s0.example.com -all'] },
            ...spfChain
        ]
    });
    const result = await checkDomain('example.com', { ...dependencies, now: () => NOW });

    assert.ok(!result.references.some(reference => reference.type === 'MX'));
    assert.equal(result.mail.spfLookupLimitReached, true);
    assert.equal(result.incomplete, true);
});

test('存在しない TLD のドメイン名は登録可能とせず、TLD がないと示す', async () => {
    const { dependencies } = healthyWorld({ wwwTarget: 'cdn.old-host.cmo' });
    let rdapDomains = [];
    const result = await checkDomain('example.com', {
        ...dependencies,
        lookupRdap: async domain => {
            rdapDomains.push(domain);
            return { status: 'UNSUPPORTED' };
        },
        now: () => NOW
    });
    const typo = byDomain(result)['old-host.cmo'];
    assert.equal(typo.dns.status, 'TLD_NOT_FOUND');
    assert.equal(typo.severity, 'warning');
    assert.equal(typo.registrationStatus, 'NOT_APPLICABLE');
    assert.deepEqual(typo.reasons, ['TLD_NOT_FOUND']);
    assert.ok(!rdapDomains.includes('old-host.cmo'));
    const cname = result.references.find(reference => reference.type === 'CNAME' && reference.value === 'cdn.old-host.cmo');
    assert.equal(cname.severity, undefined);
    assert.equal(result.severity, 'warning');
});

test('RDAP の結果で判定を補う', async () => {
    const { dependencies } = healthyWorld({
        exampleNs: ['ns1.dns-host.net', 'ns1.old-dns.net', 'ns1.held-dns.net']
    });
    const rdap = {
        'example.com': { status: 'FOUND', statuses: ['active'], expiration: new Date(NOW + 365 * DAY).toISOString() },
        'dns-host.net': { status: 'FOUND', statuses: ['active'], expiration: new Date(NOW + 10 * DAY).toISOString() },
        'old-dns.net': { status: 'NOT_FOUND' },
        'held-dns.net': { status: 'FOUND', statuses: ['client hold', 'redemption period'], expiration: new Date(NOW - DAY).toISOString() }
    };
    const result = await checkDomain('example.com', {
        ...dependencies,
        rdapEnabled: true,
        lookupRdap: async domain => rdap[domain] || { status: 'UNSUPPORTED' },
        now: () => NOW
    });
    const domains = byDomain(result);

    assert.equal(domains['example.com'].severity, 'ok');
    assert.equal(domains['dns-host.net'].severity, 'warning');
    assert.deepEqual(domains['dns-host.net'].reasons, ['EXPIRING_SOON']);
    assert.equal(domains['old-dns.net'].severity, 'danger');
    assert.deepEqual(domains['old-dns.net'].reasons, ['NOT_REGISTERED']);
    assert.equal(domains['held-dns.net'].severity, 'warning');
    assert.deepEqual(domains['held-dns.net'].reasons, ['NXDOMAIN_BUT_REGISTERED', 'RDAP_REDEMPTION_PERIOD', 'RDAP_HOLD', 'EXPIRED']);
    assert.deepEqual(result.domains.map(domain => domain.severity), ['danger', 'warning', 'warning', 'ok']);
    assert.equal(domains['old-dns.net'].registrationStatus, 'NOT_REGISTERED');
    assert.equal(domains['held-dns.net'].registrationStatus, 'REGISTERED');
    assert.equal(result.registrationIncomplete, false);
});

test('登録状態と確認の未完了は DNS の危険度から独立して返す', async () => {
    const cases = [
        { rdap: { status: 'FOUND', statuses: ['active'] }, registration: 'REGISTERED', delegated: 'ok', missing: 'warning', reason: 'NXDOMAIN_BUT_REGISTERED' },
        { rdap: { status: 'NOT_FOUND' }, registration: 'NOT_REGISTERED', delegated: 'caution', missing: 'danger', reason: 'NOT_REGISTERED' },
        { rdap: { status: 'UNSUPPORTED' }, registration: 'UNKNOWN', delegated: 'ok', missing: 'warning', reason: 'NXDOMAIN' },
        { rdap: { status: 'DISABLED' }, registration: 'UNKNOWN', delegated: 'ok', missing: 'warning', reason: 'NXDOMAIN' },
        { rdap: { status: 'ERROR', detail: 'FETCH_FAILED' }, registration: 'UNKNOWN', delegated: 'ok', missing: 'warning', reason: 'NXDOMAIN' }
    ];
    for (const entry of cases) {
        for (const missing of [false, true]) {
            const domain = missing ? 'gone-saas.com' : 'dns-host.net';
            const { dependencies } = healthyWorld({ wwwTarget: missing ? `shop.${domain}` : `cdn.${domain}` });
            const result = await checkDomain('example.com', {
                ...dependencies,
                rdapEnabled: entry.rdap.status !== 'DISABLED',
                lookupRdap: async name => name === domain ? entry.rdap : { status: 'FOUND', statuses: ['active'] },
                now: () => NOW
            });
            const checked = byDomain(result)[domain];
            assert.equal(checked.dns.status, missing ? 'NXDOMAIN' : 'DELEGATED');
            assert.equal(checked.registrationStatus, entry.registration);
            assert.equal(checked.severity, missing ? entry.missing : entry.delegated);
            assert.equal(result.severity, checked.severity);
            assert.deepEqual(checked.rdap, entry.rdap);
            if (missing) assert.deepEqual(checked.reasons, [entry.reason]);
            assert.equal(result.registrationIncomplete, entry.registration === 'UNKNOWN');
            assert.equal(result.incomplete, entry.rdap.status === 'ERROR');
        }
    }
});

test('中断された場合は確認できなかったものとして扱い、不完全と示す', async () => {
    const { dependencies } = healthyWorld();
    const controller = new AbortController();
    controller.abort();
    const result = await checkDomain('example.com', { ...dependencies, signal: controller.signal, now: () => NOW });

    assert.equal(result.aborted, true);
    assert.equal(result.abortedAt, 'ZONE_LOOKUP');
    assert.equal(result.incomplete, true);
    assert.equal(result.domains.length, 1);
    assert.equal(result.domains[0].dns.status, 'UNKNOWN');
    assert.equal(result.severity, 'caution');
});

test('時間切れ時に中断した処理段階を記録する', async () => {
    const world = healthyWorld();
    const controller = new AbortController();
    const checkProgress = { phase: 'ZONE_LOOKUP' };
    const query = world.dependencies.queryDirectlyUDP;
    world.dependencies.queryDirectlyUDP = async (name, serverIp, cache, qType, options) => {
        if (name === 'timeout.example.com' && qType === 'A') {
            controller.abort({ type: 'CHECK_TIMEOUT', phase: checkProgress.phase });
            return { error: 'TIMEOUT', name, serverIp, qType };
        }
        return query(name, serverIp, cache, qType, options);
    };

    const result = await checkDomain('example.com', {
        ...world.dependencies,
        requestedSubdomains: ['timeout.example.com'],
        checkProgress,
        signal: controller.signal,
        now: () => NOW
    });

    assert.equal(checkProgress.phase, 'SUBDOMAIN_CHECKS');
    assert.equal(result.abortedAt, 'SUBDOMAIN_CHECKS');
});

const subdomainRecords = [
    { type: 'CNAME', name: 'shop.example.com', data: 'cdn.dns-host.net' },
    { type: 'CNAME', name: 'app.example.com', data: 'gone.dns-host.net' },
    { type: 'CNAME', name: 'blog.example.com', data: 'shop.example.com' },
    { type: 'A', name: 'plain.example.com', data: '192.0.2.5' }
];

test('指定したサブドメインの CNAME をたどり、宙に浮いた参照を検出する', async () => {
    const world = healthyWorld({ exampleRecords: subdomainRecords });
    const result = await checkDomain('example.com', {
        ...world.dependencies,
        requestedSubdomains: ['shop.example.com', 'app.example.com', 'blog.example.com', 'plain.example.com', 'missing.example.com'],
        now: () => NOW
    });
    const cnames = result.references.filter(reference => reference.type === 'CNAME');

    assert.deepEqual(cnames.map(reference => [reference.owner, reference.value]), [
        ['www.example.com', 'cdn.dns-host.net'],
        ['shop.example.com', 'cdn.dns-host.net'],
        ['app.example.com', 'gone.dns-host.net'],
        ['blog.example.com', 'shop.example.com']
    ]);
    const app = cnames.find(reference => reference.owner === 'app.example.com');
    assert.equal(app.targetOutcome, 'NXDOMAIN');
    assert.equal(app.reason, 'DANGLING_CNAME');
    assert.equal(result.severity, 'warning');
    assert.deepEqual(result.subdomains, { candidates: 5, checked: 5, skipped: 0, failed: [], ct: { status: 'NOT_REQUESTED' } });
    assert.equal(result.incomplete, false);
    // ゾーンの権威サーバーから直接問い合わせ、ルートへは問い合わせない。
    assert.ok(!world.queries.some(query => query.startsWith('198.41.0.4|') && /(shop|app|blog|plain|missing)\.example\.com/.test(query)));
});

test('HTTP 検査は許可された入力ドメイン内の CNAME 参照元だけを確認し、本文で判別できるサービスでなければ判定は変えない', async () => {
    const world = healthyWorld();
    const checkedNames = [];
    const result = await checkDomain('example.com', {
        ...world.dependencies,
        httpCheck: true,
        httpCheckEnabled: true,
        httpCheckAllowedDomains: ['example.com'],
        probeHttpHostname: async name => {
            checkedNames.push(name);
            return {
                name,
                http: { status: 'RESPONSE', statusCode: 301 },
                https: { status: 'RESPONSE', statusCode: 404 }
            };
        },
        now: () => NOW
    });

    assert.deepEqual(checkedNames, ['www.example.com']);
    assert.deepEqual(result.httpChecks.results, [{
        name: 'www.example.com',
        http: { status: 'RESPONSE', statusCode: 301 },
        https: { status: 'RESPONSE', statusCode: 404 }
    }]);
    assert.equal(result.httpChecks.checked, 1);
    assert.equal(result.severity, 'ok');
    assert.equal(result.incomplete, false);
});

test('HTTP 検査でエラー応答の本文が既知の定型句に一致した CNAME は要確認の警告とする', async () => {
    const world = healthyWorld({
        exampleRecords: [
            { type: 'CNAME', name: 'files.example.com', data: 'files.example.com.s3.amazonaws.com' },
            { type: 'CNAME', name: 'blog.example.com', data: 'cdn.dns-host.net' }
        ]
    });
    const requests = [];
    const result = await checkDomain('example.com', {
        ...world.dependencies,
        requestedSubdomains: ['files.example.com', 'blog.example.com'],
        httpCheck: true,
        httpCheckEnabled: true,
        httpCheckAllowedDomains: ['example.com'],
        lookupHttpAddresses: async () => [{ address: '8.8.8.8', family: 4 }],
        requestHttpStatus: async (hostname, scheme, _address, _signal, dependencies) => {
            requests.push(`${hostname} ${scheme} ${dependencies.httpReadBody === true ? 'GET' : 'HEAD'}`);
            if (hostname === 'files.example.com' && scheme === 'http') {
                return { status: 'RESPONSE', statusCode: 404, body: '<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>' };
            }
            if (scheme === 'https' && hostname === 'files.example.com') return { status: 'ERROR', error: 'CONNECTION_ERROR' };
            return { status: 'RESPONSE', statusCode: 200, body: 'ok' };
        },
        now: () => NOW
    });

    assert.deepEqual(requests.sort(), [
        'blog.example.com http HEAD', 'blog.example.com https HEAD',
        'files.example.com http GET', 'files.example.com https GET',
        'www.example.com http HEAD', 'www.example.com https HEAD'
    ]);
    const files = result.httpChecks.results.find(item => item.name === 'files.example.com');
    assert.deepEqual(files.fingerprint, { service: 'AWS S3', matched: true, scheme: 'http' });
    assert.equal(files.http.body, undefined);
    const reference = result.references.find(item => item.type === 'CNAME' && item.owner === 'files.example.com');
    assert.equal(reference.severity, 'warning');
    assert.equal(reference.reason, 'TAKEOVER_FINGERPRINT');
    assert.equal(reference.service, 'AWS S3');
    assert.equal(result.severity, 'warning');
    assert.equal(result.httpChecks.results.find(item => item.name === 'blog.example.com').fingerprint, undefined);
});

test('HTTP 200 の本文の定型句一致は不存在と断定せず、より強い DNS 判定を上書きしない', async () => {
    for (const dangling of [false, true]) {
        const target = 'files.s3.amazonaws.com';
        const world = healthyWorld({
            wwwTarget: target,
            comDelegations: { 'amazonaws.com': [{ ns: 'ns.amazonaws.com', ip: '203.0.113.70' }] },
            extraZones: [{
                name: 'amazonaws.com', ip: '203.0.113.70',
                records: [
                    { type: 'NS', name: 'amazonaws.com', data: 'ns.amazonaws.com' },
                    ...(!dangling ? [{ type: 'A', name: target, data: '192.0.2.10' }] : [])
                ]
            }]
        });
        const result = await checkDomain('example.com', {
            ...world.dependencies, httpCheck: true, httpCheckEnabled: true, httpCheckAllowedDomains: ['example.com'],
            lookupHttpAddresses: async () => [{ address: '8.8.8.8', family: 4 }],
            requestHttpStatus: async () => ({ status: 'RESPONSE', statusCode: 200, body: 'Documentation: The specified bucket does not exist' }),
            now: () => NOW
        });
        const reference = result.references.find(item => item.owner === 'www.example.com' && item.type === 'CNAME');
        assert.equal(result.httpChecks.results[0].fingerprint.matched, true);
        assert.equal(reference.severity, dangling ? 'warning' : 'caution');
        assert.equal(reference.reason, dangling ? 'DANGLING_CNAME' : 'TAKEOVER_FINGERPRINT');
        assert.notEqual(result.severity, 'danger');
    }
});

test('HTTP の応答があっても本文を取得できなければ検査結果は不完全', async () => {
    const world = healthyWorld({ wwwTarget: 'files.s3.amazonaws.com' });
    const result = await checkDomain('example.com', {
        ...world.dependencies, httpCheck: true, httpCheckEnabled: true, httpCheckAllowedDomains: ['example.com'],
        lookupHttpAddresses: async () => [{ address: '8.8.8.8', family: 4 }],
        requestHttpStatus: async () => ({ status: 'RESPONSE', statusCode: 101 }),
        now: () => NOW
    });
    assert.equal(result.httpChecks.results[0].fingerprint.matched, null);
    assert.equal(result.incomplete, true);
});

test('HTTP 検査は一度に確認する CNAME 参照元を10件までに制限する', async () => {
    const names = Array.from({ length: 11 }, (_, index) => `host${index}.example.com`);
    const world = healthyWorld({
        exampleRecords: names.map(name => ({ type: 'CNAME', name, data: 'cdn.dns-host.net' }))
    });
    const checkedNames = [];
    const result = await checkDomain('example.com', {
        ...world.dependencies,
        requestedSubdomains: names,
        httpCheck: true,
        httpCheckEnabled: true,
        httpCheckAllowedDomains: ['example.com'],
        probeHttpHostname: async name => {
            checkedNames.push(name);
            return {
                name,
                http: { status: 'RESPONSE', statusCode: 200 },
                https: { status: 'RESPONSE', statusCode: 200 }
            };
        },
        now: () => NOW
    });

    assert.equal(checkedNames.length, 10);
    assert.equal(result.httpChecks.candidates, 12);
    assert.equal(result.httpChecks.skipped, 2);
    assert.equal(result.incomplete, true);
    assert.ok(checkedNames.every(name => name === 'www.example.com' || name.endsWith('.example.com')));
});

test('HTTP 検査の接続失敗は不完全として示すが、DNS/RDAP の重大度は変えない', async () => {
    const world = healthyWorld();
    const result = await checkDomain('example.com', {
        ...world.dependencies,
        httpCheck: true,
        httpCheckEnabled: true,
        httpCheckAllowedDomains: ['example.com'],
        probeHttpHostname: async name => ({
            name,
            http: { status: 'RESPONSE', statusCode: 200 },
            https: { status: 'ERROR', error: 'TIMEOUT' }
        }),
        now: () => NOW
    });

    assert.equal(result.severity, 'ok');
    assert.equal(result.incomplete, true);
    assert.deepEqual(result.httpChecks.failed, [{ name: 'www.example.com', http: null, https: 'TIMEOUT' }]);
});

test('CT ログの名前と指定した名前を重複なく統合し、入力した名前自体は除く', async () => {
    const world = healthyWorld({ exampleRecords: subdomainRecords });
    const lookupCt = async (domain) => {
        assert.equal(domain, 'example.com');
        return { status: 'OK', source: 'crt.sh', names: ['app.example.com', 'example.com', 'shop.example.com'] };
    };
    const result = await checkDomain('example.com', {
        ...world.dependencies, lookupCt, useCt: true, requestedSubdomains: ['shop.example.com'], now: () => NOW
    });

    assert.deepEqual(result.subdomains, { candidates: 2, checked: 2, skipped: 0, failed: [], ct: { status: 'OK', source: 'crt.sh', count: 3 } });
    assert.ok(result.references.some(reference => reference.owner === 'app.example.com'));
    assert.equal(result.severity, 'warning');
});

test('サブドメインの DNS 問い合わせ失敗は失敗名を示し、不完全な結果にする', async () => {
    const world = healthyWorld();
    const query = world.dependencies.queryDirectlyUDP;
    world.dependencies.queryDirectlyUDP = async (name, serverIp, cache, qType, options) => {
        if (name === 'timeout.example.com' && qType === 'A') {
            return { error: 'TIMEOUT', name, serverIp, qType };
        }
        return query(name, serverIp, cache, qType, options);
    };
    const result = await checkDomain('example.com', {
        ...world.dependencies,
        requestedSubdomains: ['timeout.example.com'],
        now: () => NOW
    });

    assert.equal(result.subdomains.checked, 0);
    assert.deepEqual(result.subdomains.failed, [{
        name: 'timeout.example.com', error: 'TIMEOUT', sources: [{ type: 'REQUESTED' }]
    }]);
    assert.equal(result.incomplete, true);
});

test('DNS 確認失敗の名前ごとに指定入力と CT ログの情報源を保持する', async () => {
    const world = healthyWorld();
    const query = world.dependencies.queryDirectlyUDP;
    world.dependencies.queryDirectlyUDP = async (name, serverIp, cache, qType, options) => {
        if (['both.example.com', 'ct-only.example.com'].includes(name) && qType === 'A') {
            return { error: 'TIMEOUT', name, serverIp, qType };
        }
        return query(name, serverIp, cache, qType, options);
    };
    const result = await checkDomain('example.com', {
        ...world.dependencies,
        requestedSubdomains: ['both.example.com'],
        useCt: true,
        lookupCt: async () => ({
            status: 'OK', source: 'crt.sh', names: ['both.example.com', 'ct-only.example.com']
        }),
        now: () => NOW
    });

    assert.deepEqual(result.subdomains.failed, [
        {
            name: 'both.example.com',
            error: 'TIMEOUT',
            sources: [{ type: 'REQUESTED' }, { type: 'CT_LOG', provider: 'crt.sh' }]
        },
        {
            name: 'ct-only.example.com',
            error: 'TIMEOUT',
            sources: [{ type: 'CT_LOG', provider: 'crt.sh' }]
        }
    ]);
});

test('CT ログを取得できない場合は不完全な結果とし、無効の場合は使わない', async () => {
    const world = healthyWorld({ exampleRecords: subdomainRecords });
    const failed = await checkDomain('example.com', {
        ...world.dependencies, useCt: true, lookupCt: async () => ({ status: 'ERROR', detail: 'HTTP 502' }), now: () => NOW
    });
    assert.deepEqual(failed.subdomains.ct, { status: 'ERROR', detail: 'HTTP 502' });
    assert.equal(failed.incomplete, true);
    assert.equal(failed.severity, 'ok');

    const partial = await checkDomain('example.com', {
        ...world.dependencies, useCt: true, lookupCt: async () => ({ status: 'OK', source: 'certspotter', names: [], partial: true }), now: () => NOW
    });
    assert.equal(partial.subdomains.ct.partial, true);
    assert.equal(partial.incomplete, true);

    let called = false;
    const disabled = await checkDomain('example.com', {
        ...world.dependencies, useCt: true, ctEnabled: false, lookupCt: async () => { called = true; return { status: 'OK', names: [] }; }, now: () => NOW
    });
    assert.equal(disabled.subdomains.ct.status, 'DISABLED');
    assert.equal(called, false);
});

test('調べるサブドメインの数には上限があり、超えた分は不完全として示す', async () => {
    const world = healthyWorld();
    const names = Array.from({ length: 105 }, (_, index) => `host${index}.example.com`);
    const result = await checkDomain('example.com', { ...world.dependencies, requestedSubdomains: names, now: () => NOW });

    assert.equal(result.subdomains.candidates, 105);
    assert.equal(result.subdomains.checked, 100);
    assert.equal(result.subdomains.skipped, 5);
    assert.equal(result.incomplete, true);
});
