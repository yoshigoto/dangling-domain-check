import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const rendererSource = html.match(/^function renderHttpChecks\(info\) \{([\s\S]*?)^\}/m)?.[1];
assert.ok(rendererSource);

async function checkResponse(language, response) {
    class Element {
        constructor() { this.children = []; this.value = ''; }
        addEventListener() {}
        setAttribute() {}
        append(...children) { this.children.push(...children); }
        replaceChildren(...children) { this.children = children; }
    }
    const elements = new Map();
    const getElementById = id => {
        if (!elements.has(id)) elements.set(id, new Element());
        return elements.get(id);
    };
    const location = new URL(`https://example.test/dangling-domain-check/${language === 'en' ? 'en/' : ''}`);
    const context = {
        URL, URLSearchParams, Node: Element,
        document: { documentElement: { lang: language, dataset: {} }, getElementById, createElement: () => new Element() },
        window: { location, history: { replaceState() {} } },
        localStorage: { getItem: () => null, setItem() {} },
        fetch: async () => response
    };
    vm.runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
    getElementById('domain').value = 'example.com';
    await vm.runInNewContext('startCheck()', context);
    assert.equal(getElementById('start-btn').disabled, false);
    return getElementById('result-container').children[0].children[0];
}

for (const [status, japanese, english] of [
    [429, /リクエストが多すぎます/, /Too many requests/],
    [503, /サーバーが混み合っています/, /server is busy/]
]) {
    for (const [language, expected] of [['ja', japanese], ['en', english]]) {
        test(`${language}: HTTP ${status}の非JSONや未知のJSONエラーは制限内容を表示する`, async () => {
            for (const json of [
                async () => { throw new SyntaxError('HTML'); },
                async () => ({ success: false, error: 'proxy message' })
            ]) {
                assert.match(await checkResponse(language, { ok: false, status, json }), expected);
            }
        });
    }
}

test('既知のJSONエラーはHTTPステータスより優先する', async () => {
    const message = await checkResponse('ja', {
        ok: false, status: 429, json: async () => ({ success: false, error: 'INVALID_DOMAIN' })
    });
    assert.match(message, /ドメイン/);
});

const renderHttpChecks = new Function('info', 't', 'isEnglish', 'el', `
    function renderHttpChecks(info) {${rendererSource}
    }
    return renderHttpChecks(info);
`);

function el(tag, attributes = {}, ...children) {
    return {
        tag,
        attributes,
        children: children.flat().filter(child => child !== null && child !== undefined && child !== false)
    };
}

function textContent(value) {
    if (typeof value === 'string' || typeof value === 'number') return String(value);
    if (Array.isArray(value)) return value.map(textContent).join(' ');
    return value?.children ? value.children.map(textContent).join(' ') : '';
}

test('CNAME 参照先の A レコードなしは両言語で NOERROR を表示する', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const rendererSource = html.match(/^function renderReferences\(result\) \{([\s\S]*?)^\}/m)?.[1];
    assert.ok(messagesSource && rendererSource);
    const messages = new Function(`return (${messagesSource});`)();
    const renderReferences = new Function('result', 't', 'el', `
        function renderReferences(result) {${rendererSource}
        }
        return renderReferences(result);
    `);
    const references = [
        { type: 'CNAME', owner: 'tollbit-test.aws-poc.fis.fujitv.co.jp', value: 'd3qe45ucr5585.cloudfront.net', targetOutcome: 'NODATA' },
        { type: 'CNAME', owner: 'missing.example.com', value: 'missing.example.net', targetOutcome: 'NXDOMAIN' }
    ];

    for (const language of ['ja', 'en']) {
        const text = textContent(renderReferences({ references }, messages[language], el));
        assert.ok(text.includes(messages[language].targetOutcome.NODATA));
        assert.match(text, /\(NOERROR\)/);
        assert.ok(text.includes(messages[language].targetOutcome.NXDOMAIN));
    }
});

test('HTTP 検査結果は両言語で notes 配下の翻訳を使って描画する', () => {
    for (const isEnglish of [false, true]) {
        const t = {
            notes: {
                httpChecksTitle: isEnglish ? 'HTTP status' : 'HTTP の状態',
                httpChecksDescription: isEnglish ? 'Status only' : '状態のみ',
                httpChecksSummary: info => `${info.checked}/${info.candidates}`,
                httpChecksSkipped: count => `${count} skipped`,
                noHttpCandidates: isEnglish ? 'No candidates' : '対象なし',
                fingerprintMatched: isEnglish ? 'resource missing' : 'リソースなし',
                fingerprintNotMatched: isEnglish ? 'no match' : '該当なし',
                fingerprintUnknown: isEnglish ? 'unknown' : '未確認',
                httpStatus: {
                    NON_PUBLIC_ADDRESS: isEnglish ? 'Blocked address' : '非公開アドレスをブロック',
                    TIMEOUT: isEnglish ? 'Timed out' : 'タイムアウト'
                }
            }
        };

        const successful = renderHttpChecks({
            candidates: 2,
            checked: 2,
            skipped: 0,
            results: [{
                name: 'www.example.com',
                http: { status: 'RESPONSE', statusCode: 301 },
                https: { status: 'RESPONSE', statusCode: 200 }
            }, {
                name: 'files.example.com',
                http: { status: 'RESPONSE', statusCode: 404 },
                https: { status: 'RESPONSE', statusCode: 404 },
                fingerprint: { service: 'AWS S3', matched: true, scheme: 'http' }
            }]
        }, t, isEnglish, el);
        const successText = textContent(successful);
        assert.ok(successText.includes(t.notes.httpChecksTitle));
        assert.ok(successText.includes(t.notes.httpChecksDescription));
        assert.ok(successText.includes('2/2'));
        assert.ok(successText.includes('www.example.com'));
        assert.ok(successText.includes('301'));
        assert.ok(successText.includes('200'));
        assert.ok(successText.includes(`AWS S3: ${t.notes.fingerprintMatched} (HTTP)`));

        const unchecked = renderHttpChecks({
            candidates: 1, checked: 0, skipped: 0,
            results: [{
                name: 'files.example.com',
                http: { status: 'RESPONSE', statusCode: 200 },
                https: { status: 'ERROR', error: 'TIMEOUT' },
                fingerprint: { service: 'AWS S3', matched: null }
            }]
        }, t, isEnglish, el);
        assert.ok(textContent(unchecked).includes(`AWS S3: ${t.notes.fingerprintUnknown}`));

        const blocked = renderHttpChecks({
            candidates: 1,
            checked: 0,
            skipped: 0,
            results: [{
                name: 'www.example.com',
                http: { status: 'BLOCKED', error: 'NON_PUBLIC_ADDRESS' },
                https: { status: 'ERROR', error: 'TIMEOUT' }
            }]
        }, t, isEnglish, el);
        assert.ok(textContent(blocked).includes(t.notes.httpStatus.NON_PUBLIC_ADDRESS));
        assert.ok(textContent(blocked).includes(t.notes.httpStatus.TIMEOUT));

        const empty = renderHttpChecks({ candidates: 0, checked: 0, skipped: 0, results: [] }, t, isEnglish, el);
        assert.ok(textContent(empty).includes(t.notes.noHttpCandidates));
    }
});

test('本文の定型句一致は両言語で確認を促し、即時削除や不存在を断定しない', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const source = ['renderDetails', 'renderDanglingCnames']
        .map(name => html.match(new RegExp(`^function ${name}\\([\\s\\S]*?^\\}`, 'm'))?.[0]);
    assert.ok(messagesSource && source.every(Boolean));
    const messages = new Function(`return (${messagesSource});`)();
    const render = new Function('result', 't', 'el', 'badge', `${source.join('\n')}\nreturn renderDanglingCnames(result);`);
    for (const language of ['ja', 'en']) {
        const t = messages[language];
        const text = textContent(render({ references: [{
            type: 'CNAME', owner: 'a.example.com', value: 'files.s3.amazonaws.com',
            severity: 'warning', reason: 'TAKEOVER_FINGERPRINT', service: 'AWS S3'
        }] }, t, el, severity => severity));
        assert.ok(text.includes(t.cnameReasons.TAKEOVER_FINGERPRINT));
        assert.ok(text.includes(t.cnameAdvice.TAKEOVER_FINGERPRINT));
        assert.match(text, language === 'ja' ? /サービス台帳/ : /service inventory/);
        assert.doesNotMatch(text, language === 'ja' ? /すぐに CNAME レコードを削除/ : /Delete the CNAME record immediately/);
    }
});

test('既知サービスの NXDOMAIN は両言語で要確認の参照として表示する', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const source = ['renderDetails', 'renderDanglingCnames']
        .map(name => html.match(new RegExp(`^function ${name}\\([\\s\\S]*?^\\}`, 'm'))?.[0]);
    assert.ok(messagesSource && source.every(Boolean));
    const messages = new Function(`return (${messagesSource});`)();
    const render = new Function('result', 't', 'el', 'badge', `
        ${source.join('\n')}
        return renderDanglingCnames(result);
    `);
    for (const language of ['ja', 'en']) {
        const text = textContent(render({
            references: [{
                type: 'CNAME', owner: 'www.example.com', value: 'app.azurewebsites.net',
                severity: 'warning', reason: 'TAKEOVER_SERVICE', service: 'Microsoft Azure'
            }]
        }, messages[language], el, severity => severity));
        assert.ok(text.includes('Microsoft Azure'));
        assert.ok(text.includes('NXDOMAIN'));
        assert.match(text, language === 'ja' ? /要確認の参照/ : /requires review/);
        assert.match(text, language === 'ja' ? /サービス台帳/ : /service inventory/);
        assert.doesNotMatch(text, language === 'ja' ? /すぐに CNAME レコードを削除/ : /Delete the CNAME record immediately/);
    }
});

test('CNAME 循環を両言語で設定異常として表示する', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const source = ['renderDetails', 'renderDanglingCnames']
        .map(name => html.match(new RegExp(`^function ${name}\\([\\s\\S]*?^\\}`, 'm'))?.[0]);
    assert.ok(messagesSource && source.every(Boolean));
    const messages = new Function(`return (${messagesSource});`)();
    const render = new Function('result', 't', 'el', 'badge', `${source.join('\n')}\nreturn renderDanglingCnames(result);`);
    for (const language of ['ja', 'en']) {
        const t = messages[language];
        const text = textContent(render({ references: [{
            type: 'CNAME', owner: 'a.example.com', value: 'b.example.com', severity: 'warning', reason: 'CNAME_LOOP'
        }] }, t, el, severity => severity));
        assert.ok(text.includes(t.cnameReasons.CNAME_LOOP));
        assert.ok(text.includes(t.cnameAdvice.CNAME_LOOP));
    }
});

const delegationSource = ['nameserverStatusText', 'renderDelegations']
    .map(name => html.match(new RegExp(`^function ${name}\\([\\s\\S]*?^\\}`, 'm'))?.[0]);
assert.ok(delegationSource.every(Boolean));
const renderDelegations = new Function('result', 't', 'el', 'badge', 'renderDetails', `
    ${delegationSource.join('\n')}
    return renderDelegations(result);
`);

test('サブゾーンの委任は判定の重い順に、ネームサーバーごとの状態と対処を描画する', () => {
    const t = {
        delegationsTitle: 'Delegated subzones',
        col: { severity: 'Result', zone: 'Zone', nameservers: 'Name servers', detail: 'Details' },
        nsCheckStatus: { OK: 'OK', LAME: 'Not authoritative' },
        zoneReasons: { ZONE_PARTIALLY_LAME: 'partially lame' },
        zoneAdvice: { ZONE_PARTIALLY_LAME: 'remove it' }
    };
    const badge = severity => el('span', {}, `[${severity}]`);
    const renderDetails = (reasons, advice) => el('ul', {}, reasons, advice);
    const rendered = renderDelegations({
        delegations: [
            { zone: 'ok.example.com', nameservers: ['ns.a.net'], nameserverChecks: [{ nsName: 'ns.a.net', status: 'OK' }] },
            {
                zone: 'dev.example.com', nameservers: ['ns.a.net', 'ns.b.net'], severity: 'warning', reason: 'ZONE_PARTIALLY_LAME',
                nameserverChecks: [{ nsName: 'ns.a.net', status: 'OK' }, { nsName: 'ns.b.net', status: 'LAME', error: 'REFUSED' }]
            }
        ]
    }, t, el, badge, renderDetails);
    const text = textContent(rendered);

    assert.ok(text.indexOf('dev.example.com') < text.indexOf('ok.example.com'));
    assert.ok(text.includes('ns.b.net: Not authoritative (REFUSED)'));
    assert.ok(text.includes('partially lame'));
    assert.ok(text.includes('remove it'));
    assert.ok(text.includes('[ok]'));
    assert.deepEqual(renderDelegations({ delegations: [] }, t, el, badge, renderDetails), []);
});

test('親の NS ごとの状態と未確認を両言語の概要に表示する', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const summarySource = html.match(/^function renderSummary\(result\) \{[\s\S]*?^\}/m)?.[0];
    const statusSource = html.match(/^function nameserverStatusText\(server\) \{[\s\S]*?^\}/m)?.[0];
    assert.ok(messagesSource && summarySource && statusSource);
    const messages = new Function(`return (${messagesSource});`)();
    for (const language of ['ja', 'en']) {
        const t = messages[language];
        const renderSummary = new Function('result', 't', 'el', 'badge', `
            ${statusSource}
            ${summarySource}
            return renderSummary(result);
        `);
        const result = {
            severity: 'caution', target: 'example.com', incomplete: true,
            zone: {
                apex: 'example.com', childStatus: 'ANSWER', reason: 'ZONE_NS_UNREACHABLE',
                nameserverChecks: [
                    { side: 'PARENT', nsName: 'ns1.example.com', status: 'OK' },
                    { side: 'PARENT', nsName: 'ns2.example.com', status: 'UNREACHABLE', error: 'TIMEOUT' },
                    { side: 'PARENT', nsName: 'ns3.example.com', status: 'UNKNOWN', error: 'NAMESERVER_LIMIT' },
                    { side: 'CHILD', nsName: 'ns-child.example.com', status: 'UNREACHABLE', error: 'TIMEOUT' },
                    { side: 'CHILD', nsName: 'ns-child-limit.example.com', status: 'UNKNOWN', error: 'NAMESERVER_LIMIT' }
                ]
            }
        };
        const element = (tag, attributes, ...children) => {
            const node = el(tag, attributes, ...children);
            node.append = child => node.children.push(child);
            return node;
        };
        const summary = renderSummary(result, t, element, severity => severity);
        const text = textContent(summary);
        const notes = summary.children.find(child => child.attributes.className === 'compact notes');
        const parentNote = notes.children[0];
        const parentTargetList = parentNote.children.find(child =>
            child.attributes?.className === 'compact' && child.children[0].attributes?.className === 'note-target'
        );
        const relatedList = parentNote.children.find(child =>
            child.attributes?.className === 'compact' && child.children[0].attributes?.className === 'note-related'
        );
        const relatedNote = relatedList.children[0];
        const affectedTargetList = relatedNote.children.find(child => child.attributes?.className === 'compact');
        const affectedNameservers = affectedTargetList.children[0];
        assert.equal(parentNote.children[0], t.notes.nameserverChecks(parentTargetList.children[0].children[0]).description);
        assert.equal(parentTargetList.children[0].tag, 'li');
        assert.equal(parentTargetList.children[0].attributes.className, 'note-target');
        assert.equal(relatedNote.tag, 'li');
        assert.equal(relatedNote.attributes.className, 'note-related');
        assert.equal(relatedNote.children[0], t.notes.zoneNameservers(t.zoneReasons.ZONE_NS_UNREACHABLE, '').description);
        assert.equal(affectedNameservers.attributes.className, 'note-target');
        assert.ok(affectedNameservers.children[0].includes('ns-child.example.com'));
        assert.ok(!affectedNameservers.children[0].includes('ns2.example.com'));
        assert.ok(text.includes(t.zoneAdvice.ZONE_NS_UNREACHABLE));
        const skippedNameservers = t.notes.nameserversSkipped([
            'example.com: ns3.example.com',
            'example.com: ns-child-limit.example.com'
        ]);
        assert.ok(text.includes(skippedNameservers.description));
        assert.ok(text.includes(skippedNameservers.target));
        assert.ok(text.includes(t.notes.incomplete));
        assert.ok(text.includes('ns1.example.com'));
        assert.ok(text.includes('ns2.example.com'));
        assert.ok(text.includes('ns-child.example.com'));
        assert.ok(text.includes('TIMEOUT'));
        assert.ok(text.includes('ns3.example.com'));
        assert.ok(text.includes('ns-child-limit.example.com'));
    }
});

test('時間切れのメモは両言語で中断した処理段階を表示する', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const summarySource = html.match(/^function renderSummary\(result\) \{[\s\S]*?^\}/m)?.[0];
    assert.ok(messagesSource && summarySource);
    const messages = new Function(`return (${messagesSource});`)();
    for (const language of ['ja', 'en']) {
        const t = messages[language];
        const renderSummary = new Function('result', 't', 'el', 'badge', `
            ${summarySource}
            return renderSummary(result);
        `);
        const element = (tag, attributes, ...children) => {
            const node = el(tag, attributes, ...children);
            node.append = child => node.children.push(child);
            return node;
        };
        const summary = renderSummary({
            severity: 'caution',
            target: 'example.com',
            aborted: true,
            abortedAt: 'SUBDOMAIN_CHECKS',
            zone: {}
        }, t, element, severity => severity);
        const text = textContent(summary);
        const aborted = t.notes.aborted(t.checkPhases.SUBDOMAIN_CHECKS);
        assert.ok(text.includes(aborted.description));
        assert.ok(text.includes(aborted.target));
    }
});

test('既定の CNAME 確認失敗は両言語の概要に名前と理由を表示する', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const summarySource = html.match(/^function renderSummary\(result\) \{[\s\S]*?^\}/m)?.[0];
    const statusSource = html.match(/^function nameserverStatusText\(server\) \{[\s\S]*?^\}/m)?.[0];
    assert.ok(messagesSource && summarySource && statusSource);
    const messages = new Function(`return (${messagesSource});`)();
    for (const language of ['ja', 'en']) {
        const t = messages[language];
        const renderSummary = new Function('result', 't', 'el', 'badge', `
            ${statusSource}
            ${summarySource}
            return renderSummary(result);
        `);
        const element = (tag, attributes, ...children) => {
            const node = el(tag, attributes, ...children);
            node.append = child => node.children.push(child);
            return node;
        };
        const text = textContent(renderSummary({
            severity: 'ok',
            target: 'example.com',
            incomplete: true,
            registrationIncomplete: true,
            skippedDomains: ['other.example.com'],
            zone: { targetOutcome: 'ERROR', targetError: 'TIMEOUT' },
            cnameChecks: { failed: [{ name: 'www.example.com', error: 'TIMEOUT' }], skipped: [{ name: 'www.example.com', reason: 'ZONE_UNKNOWN' }] },
            subdomains: {
                candidates: 1,
                checked: 0,
                failed: [{
                    name: 'bad.example.com',
                    error: 'TIMEOUT',
                    sources: [{ type: 'REQUESTED' }, { type: 'CT_LOG', provider: 'crt.sh' }]
                }],
                ct: { status: 'OK', source: 'crt.sh' }
            }
        }, t, element, severity => severity));
        assert.ok(text.includes(t.notes.incomplete));
        assert.ok(text.includes(t.notes.registrationIncomplete));
        assert.ok(text.includes('www.example.com'));
        assert.ok(text.includes('TIMEOUT'));
        assert.ok(text.includes(t.notes.zoneLookupFailed('TIMEOUT')));
        const skipped = t.notes.cnameChecksSkipped(['www.example.com']);
        assert.ok(text.includes(skipped.description));
        assert.ok(text.includes(skipped.target));
        const skippedDomains = t.notes.skipped(['other.example.com']);
        assert.ok(text.includes(skippedDomains.description));
        assert.ok(text.includes(skippedDomains.target));
        const failedSubdomains = t.notes.subdomainsFailed([{
            name: 'bad.example.com',
            error: 'TIMEOUT',
            sources: [{ type: 'REQUESTED' }, { type: 'CT_LOG', provider: 'crt.sh' }]
        }]);
        assert.ok(text.includes(failedSubdomains.description));
        assert.ok(text.includes(failedSubdomains.target));
    }
});

test('異常メモは説明とインデントした対象を別々に表示する', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const summarySource = html.match(/^function renderSummary\(result\) \{[\s\S]*?^\}/m)?.[0];
    assert.ok(messagesSource && summarySource);
    const messages = new Function(`return (${messagesSource});`)();
    for (const language of ['ja', 'en']) {
        const t = messages[language];
        const renderSummary = new Function('result', 't', 'el', 'badge', `
            ${summarySource}
            return renderSummary(result);
        `);
        const element = (tag, attributes, ...children) => {
            const node = el(tag, attributes, ...children);
            node.append = child => node.children.push(child);
            return node;
        };
        const summary = renderSummary({
            severity: 'warning',
            target: 'example.com',
            zone: { apex: 'example.com', reason: 'ZONE_LAME', childStatus: 'TIMEOUT' }
        }, t, element, severity => severity);
        const notes = summary.children.find(child => child.attributes.className === 'compact notes');
        const [description, targets] = notes.children[0].children;
        const target = targets.children[0];
        assert.equal(description, t.notes.zoneLame('example.com', 'TIMEOUT').description);
        assert.equal(target.attributes.className, 'note-target');
        assert.equal(target.tag, 'li');
        assert.equal(target.children[0], 'example.com');
    }
});

test('登録状態不明と RDAP の未確認理由を両言語のドメイン表に表示する', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const domainsSource = html.match(/^function renderDomains\(result\) \{[\s\S]*?^\}/m)?.[0];
    assert.ok(messagesSource && domainsSource);
    const messages = new Function(`return (${messagesSource});`)();
    const element = (tag, attributes, ...children) => {
        const node = el(tag, attributes, ...children);
        node.append = child => node.children.push(child);
        return node;
    };
    for (const language of ['ja', 'en']) {
        const t = messages[language];
        const renderDomains = new Function('result', 't', 'el', 'badge', 'renderDetails', 'getAdvice', `
            ${domainsSource}
            return renderDomains(result);
        `);
        const domains = ['UNSUPPORTED', 'DISABLED', 'ERROR'].map(status => ({
            domain: `${status.toLowerCase()}.com`,
            registrationStatus: 'UNKNOWN',
            severity: 'ok',
            referenceTypes: ['CNAME'],
            reasons: [],
            dns: { status: 'DELEGATED' },
            rdap: { status, ...(status === 'ERROR' ? { detail: 'FETCH_FAILED' } : {}) }
        }));
        const text = textContent(renderDomains({ domains }, t, element, severity => severity, () => null, () => []));
        assert.ok(text.includes(t.col.rdap));
        assert.equal(text.split(t.registrationStatus.UNKNOWN).length - 1, 3);
        for (const domain of domains) assert.ok(text.includes(`RDAP: ${t.rdapStatus[domain.rdap.status]}`));
        assert.ok(text.includes('FETCH_FAILED'));
    }
});
