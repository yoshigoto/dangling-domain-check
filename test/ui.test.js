import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const rendererSource = html.match(/^function renderHttpChecks\(info\) \{([\s\S]*?)^\}/m)?.[1];
assert.ok(rendererSource);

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

test('HTTP 検査結果は両言語で notes 配下の翻訳を使って描画する', () => {
    for (const isEnglish of [false, true]) {
        const t = {
            notes: {
                httpChecksTitle: isEnglish ? 'HTTP status' : 'HTTP の状態',
                httpChecksDescription: isEnglish ? 'Status only' : '状態のみ',
                httpChecksSummary: info => `${info.checked}/${info.candidates}`,
                httpChecksSkipped: count => `${count} skipped`,
                noHttpCandidates: isEnglish ? 'No candidates' : '対象なし',
                httpStatus: {
                    NON_PUBLIC_ADDRESS: isEnglish ? 'Blocked address' : '非公開アドレスをブロック',
                    TIMEOUT: isEnglish ? 'Timed out' : 'タイムアウト'
                }
            }
        };

        const successful = renderHttpChecks({
            candidates: 1,
            checked: 1,
            skipped: 0,
            results: [{
                name: 'www.example.com',
                http: { status: 'RESPONSE', statusCode: 301 },
                https: { status: 'RESPONSE', statusCode: 200 }
            }]
        }, t, isEnglish, el);
        const successText = textContent(successful);
        assert.ok(successText.includes(t.notes.httpChecksTitle));
        assert.ok(successText.includes(t.notes.httpChecksDescription));
        assert.ok(successText.includes('1/1'));
        assert.ok(successText.includes('www.example.com'));
        assert.ok(successText.includes('301'));
        assert.ok(successText.includes('200'));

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

test('部分的な委任先の失敗と未確認の NS 名を両言語の概要に表示する', () => {
    const messagesSource = html.match(/const MESSAGES = ([\s\S]*?);\nconst t =/)?.[1];
    const summarySource = html.match(/^function renderSummary\(result\) \{([\s\S]*?)^\}/m)?.[1];
    assert.ok(messagesSource);
    assert.ok(summarySource);
    const messages = new Function(`return (${messagesSource});`)();
    for (const language of ['ja', 'en']) {
        const t = messages[language];
        const renderSummary = new Function('result', 't', 'el', 'badge', `
            function renderSummary(result) {${summarySource}}
            return renderSummary(result);
        `);
        const result = {
            severity: 'warning', target: 'example.com', incomplete: true,
            zone: {
                apex: 'example.com', childStatus: 'ANSWER', reason: 'ZONE_LAME',
                nameserverChecks: [
                    { name: 'ns1.example.com', status: 'AUTHORITATIVE', error: null },
                    { name: 'ns2.example.com', status: 'NO_AUTHORITY', error: 'TIMEOUT' },
                    { name: 'ns3.example.com', status: 'UNKNOWN', error: 'SERVER_ATTEMPT_LIMIT' }
                ]
            }
        };
        const element = (tag, attributes, ...children) => {
            const node = el(tag, attributes, ...children);
            node.append = child => node.children.push(child);
            return node;
        };
        const text = textContent(renderSummary(result, t, element, severity => severity));
        assert.ok(text.includes(t.notes.incomplete));
        assert.ok(text.includes('ns1.example.com'));
        assert.ok(text.includes('ns2.example.com: TIMEOUT'));
        assert.ok(text.includes('ns3.example.com'));
        assert.ok(text.includes(language === 'ja' ? '未確認' : 'not checked'));
    }
});
