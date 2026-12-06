import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import { lookup as dnsLookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import path from 'path';
import { fileURLToPath } from 'url';
import { getDomain } from 'tldts';
import ipaddr from 'ipaddr.js';
import {
    isPublicDnsServerAddress,
    normalizeDnsName,
    isSubdomainOrEqual,
    isValidReferral,
    getReferralNameserverCandidates,
    createQueryBudget,
    queryDirectlyUDP,
    resolveServerIPs,
    ROOT_SERVER_IPS
} from 'dns-self-resolver';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// 再送・TCP フォールバックを含む、1 リクエストあたりの DNS メッセージ送信数の上限。
const MAX_QUERIES_PER_CHECK = 1000;
const CHECK_TIMEOUT_MS = 60000;
// 1 回の検査で調べる登録単位のドメイン数の上限。
const MAX_REGISTRABLE_DOMAINS = 30;
const MAX_CNAME_CHAIN = 8;
// SPF の include と redirect をたどって TXT レコードを問い合わせる回数の上限 (RFC 7208 の DNS 問い合わせ数の上限と同じ)。
const SPF_MAX_LOOKUPS = 10;
// サブドメインも調べる場合の上限。調べる名前が増えるため、DNS メッセージ数と登録単位のドメイン数の上限を広げる。
const MAX_SUBDOMAINS = 100;
const MAX_QUERIES_WITH_SUBDOMAINS = 2500;
const MAX_REGISTRABLE_DOMAINS_WITH_SUBDOMAINS = 50;
const MAX_REQUESTED_SUBDOMAINS = 100;
const MAX_HTTP_CHECK_NAMES = 10;
const HTTP_CHECK_CONCURRENCY = 2;
const HTTP_LOOKUP_TIMEOUT_MS = 4000;
const HTTP_REQUEST_TIMEOUT_MS = 4000;
// テイクオーバーの判別のために読む応答本文の上限。
const HTTP_FINGERPRINT_BODY_BYTES = 64 * 1024;
// ipaddr.js 1.9.1 は一部の非グローバル到達可能な特殊用途範囲を unicast とするため、明示的に除外する。
const NON_GLOBAL_HTTP_ADDRESS_RANGES = [
    '198.18.0.0/15',
    '64:ff9b:1::/48',
    '100::/64',
    '100:0:0:1::/64',
    '2001:2::/48',
    '2001:10::/28',
    '3fff::/20',
    '5f00::/16',
    'fec0::/10'
].map(range => ipaddr.parseCIDR(range));
const MAX_REFERRAL_DEPTH = 16;
// 1 段の委任で問い合わせるサーバーアドレス数と、glue のない NS 名を解決する数の上限。
const MAX_SERVER_ATTEMPTS_PER_STEP = 6;
const MAX_GLUELESS_NS_PER_STEP = 4;
// ゾーンのネームサーバーを 1 台ずつ確認するときの、ネームサーバー名の数と 1 台あたりのアドレス数の上限。
const MAX_NAMESERVERS_PER_ZONE = 8;
const MAX_ADDRESSES_PER_NAMESERVER = 2;
// 名前解決の途中で見つかった、登録単位のドメイン名より下のゾーンの委任を調べる数の上限。
const MAX_DELEGATIONS = 20;
const PROBE_CONCURRENCY = 4;
const EXPIRY_WARNING_DAYS = 30;
const AUTHORITATIVE_ANSWER = 0x400;

const RDAP_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const RDAP_BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;
const RDAP_BOOTSTRAP_FAILURE_TTL_MS = 5 * 60 * 1000;
const RDAP_TIMEOUT_MS = 8000;
const RDAP_MAX_BYTES = 512 * 1024;
const RDAP_RESULT_TTL_MS = 60 * 60 * 1000;
const RDAP_ERROR_TTL_MS = 60 * 1000;
const RDAP_CACHE_MAX_ENTRIES = 1000;

// Certificate Transparency ログの検索。入力したドメイン名を外部へ送るため、リクエストで指定された場合だけ使う。
// crt.sh は応答が遅い・失敗することが多いため、失敗したら SSLMate の Cert Spotter API で代替する。
const CT_CRTSH_URL = 'https://crt.sh/';
const CT_CERTSPOTTER_URL = 'https://api.certspotter.com/v1/issuances';
const CT_CERTSPOTTER_MAX_PAGES = 3;
const CT_TIMEOUT_MS = 15000;
const CT_MAX_BYTES = 8 * 1024 * 1024;
const CT_RESULT_TTL_MS = 60 * 60 * 1000;
const CT_ERROR_TTL_MS = 60 * 1000;
const CT_CACHE_MAX_ENTRIES = 100;
const CT_MAX_NAMES = 2000;

const MAX_CONCURRENT_CHECKS = 4;
const MAX_CONCURRENT_CHECKS_PER_CLIENT = 1;
const RATE_LIMIT_WINDOW_MS = 60000;
const RATE_LIMIT_MAX_REQUESTS_PER_CLIENT = 6;

const SEVERITY_ORDER = ['ok', 'caution', 'warning', 'danger'];

// 参照先が NXDOMAIN の場合に、サービスの管理状況を確認するための名前。
// can-i-take-over-xyz (https://github.com/EdOverflow/can-i-take-over-xyz, CC BY 4.0) で
// NXDOMAIN による判定が可能とされているものに基づくが、削除や名前の再取得可否は確認できない。
const TAKEOVER_NXDOMAIN_SERVICES = [
    {
        service: 'Microsoft Azure',
        suffixes: [
            'azure-api.net', 'azurecontainer.io', 'azurecr.io', 'azuredatalakestore.net', 'azureedge.net',
            'azurehdinsight.net', 'azurewebsites.net', 'blob.core.windows.net', 'cloudapp.azure.com', 'cloudapp.net',
            'database.windows.net', 'redis.cache.windows.net', 'search.windows.net', 'servicebus.windows.net',
            'visualstudio.com'
        ]
    },
    { service: 'AWS Elastic Beanstalk', suffixes: ['elasticbeanstalk.com'] },
    { service: 'Discourse', suffixes: ['trydiscourse.com'] }
];

// CNAME の参照先のサービスで、リソースが削除されたときに返す本文から、第三者が同じ名前のリソースを作り直せると判断できるもの。
// can-i-take-over-xyz (https://github.com/EdOverflow/can-i-take-over-xyz, CC BY 4.0) の fingerprints.json
// (commit 5bd4e12837911c8475486f1da922c9b9c706e632) で "Vulnerable" とされ、CNAME の参照先と本文の両方で判別できるものに限る。
const APOSTROPHE = "(?:'|&#39;|&#x27;|&rsquo;|\u2019)";
const TAKEOVER_HTTP_FINGERPRINTS = [
    {
        service: 'AWS S3',
        hostPattern: /(?:^|\.)s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com(?:\.cn)?$/,
        bodyPattern: /The specified bucket does not exist|<Code>NoSuchBucket<\/Code>/
    },
    { service: 'Agile CRM', suffixes: ['agilecrm.com'], bodyPattern: /Sorry, this page is no longer available\./ },
    { service: 'Airee.ru', suffixes: ['airee.ru'], bodyPattern: /Ошибка 402\. Сервис Айри\.рф не оплачен/ },
    { service: 'Anima', suffixes: ['animaapp.io'], bodyPattern: /The page you were looking for does not exist\./ },
    { service: 'Bitbucket', suffixes: ['bitbucket.io'], bodyPattern: /Repository not found/ },
    { service: 'Gemfury', suffixes: ['furyns.com'], bodyPattern: /404: This page could not be found\./ },
    { service: 'Ghost', suffixes: ['ghost.io'], bodyPattern: /Site unavailable\.|Failed to resolve DNS path for this host/ },
    { service: 'HatenaBlog', suffixes: ['hatenablog.com'], bodyPattern: /404 Blog is not found/ },
    { service: 'Help Juice', suffixes: ['helpjuice.com'], bodyPattern: new RegExp(`We could not find what you${APOSTROPHE}re looking for\\.`) },
    { service: 'Help Scout', suffixes: ['helpscoutdocs.com'], bodyPattern: /No settings were found for this company:/ },
    { service: 'JetBrains YouTrack', suffixes: ['youtrack.cloud'], bodyPattern: /is not a registered InCloud YouTrack/ },
    { service: 'Ngrok', suffixes: ['ngrok.io'], bodyPattern: /Tunnel \S+\.ngrok\.io not found/ },
    { service: 'Readme.io', suffixes: ['readme.io'], bodyPattern: /The creators of this project are still working on making everything perfect!/ },
    { service: 'Strikingly', suffixes: ['s.strikinglydns.com'], bodyPattern: /PAGE NOT FOUND\./ },
    { service: 'Surge.sh', suffixes: ['surge.sh'], bodyPattern: /project not found/ },
    { service: 'SurveySparrow', suffixes: ['surveysparrow.com'], bodyPattern: /Account not found\./ },
    { service: 'Uberflip', suffixes: ['read.uberflip.com'], bodyPattern: new RegExp(`The URL you${APOSTROPHE}ve accessed does not provide a hub\\.`) },
    { service: 'Uptimerobot', suffixes: ['stats.uptimerobot.com'], bodyPattern: /page not found/ },
    { service: 'WordPress.com', suffixes: ['wordpress.com'], bodyPattern: /Do you want to register [^<\s]*\.wordpress\.com\?/ },
    {
        service: 'Worksites',
        suffixes: ['worksites.net'],
        bodyPattern: new RegExp(`Hello! Sorry, but the website you${APOSTROPHE}re looking for doesn${APOSTROPHE}t exist\\.`)
    }
];

const indexHtml = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const inlineScriptHashes = [...indexHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)]
    .map(([, script]) => `'sha256-${crypto.createHash('sha256').update(script, 'utf8').digest('base64')}'`);
const CONTENT_SECURITY_POLICY = [
    "default-src 'none'",
    `script-src ${inlineScriptHashes.join(' ') || "'none'"}`,
    "style-src 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'"
].join('; ');

function normalizeUserDomain(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';
    const candidate = raw.replace(/^https?:\/\//i, '').replace(/\/$/, '');
    const normalized = normalizeDnsName(candidate);
    if (!normalized || normalized === 'localhost' || normalized.length > 253) return '';
    if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(normalized)) {
        return '';
    }
    return normalized;
}

function normalizeHttpCheckAllowedDomains(value) {
    const entries = Array.isArray(value)
        ? value
        : (typeof value === 'string' ? value.split(',') : []);
    const domains = [];
    for (const item of entries) {
        if (typeof item !== 'string') throw new Error('HTTP_CHECK_ALLOWED_DOMAINS contains an invalid domain');
        const entry = item.trim();
        if (!entry) continue;
        if (entry.includes('/') || entry.includes(':')) {
            throw new Error('HTTP_CHECK_ALLOWED_DOMAINS contains an invalid domain');
        }
        const domain = normalizeUserDomain(entry);
        if (!domain || isIP(domain) || getDomain(domain, { allowPrivateDomains: true }) !== domain) {
            throw new Error('HTTP_CHECK_ALLOWED_DOMAINS must contain registrable domain names');
        }
        domains.push(domain);
    }
    return [...new Set(domains)];
}

function isHttpCheckAllowed(domain, allowedDomains) {
    return allowedDomains.some(allowed => isSubdomainOrEqual(domain, allowed));
}

function isPublicHttpAddress(address) {
    try {
        const parsedAddress = ipaddr.process(address);
        return parsedAddress.range() === 'unicast'
            && !NON_GLOBAL_HTTP_ADDRESS_RANGES.some(([network, prefix]) =>
                parsedAddress.kind() === network.kind() && parsedAddress.match(network, prefix)
            );
    } catch {
        return false;
    }
}

function lookupHttpAddresses(hostname, timeoutMs = HTTP_LOOKUP_TIMEOUT_MS) {
    let timer;
    const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => {
            const error = new Error('HTTP address lookup timed out');
            error.code = 'ETIMEDOUT';
            reject(error);
        }, timeoutMs);
    });
    return Promise.race([
        dnsLookup(hostname, { all: true, verbatim: true }),
        timeout
    ]).finally(() => clearTimeout(timer));
}

function httpError(error, signal) {
    if (signal?.aborted || error?.name === 'AbortError') return 'ABORTED';
    if (error?.code === 'ETIMEDOUT') return 'TIMEOUT';
    return 'CONNECTION_ERROR';
}

function requestHttpStatus(hostname, scheme, address, signal, dependencies = {}) {
    const client = scheme === 'https' ? https : http;
    const port = dependencies.httpPorts?.[scheme] || (scheme === 'https' ? 443 : 80);
    const timeoutMs = dependencies.httpRequestTimeoutMs ?? HTTP_REQUEST_TIMEOUT_MS;
    const readBody = dependencies.httpReadBody === true;
    const pinnedLookup = (_requestedHostname, options, callback) => {
        const result = { address: address.address, family: address.family || isIP(address.address) };
        if (options?.all) callback(null, [result]);
        else callback(null, result.address, result.family);
    };

    return new Promise(resolve => {
        let timer;
        let settled = false;
        const finish = result => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve(result);
        };
        let request;
        try {
            request = client.request({
                hostname,
                port,
                path: '/',
                method: readBody ? 'GET' : 'HEAD',
                headers: readBody ? { Accept: 'text/html,*/*', 'Accept-Encoding': 'identity' } : {},
                agent: false,
                signal,
                lookup: pinnedLookup
            }, response => {
                const statusCode = response.statusCode;
                if (!readBody) {
                    response.destroy();
                    finish({ status: 'RESPONSE', statusCode });
                    return;
                }
                // テイクオーバーの判別に使う先頭部分だけを読み、残りは読まずに接続を閉じる。
                const chunks = [];
                let length = 0;
                const done = () => {
                    finish({ status: 'RESPONSE', statusCode, body: Buffer.concat(chunks).toString('utf8') });
                    response.destroy();
                };
                const failed = error => {
                    finish({ status: 'ERROR', error: httpError(error, signal) });
                    response.destroy();
                };
                response.on('data', chunk => {
                    const remaining = HTTP_FINGERPRINT_BODY_BYTES - length;
                    chunks.push(chunk.subarray(0, remaining));
                    length += Math.min(chunk.length, remaining);
                    if (length >= HTTP_FINGERPRINT_BODY_BYTES) done();
                });
                response.once('end', done);
                response.once('aborted', () => failed());
                response.once('error', failed);
            });
        } catch (error) {
            finish({ status: 'ERROR', error: httpError(error, signal) });
            return;
        }
        request.once('error', error => finish({ status: 'ERROR', error: httpError(error, signal) }));
        request.once('upgrade', (response, socket) => {
            const statusCode = response.statusCode;
            socket.destroy();
            finish({ status: 'RESPONSE', statusCode });
        });
        timer = setTimeout(() => {
            const error = new Error('HTTP request timed out');
            error.code = 'ETIMEDOUT';
            request.destroy(error);
        }, timeoutMs);
        request.end();
    });
}

async function requestHttpStatusWithFallback(hostname, scheme, addresses, signal, dependencies) {
    const requestStatus = dependencies.requestHttpStatus || requestHttpStatus;
    const timeoutMs = dependencies.httpRequestTimeoutMs ?? HTTP_REQUEST_TIMEOUT_MS;
    const deadline = Date.now() + timeoutMs;
    let lastResult;
    let timedOut = false;

    for (let index = 0; index < addresses.length; index++) {
        if (signal?.aborted) return { status: 'ERROR', error: 'ABORTED' };
        const remainingMs = deadline - Date.now();
        if (remainingMs <= 0) return { status: 'ERROR', error: 'TIMEOUT' };

        const addressTimeoutMs = Math.max(1, Math.floor(remainingMs / (addresses.length - index)));
        lastResult = await requestStatus(hostname, scheme, addresses[index], signal, {
            ...dependencies,
            httpRequestTimeoutMs: addressTimeoutMs
        });
        if (lastResult?.status === 'RESPONSE' || lastResult?.error === 'ABORTED') return lastResult;
        if (lastResult?.error === 'TIMEOUT') timedOut = true;
        if (Date.now() >= deadline) return { status: 'ERROR', error: 'TIMEOUT' };
    }

    if (timedOut) return { status: 'ERROR', error: 'TIMEOUT' };
    return lastResult || { status: 'ERROR', error: 'CONNECTION_ERROR' };
}

// fingerprint を指定した場合は、本文の一致を調べる。本文は結果に含めない。
async function probeHttpHostname(hostname, dependencies, signal, fingerprint = null) {
    const result = await probeHttpHostnameStatus(hostname, dependencies, signal, fingerprint);
    const strip = ({ body, ...status }) => status;
    const output = { name: hostname, http: strip(result.http), https: strip(result.https) };
    if (fingerprint) {
        const schemes = ['https', 'http'];
        const matches = schemes.filter(item =>
            typeof result[item].body === 'string' && fingerprint.bodyPattern.test(result[item].body));
        const scheme = matches.find(item => result[item].statusCode >= 400 && result[item].statusCode < 600) || matches[0];
        const checked = schemes.every(item => result[item].status === 'RESPONSE' && typeof result[item].body === 'string');
        output.fingerprint = { service: fingerprint.service, matched: scheme ? true : checked ? false : null, ...(scheme ? { scheme } : {}) };
    }
    return output;
}

async function probeHttpHostnameStatus(hostname, dependencies, signal, fingerprint) {
    if (signal?.aborted) {
        const status = { status: 'ERROR', error: 'ABORTED' };
        return { name: hostname, http: status, https: status };
    }
    let addresses;
    try {
        addresses = await (dependencies.lookupHttpAddresses || lookupHttpAddresses)(
            hostname,
            dependencies.httpLookupTimeoutMs ?? HTTP_LOOKUP_TIMEOUT_MS
        );
    } catch (error) {
        const status = { status: 'ERROR', error: error?.code === 'ETIMEDOUT' ? 'TIMEOUT' : 'DNS_LOOKUP_FAILED' };
        return { name: hostname, http: status, https: status };
    }
    const isAllowedAddress = dependencies.isPublicHttpAddress || isPublicHttpAddress;
    if (!Array.isArray(addresses) || addresses.length === 0 || addresses.length > 16) {
        const status = { status: 'ERROR', error: 'DNS_LOOKUP_FAILED' };
        return { name: hostname, http: status, https: status };
    }
    if (addresses.some(result => !result?.address || !isAllowedAddress(result.address))) {
        const status = { status: 'BLOCKED', error: 'NON_PUBLIC_ADDRESS' };
        return { name: hostname, http: status, https: status };
    }
    if (signal?.aborted) {
        const status = { status: 'ERROR', error: 'ABORTED' };
        return { name: hostname, http: status, https: status };
    }
    const requestDependencies = fingerprint ? { ...dependencies, httpReadBody: true } : dependencies;
    const [httpStatus, httpsStatus] = await Promise.all(['http', 'https'].map(scheme =>
        requestHttpStatusWithFallback(hostname, scheme, addresses, signal, requestDependencies)
    ));
    return { name: hostname, http: httpStatus, https: httpsStatus };
}

// 登録単位のドメイン (Public Suffix List の ICANN セクションに基づく)。
// 私的なサフィックス (github.io など) はレジストリでの登録単位ではないため使わない。
function getRegistrableDomain(hostname) {
    const name = normalizeDnsName(hostname);
    if (!name) return null;
    return getDomain(name, { allowPrivateDomains: false }) || null;
}

function shuffle(list) {
    const result = [...list];
    for (let i = result.length - 1; i > 0; i--) {
        const j = crypto.randomInt(i + 1);
        [result[i], result[j]] = [result[j], result[i]];
    }
    return result;
}

function isIpLiteral(value) {
    return typeof value === 'string' && (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value) || value.includes(':'));
}

function createCheckContext(dependencies, signal, maxQueries = MAX_QUERIES_PER_CHECK) {
    const usesDefaultTransport = !dependencies.queryDirectlyUDP;
    const query = dependencies.queryDirectlyUDP || queryDirectlyUDP;
    const resolveIPs = dependencies.resolveServerIPs || resolveServerIPs;
    // 宛先制限は実ネットワークへ送信する既定トランスポートに適用する (テスト用モック等は対象外)。
    const isAllowedServerIP = dependencies.isAllowedServerIP
        || (usesDefaultTransport ? isPublicDnsServerAddress : () => true);
    const queryBudget = dependencies.queryBudget || createQueryBudget(maxQueries);
    const cache = new Map();

    const queryFunction = async (name, serverIp, dnsCache, qType, options = {}) => {
        if (!isAllowedServerIP(serverIp)) {
            return { error: 'BLOCKED_ADDRESS', name, serverIp, qType, retryable: false };
        }
        try {
            return await query(name, serverIp, dnsCache, qType, {
                ...(typeof options === 'boolean' ? { useEdns: options } : options),
                isAllowedServerIP,
                queryBudget,
                ...(signal ? { signal } : {})
            });
        } catch (error) {
            return { error: 'QUERY_EXCEPTION', name, serverIp, qType, detail: error?.message };
        }
    };

    const resolveNs = async (nsName) => {
        try {
            const addresses = await resolveIPs(nsName, {
                queryDirectlyUDP: queryFunction,
                isAllowedServerIP,
                queryBudget,
                dnsResponseCache: cache,
                ...(signal ? { signal } : {}),
                // 検査ごとに作るラッパーでも、既定の通信経路ならネームサーバー IP キャッシュを共有する。
                ...(usesDefaultTransport ? { cacheScope: 'dangling-domain-check' } : {})
            });
            return Array.isArray(addresses) ? addresses.filter(isIpLiteral) : [];
        } catch {
            return [];
        }
    };

    return {
        query: queryFunction,
        resolveNs,
        cache,
        signal,
        queryBudget,
        checkProgress: dependencies.checkProgress || { phase: 'ZONE_LOOKUP' },
        delegations: new Map(),
        rootServers: dependencies.rootServers || ROOT_SERVER_IPS
    };
}

function setCheckPhase(ctx, phase) {
    if (!ctx.signal?.aborted) ctx.checkProgress.phase = phase;
}

async function queryCandidates(candidates, name, qType, ctx) {
    let lastError = 'NO_SERVER_ADDRESS';
    let attempts = 0;
    let gluelessResolutions = 0;
    for (const candidate of candidates) {
        if (ctx.signal?.aborted) return { error: 'ABORTED' };
        if (attempts >= MAX_SERVER_ATTEMPTS_PER_STEP) break;
        let addresses;
        if (candidate.ip) {
            addresses = [candidate.ip];
        } else {
            if (gluelessResolutions >= MAX_GLUELESS_NS_PER_STEP) continue;
            gluelessResolutions++;
            addresses = await ctx.resolveNs(candidate.nsName);
            if (addresses.length === 0) {
                // 解決の途中で中断や上限に達した場合は、アドレスがないのではなく未確認として扱う。
                if (ctx.signal?.aborted) return { error: 'ABORTED' };
                if (ctx.queryBudget.exhausted) return { error: 'QUERY_LIMIT_EXCEEDED' };
                lastError = 'NO_NS_ADDRESS';
                continue;
            }
        }
        for (const ip of addresses.slice(0, 2)) {
            if (attempts >= MAX_SERVER_ATTEMPTS_PER_STEP) break;
            attempts++;
            const response = await ctx.query(name, ip, ctx.cache, qType, {});
            if (response?.error) {
                lastError = response.error;
                if (response.error === 'ABORTED' || response.error === 'QUERY_LIMIT_EXCEEDED') {
                    return { error: response.error };
                }
                continue;
            }
            // REFUSED や SERVFAIL は不在の証明にならないため、次のサーバーを試す。
            if (response?.rcode && response.rcode !== 'NOERROR' && response.rcode !== 'NXDOMAIN') {
                lastError = response.rcode;
                continue;
            }
            return { response, server: { ip, nsName: candidate.nsName } };
        }
    }
    return { error: lastError };
}

function buildReferralCandidates(nsRecords, additionals, delegatedZone, serverZone) {
    const { candidates } = getReferralNameserverCandidates(nsRecords, additionals, delegatedZone, {
        gluePolicy: 'strict', serverZone
    });
    const nsNames = [];
    const addressed = [];
    const glueless = [];
    for (const candidate of candidates) {
        if (!candidate.nsName || nsNames.includes(candidate.nsName)) continue;
        nsNames.push(candidate.nsName);
        const addresses = [...new Set(candidate.addressRecords.map(record => record.data).filter(isIpLiteral))];
        if (addresses.length > 0) addresses.forEach(ip => addressed.push({ ip, nsName: candidate.nsName }));
        else glueless.push({ ip: null, nsName: candidate.nsName });
    }
    return { nsNames, candidates: [...addressed, ...glueless] };
}

// ルートから委任をたどり、NXDOMAIN・NODATA・委任先の無応答を区別して返す。
// start ({ zone, candidates }) を渡すと、ルートではなくそのゾーンの権威サーバーから始める。
async function walkFromRoot(queryName, qType, ctx, start = null) {
    const name = normalizeDnsName(queryName);
    let zone = start ? start.zone : '.';
    let candidates = start ? shuffle(start.candidates) : shuffle(ctx.rootServers).map(ip => ({ ip, nsName: null }));
    const referrals = [];

    for (let depth = 0; depth <= MAX_REFERRAL_DEPTH; depth++) {
        const base = () => ({ name, qType, zone, referrals, lastReferral: referrals.at(-1) || null });
        const { response, error, server } = await queryCandidates(candidates, name, qType, ctx);
        if (!response) return { ...base(), outcome: 'ERROR', error };
        const answers = response.answers || [];
        // CNAME の参照先が同じゾーン内で存在しない場合、権威サーバーは CNAME を含めて NXDOMAIN を返す (RFC 6604)。
        // この NXDOMAIN は参照先のものなので、問い合わせた名前自体の NXDOMAIN とは扱わず、CNAME として返す。
        if (response.rcode === 'NXDOMAIN') {
            const cname = answers.find(record => record.type === 'CNAME' && normalizeDnsName(record.name) === name);
            if (cname) return { ...base(), outcome: 'CNAME', server, target: normalizeDnsName(cname.data) };
            return { ...base(), outcome: 'NXDOMAIN', server };
        }

        const matched = answers.filter(record => record.type === qType && normalizeDnsName(record.name) === name);
        if (matched.length > 0) {
            return {
                ...base(),
                outcome: 'ANSWER',
                authoritative: (response.flags & AUTHORITATIVE_ANSWER) !== 0,
                server,
                records: matched.map(record => qType === 'NS' ? normalizeDnsName(record.data) : record.data)
            };
        }
        const cname = answers.find(record => record.type === 'CNAME' && normalizeDnsName(record.name) === name);
        if (cname) return { ...base(), outcome: 'CNAME', server, target: normalizeDnsName(cname.data) };
        if ((response.flags & AUTHORITATIVE_ANSWER) !== 0) return { ...base(), outcome: 'NODATA', server };

        const nsAuthorities = (response.authorities || []).filter(record => record.type === 'NS');
        const delegatedZone = nsAuthorities.length > 0 ? normalizeDnsName(nsAuthorities[0].name) : '';
        if (!delegatedZone || !isValidReferral(delegatedZone, zone, name)) {
            return { ...base(), outcome: 'ERROR', error: 'UNEXPECTED_RESPONSE' };
        }
        const nsRecords = nsAuthorities.filter(record => normalizeDnsName(record.name) === delegatedZone);
        const referral = buildReferralCandidates(nsRecords, response.additionals || [], delegatedZone, zone);
        const delegation = { zone: delegatedZone, parentZone: zone, nsNames: referral.nsNames, candidates: referral.candidates };
        referrals.push(delegation);
        // 登録単位のドメイン名より下のゾーンへの委任 (サブゾーン) は、委任先のゾーンが削除されると乗っ取りの対象になるため記録する。
        const registrable = getRegistrableDomain(delegatedZone);
        if (registrable && delegatedZone !== registrable && !ctx.delegations?.has(delegatedZone)) {
            ctx.delegations?.set(delegatedZone, delegation);
        }
        candidates = referral.candidates;
        zone = delegatedZone;
    }
    return { name, qType, zone, referrals, lastReferral: referrals.at(-1) || null, outcome: 'ERROR', error: 'MAX_DEPTH' };
}

// 親ゾーンから委任されたゾーンの権威サーバーが応答しない場合 (lame delegation)、
// DNS 事業者側でゾーンが削除されていれば、同じ名前のゾーンを第三者が作成して乗っ取れる可能性がある。
// 一部のネームサーバーだけが応答しない場合も、その事業者でゾーンを作成されると問い合わせの一部を乗っ取られる。
// 中断や上限による未確認は、不完全な結果として別に示すため、ここでは判定しない。
const INTERRUPTED_STATUSES = ['ABORTED', 'QUERY_LIMIT_EXCEEDED', 'MAX_DEPTH'];
const FAILED_NAMESERVER_STATUSES = ['LAME', 'UNREACHABLE', 'NO_ADDRESS'];

function evaluateDelegation({ childStatus = null, nameserverChecks = [] }) {
    if (childStatus && INTERRUPTED_STATUSES.includes(childStatus)) return {};
    if (childStatus && !['ANSWER', 'NODATA', 'CNAME'].includes(childStatus)
        && !nameserverChecks.some(server => server.status === 'OK' || server.status === 'UNKNOWN')) {
        return { severity: 'warning', reason: 'ZONE_LAME' };
    }
    if (!childStatus && nameserverChecks.length > 0
        && nameserverChecks.every(server => FAILED_NAMESERVER_STATUSES.includes(server.status))) {
        return { severity: 'warning', reason: 'ZONE_LAME' };
    }
    if (nameserverChecks.some(server => server.status === 'LAME')) return { severity: 'warning', reason: 'ZONE_PARTIALLY_LAME' };
    if (nameserverChecks.some(server => server.status === 'UNREACHABLE' || server.status === 'NO_ADDRESS')) {
        return { severity: 'caution', reason: 'ZONE_NS_UNREACHABLE' };
    }
    return {};
}

function evaluateZone(zone) {
    if (!zone.apex || !zone.childStatus) return {};
    return evaluateDelegation(zone);
}

// ネームサーバーが、そのゾーンについて権威を持って応答するか。REFUSED などの応答は lame、通信できない場合は到達不能とする。
function classifyZoneResponse(response) {
    if (response?.error) {
        return { status: INTERRUPTED_STATUSES.includes(response.error) ? 'UNKNOWN' : 'UNREACHABLE', error: response.error };
    }
    if (response?.rcode && response.rcode !== 'NOERROR') return { status: 'LAME', error: response.rcode };
    if ((response?.flags & AUTHORITATIVE_ANSWER) === 0) return { status: 'LAME', error: 'NOT_AUTHORITATIVE' };
    return { status: 'OK' };
}

async function checkZoneNameserver(zoneName, nsName, glueAddresses, ctx) {
    const interrupted = () => ctx.signal?.aborted || ctx.queryBudget.exhausted;
    const unknown = () => ({ nsName, status: 'UNKNOWN', error: ctx.signal?.aborted ? 'ABORTED' : 'QUERY_LIMIT_EXCEEDED' });
    if (interrupted()) return unknown();
    let addresses = glueAddresses;
    if (addresses.length === 0) {
        addresses = await ctx.resolveNs(nsName);
        if (addresses.length === 0) return interrupted() ? unknown() : { nsName, status: 'NO_ADDRESS' };
    }
    // IPv6 で通信できない環境でも確認できるよう、IPv4 のアドレスを先に試す。
    const ordered = [...new Set(addresses)].sort((a, b) => Number(a.includes(':')) - Number(b.includes(':')));
    let result = null;
    for (const ip of ordered.slice(0, MAX_ADDRESSES_PER_NAMESERVER)) {
        if (interrupted()) return unknown();
        const response = await ctx.query(zoneName, ip, ctx.cache, 'NS', {});
        const classified = classifyZoneResponse(response);
        if (classified.status === 'OK') {
            const nameservers = (response.answers || [])
                .filter(record => record.type === 'NS' && normalizeDnsName(record.name) === zoneName)
                .map(record => normalizeDnsName(record.data));
            return { nsName, ip, status: 'OK', nameservers };
        }
        if (classified.status === 'UNKNOWN') return { nsName, ip, ...classified };
        // 到達できないアドレスより、lame の応答を返したアドレスの結果を優先して示す。
        if (!result || classified.status === 'LAME') result = { nsName, ip, ...classified };
    }
    if (ordered.length > MAX_ADDRESSES_PER_NAMESERVER) {
        return { nsName, status: 'UNKNOWN', error: 'ADDRESS_LIMIT' };
    }
    return result;
}

// 委任先のネームサーバーを 1 台ずつ確認する。親ゾーン側の NS に加え、応答した子ゾーン側の NS だけにある名前も確認する。
async function checkZoneNameservers(zoneName, candidates, ctx) {
    const glue = new Map();
    for (const candidate of candidates) {
        if (!candidate.nsName) continue;
        if (!glue.has(candidate.nsName)) glue.set(candidate.nsName, []);
        if (candidate.ip) glue.get(candidate.nsName).push(candidate.ip);
    }
    const check = (names, side) => runWithConcurrency(names, PROBE_CONCURRENCY, async nsName => ({
        side,
        ...await checkZoneNameserver(zoneName, nsName, glue.get(nsName) || [], ctx)
    }));
    const parentNames = [...glue.keys()];
    const servers = await check(parentNames.slice(0, MAX_NAMESERVERS_PER_ZONE), 'PARENT');
    const childOnly = [...new Set(servers.flatMap(server => server.nameservers || []))].filter(nsName => !glue.has(nsName));
    const room = Math.max(0, MAX_NAMESERVERS_PER_ZONE - servers.length);
    servers.push(...await check(childOnly.slice(0, room), 'CHILD'));
    servers.push(...parentNames.slice(MAX_NAMESERVERS_PER_ZONE).map(nsName => ({
        side: 'PARENT', nsName, status: 'UNKNOWN', error: 'NAMESERVER_LIMIT'
    })));
    servers.push(...childOnly.slice(room).map(nsName => ({
        side: 'CHILD', nsName, status: 'UNKNOWN', error: 'NAMESERVER_LIMIT'
    })));
    return {
        servers: servers.map(({ nameservers, ...server }) => server),
        skipped: Math.max(0, parentNames.length - MAX_NAMESERVERS_PER_ZONE) + Math.max(0, childOnly.length - room)
    };
}

// 名前解決の途中で見つかったサブゾーンの委任を調べる。入力したドメイン名の登録単位の下のゾーンを優先する。
async function checkDelegations(ctx, apex, targetRegistrable, references) {
    const owned = delegation => Boolean(targetRegistrable) && isSubdomainOrEqual(delegation.zone, targetRegistrable);
    const ordered = [...ctx.delegations.values()]
        .filter(delegation => delegation.zone !== apex)
        .sort((a, b) => Number(owned(b)) - Number(owned(a)) || (a.zone < b.zone ? -1 : 1));
    const selected = ordered.slice(0, MAX_DELEGATIONS);
    selected.forEach(delegation => delegation.nsNames.forEach(nsName => references.push({
        type: 'NS_SUBZONE', owner: delegation.zone, value: nsName
    })));
    const delegations = await runWithConcurrency(selected, PROBE_CONCURRENCY, async delegation => {
        const item = { zone: delegation.zone, parentZone: delegation.parentZone, nameservers: delegation.nsNames, nameserverChecks: [] };
        const { servers, skipped } = await checkZoneNameservers(delegation.zone, delegation.candidates, ctx);
        item.nameserverChecks = servers;
        servers.filter(server => server.side === 'CHILD').forEach(server => references.push({
            type: 'NS_SUBZONE', owner: delegation.zone, value: server.nsName
        }));
        if (skipped > 0) item.skippedNameservers = skipped;
        return Object.assign(item, evaluateDelegation(item));
    });
    return { delegations, skipped: ordered.length - selected.length };
}

async function collectReferences(target, ctx) {
    const references = [];
    const targetRegistrable = getRegistrableDomain(target);
    references.push({ type: 'TARGET', owner: target, value: target });

    setCheckPhase(ctx, 'ZONE_LOOKUP');
    const nsWalk = await walkFromRoot(target, 'NS', ctx);
    const apexReferral = nsWalk.lastReferral;
    const zone = {
        apex: null,
        parentZone: null,
        parentNs: [],
        childNs: [],
        childStatus: null,
        nameserverChecks: [],
        targetOutcome: nsWalk.outcome,
        targetError: nsWalk.error || null
    };

    let apexReached = false;
    // 委任をたどれた最も深いゾーンが、入力した名前の属するゾーン。レジストリ側のゾーン (TLD など) は対象外。
    if (apexReferral && targetRegistrable && isSubdomainOrEqual(apexReferral.zone, targetRegistrable)) {
        zone.apex = apexReferral.zone;
        zone.parentZone = apexReferral.parentZone;
        zone.parentNs = apexReferral.nsNames;
        apexReferral.nsNames.forEach(nsName => references.push({
            type: 'NS_PARENT', owner: zone.apex, value: nsName
        }));

        let apexWalk = nsWalk;
        if (nsWalk.name !== zone.apex) apexWalk = await walkFromRoot(zone.apex, 'NS', ctx);
        // ルートからたどり直す途中 (ルートや TLD のサーバー) で失敗した場合は、委任先に問い合わせていない。
        apexReached = apexWalk.zone === zone.apex;
        zone.childStatus = apexWalk.outcome === 'ERROR' ? (apexWalk.error || 'ERROR') : apexWalk.outcome;
        // 委任先が権威を持たずに (キャッシュなどから) NS を返す場合も、ゾーンを提供していない lame delegation。
        if (apexWalk.outcome === 'ANSWER' && !apexWalk.authoritative) zone.childStatus = 'NOT_AUTHORITATIVE';
        if (apexWalk.outcome === 'ANSWER') {
            zone.childNs = apexWalk.records;
            apexWalk.records.forEach(nsName => references.push({
                type: 'NS_CHILD', owner: zone.apex, value: nsName
            }));
        }
    }

    if (zone.apex && !apexReached) {
        zone.nameserverChecks = zone.parentNs.map(nsName => ({
            side: 'PARENT', nsName, status: 'UNKNOWN',
            error: ctx.signal?.aborted ? 'ABORTED' : ctx.queryBudget.exhausted ? 'QUERY_LIMIT_EXCEEDED' : 'NOT_REACHED'
        }));
    } else if (apexReached) {
        setCheckPhase(ctx, 'ZONE_NAMESERVERS');
        const { servers, skipped } = await checkZoneNameservers(zone.apex, apexReferral.candidates, ctx);
        zone.nameserverChecks = servers;
        if (skipped > 0) zone.skippedNameservers = skipped;
    }
    if (apexReached && !ctx.signal?.aborted && !ctx.queryBudget.exhausted) {
        Object.assign(zone, evaluateZone(zone));
    }

    const cnameStarts = [target];
    if (zone.apex === target) cnameStarts.push(`www.${target}`);
    const cnameChecks = { failed: [], skipped: [] };
    if (zone.apex !== target && zone.targetOutcome === 'ERROR') {
        cnameChecks.skipped.push({ name: `www.${target}`, reason: 'ZONE_UNKNOWN' });
    }
    setCheckPhase(ctx, 'CNAME_CHECKS');
    for (const start of cnameStarts) {
        const status = await followCnameChain(start, ctx, references);
        if (!status.complete) cnameChecks.failed.push({ name: start, error: status.error });
    }

    // 入力した名前のゾーンの権威サーバー。サブドメインを調べるとき、ルートからたどり直さずに問い合わせるために使う。
    const zoneStart = zone.apex && apexReferral?.zone === zone.apex
        ? { zone: zone.apex, candidates: apexReferral.candidates }
        : null;
    setCheckPhase(ctx, 'MAIL_RECORDS');
    const mail = await collectMailReferences(target, targetRegistrable, ctx, references, zoneStart);
    return { zone, references, targetRegistrable, zoneStart, mail, cnameChecks };
}

function txtRecordText(data) {
    return (Array.isArray(data) ? data : [data])
        .map(part => Buffer.isBuffer(part) || part instanceof Uint8Array ? Buffer.from(part).toString('utf8') : String(part ?? ''))
        .join('');
}

// SPF や DMARC に書かれたドメイン名。マクロ (%{...}) を含む名前は問い合わせ時に決まるため対象外とする。
function normalizeRecordDomain(value) {
    const raw = String(value || '').trim();
    if (!raw || raw.includes('%')) return '';
    // _spf.example.com のように、ホスト名ではない名前にはアンダースコアが使われる。
    const name = normalizeDnsName(raw.replace(/(?:\/\d+)?(?:\/\/\d+)?$/, ''));
    if (!name || name.length > 253 || !name.includes('.')) return '';
    return name.split('.').every(label => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(label)) ? name : '';
}

// SPF レコード (RFC 7208) から、他のドメイン名を参照する機構と修飾子を取り出す。
function parseSpfRecord(text) {
    const includes = [];
    const others = [];
    for (const term of text.trim().split(/\s+/).slice(1)) {
        const match = /^[+\-~?]?(include|a|mx|exists|ptr):(.+)$/i.exec(term) || /^(redirect|exp)=(.+)$/i.exec(term);
        if (!match) continue;
        const domain = normalizeRecordDomain(match[2]);
        if (!domain) continue;
        const kind = match[1].toLowerCase();
        if (kind === 'include' || kind === 'redirect') includes.push(domain);
        else others.push(domain);
    }
    return { includes, others };
}

// DMARC レコード (RFC 7489) の rua と ruf に書かれた報告先のドメイン名を取り出す。
function parseDmarcRecord(text) {
    const domains = [];
    for (const tag of text.split(';')) {
        const [key, ...rest] = tag.split('=');
        if (!['rua', 'ruf'].includes(key.trim().toLowerCase())) continue;
        for (const uri of rest.join('=').split(',')) {
            const match = /^\s*mailto:[^@\s]+@([^!\s]+)/i.exec(uri);
            const domain = match ? normalizeRecordDomain(match[1]) : '';
            if (domain) domains.push(domain);
        }
    }
    return domains;
}

// 入力した名前の MX レコード、SPF レコード (include・redirect をたどる)、DMARC の報告先が参照するドメイン名を集める。
// 失効したドメイン名を第三者が取得すると、メールの受信、なりすましメールの送信、DMARC 報告の受信ができてしまう。
async function collectMailReferences(target, targetRegistrable, ctx, references, zoneStart) {
    const failed = [];
    const walk = async (name, qType) => {
        let current = name;
        const visited = new Set([current]);
        for (let depth = 0; depth <= MAX_CNAME_CHAIN; depth++) {
            if (ctx.signal?.aborted) return [];
            const result = await walkFromRoot(current, qType, ctx,
                zoneStart && isSubdomainOrEqual(current, zoneStart.zone) ? zoneStart : null);
            if (result.outcome === 'ERROR') {
                failed.push({ name, type: qType, error: result.error || 'ERROR' });
                return [];
            }
            if (result.outcome !== 'CNAME') return result.outcome === 'ANSWER' ? result.records : [];
            if (visited.has(result.target)) {
                failed.push({ name, type: qType, error: 'CNAME_LOOP' });
                return [];
            }
            if (depth === MAX_CNAME_CHAIN) {
                failed.push({ name, type: qType, error: 'MAX_CNAME_CHAIN' });
                return [];
            }
            visited.add(result.target);
            current = result.target;
        }
        return [];
    };
    const addReference = (type, owner, value) => {
        if (!references.some(reference => reference.type === type && reference.owner === owner && reference.value === value)) {
            references.push({ type, owner, value });
        }
    };

    for (const record of await walk(target, 'MX')) {
        const exchange = normalizeDnsName(record?.exchange || '');
        // 「.」を指す MX (null MX, RFC 7505) はメールを受け付けないことを示すため参照ではない。
        if (exchange && exchange !== '.') addReference('MX', target, exchange);
    }

    const spfQueue = [target];
    const spfVisited = new Set();
    let spfLookups = 0;
    let spfLookupLimitReached = false;
    while (spfQueue.length > 0) {
        const name = spfQueue.shift();
        if (spfVisited.has(name)) continue;
        if (spfLookups >= SPF_MAX_LOOKUPS) {
            spfLookupLimitReached = true;
            break;
        }
        spfVisited.add(name);
        if (name !== target) spfLookups++;
        const spf = (await walk(name, 'TXT')).map(txtRecordText).find(text => /^v=spf1(?:\s|$)/i.test(text));
        if (!spf) continue;
        const { includes, others } = parseSpfRecord(spf);
        [...includes, ...others].forEach(domain => addReference('SPF', name, domain));
        spfQueue.push(...includes);
    }

    // DMARC レコードがない場合は組織ドメイン (ここでは登録単位のドメイン名) のレコードが使われる。
    const dmarcNames = [...new Set([target, targetRegistrable].filter(Boolean).map(name => `_dmarc.${name}`))];
    for (const name of dmarcNames) {
        const dmarc = (await walk(name, 'TXT')).map(txtRecordText).find(text => /^v=DMARC1\s*(?:;|$)/i.test(text));
        if (dmarc) parseDmarcRecord(dmarc).forEach(domain => addReference('DMARC', name, domain));
    }
    return { failed, spfLookupLimitReached };
}

// CNAME の連鎖をたどり、それぞれの参照を references に追加する。zoneStart のゾーン内の名前は、そのゾーンの権威サーバーから問い合わせる。
async function followCnameChain(start, ctx, references, zoneStart = null) {
    const walk = name => walkFromRoot(name, 'A', ctx,
        zoneStart && isSubdomainOrEqual(name, zoneStart.zone) ? zoneStart : null);
    let current = start;
    let previousReference = null;
    const visited = new Set([current]);
    for (let i = 0; i <= MAX_CNAME_CHAIN; i++) {
        if (ctx.signal?.aborted) return { complete: false, error: 'ABORTED' };
        const result = await walk(current);
        if (previousReference) previousReference.targetOutcome = result.outcome === 'ERROR' ? (result.error || 'ERROR') : result.outcome;
        if (result.outcome === 'ERROR') return { complete: false, error: result.error || 'ERROR' };
        if (result.outcome !== 'CNAME') return { complete: true };
        if (i === MAX_CNAME_CHAIN) return { complete: false, error: 'MAX_CNAME_CHAIN' };
        previousReference = { type: 'CNAME', owner: current, value: result.target, targetOutcome: null };
        references.push(previousReference);
        if (visited.has(result.target)) {
            previousReference.targetOutcome = 'CNAME_LOOP';
            return { complete: true };
        }
        visited.add(result.target);
        current = result.target;
    }
    return { complete: true };
}

async function probeRegistrableDomain(domain, ctx) {
    const result = await walkFromRoot(domain, 'NS', ctx);
    const delegatedHere = result.lastReferral?.zone === domain;
    const dns = {
        status: 'UNKNOWN',
        zone: result.zone,
        nameservers: delegatedHere ? result.lastReferral.nsNames : (result.outcome === 'ANSWER' ? result.records : []),
        error: result.error || null
    };
    const interrupted = result.error === 'ABORTED' || result.error === 'QUERY_LIMIT_EXCEEDED';

    if (delegatedHere) {
        // 親から委任されているが、委任先が権威を持って応答しない状態は lame delegation。
        if (interrupted) dns.status = 'UNKNOWN';
        else if (result.outcome === 'ANSWER' || result.outcome === 'NODATA' || result.outcome === 'CNAME') dns.status = 'DELEGATED';
        else dns.status = 'LAME';
        if (result.outcome === 'NXDOMAIN') dns.error = 'NXDOMAIN';
    } else if (result.outcome === 'NXDOMAIN' && result.zone === '.' && result.referrals.length === 0) {
        // ルートゾーンが NXDOMAIN を返した場合は TLD が存在しないため、このドメイン名は登録できない (入力の誤りなど)。
        dns.status = 'TLD_NOT_FOUND';
    } else if (result.outcome === 'NXDOMAIN') {
        dns.status = 'NXDOMAIN';
    } else if (result.outcome === 'ANSWER' || result.outcome === 'CNAME') {
        dns.status = 'DELEGATED';
    } else if (result.outcome === 'NODATA') {
        dns.status = 'NOT_DELEGATED';
    }
    return dns;
}

const rdapResultCache = new Map();
let rdapBootstrapCache = null;
// 取得中の bootstrap。同時に届いた検査で IANA への取得が重複しないよう、取得結果を共有する。
let rdapBootstrapPending = null;

function setRdapCache(domain, value, ttlMs) {
    if (rdapResultCache.size >= RDAP_CACHE_MAX_ENTRIES) {
        rdapResultCache.delete(rdapResultCache.keys().next().value);
    }
    rdapResultCache.set(domain, { value, expiresAt: Date.now() + ttlMs });
}

function combineSignals(signals) {
    const controller = new AbortController();
    for (const signal of signals.filter(Boolean)) {
        if (signal.aborted) {
            controller.abort(signal.reason);
            break;
        }
        signal.addEventListener('abort', () => controller.abort(signal.reason), { once: true });
    }
    return controller.signal;
}

async function fetchJsonLimited(url, signal, fetchImpl, { timeoutMs = RDAP_TIMEOUT_MS, maxBytes = RDAP_MAX_BYTES } = {}) {
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const response = await fetchImpl(url, {
        headers: { accept: 'application/rdap+json, application/json' },
        // RDAP の問い合わせ先は IANA bootstrap の HTTPS URL に限定し、リダイレクト先へは接続しない。
        redirect: 'manual',
        signal: combineSignals([signal, timeoutSignal])
    });
    if (response.status !== 200) {
        await response.body?.cancel?.().catch(() => {});
        return { httpStatus: response.status };
    }
    const declaredLength = Number(response.headers?.get?.('content-length'));
    if (declaredLength > maxBytes) {
        await response.body?.cancel?.().catch(() => {});
        throw new Error('response too large');
    }
    let text = '';
    if (response.body?.getReader) {
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let size = 0;
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            size += value.byteLength;
            if (size > maxBytes) {
                await reader.cancel().catch(() => {});
                throw new Error('response too large');
            }
            text += decoder.decode(value, { stream: true });
        }
        text += decoder.decode();
    } else {
        text = await response.text();
        if (text.length > maxBytes) throw new Error('response too large');
    }
    return { httpStatus: 200, json: JSON.parse(text) };
}

async function getRdapBootstrap(signal, fetchImpl) {
    if (rdapBootstrapCache && rdapBootstrapCache.expiresAt > Date.now()) return rdapBootstrapCache.services;
    if (signal?.aborted) return null;
    if (!rdapBootstrapPending) {
        rdapBootstrapPending = fetchRdapBootstrap(fetchImpl).finally(() => {
            rdapBootstrapPending = null;
        });
    }
    // 共有する取得は個々の検査の中断では止めず、中断した検査だけ待つのをやめる。
    const aborted = signal ? new Promise(resolve => signal.addEventListener('abort', () => resolve(null), { once: true })) : null;
    const services = await (aborted ? Promise.race([rdapBootstrapPending, aborted]) : rdapBootstrapPending);
    return signal?.aborted ? null : services;
}

async function fetchRdapBootstrap(fetchImpl) {
    let services = null;
    try {
        const { httpStatus, json } = await fetchJsonLimited(RDAP_BOOTSTRAP_URL, null, fetchImpl);
        if (httpStatus === 200 && Array.isArray(json?.services)) {
            services = new Map();
            for (const [tlds, urls] of json.services) {
                const httpsUrl = Array.isArray(urls) ? urls.find(url => typeof url === 'string' && url.startsWith('https://')) : null;
                if (!httpsUrl || !Array.isArray(tlds)) continue;
                tlds.forEach(tld => services.set(String(tld).toLowerCase(), httpsUrl));
            }
        }
    } catch {
        services = null;
    }
    rdapBootstrapCache = {
        services,
        expiresAt: Date.now() + (services ? RDAP_BOOTSTRAP_TTL_MS : RDAP_BOOTSTRAP_FAILURE_TTL_MS)
    };
    return services;
}

function parseRdapDomain(json) {
    const statuses = Array.isArray(json?.status)
        ? json.status.filter(value => typeof value === 'string').map(value => value.toLowerCase()).slice(0, 20)
        : [];
    const expirationEvent = Array.isArray(json?.events)
        ? json.events.find(event => event?.eventAction === 'expiration' && typeof event.eventDate === 'string')
        : null;
    const expiration = expirationEvent && !Number.isNaN(Date.parse(expirationEvent.eventDate))
        ? new Date(expirationEvent.eventDate).toISOString()
        : null;
    return { statuses, expiration };
}

async function lookupRdap(domain, { signal, fetchImpl = globalThis.fetch } = {}) {
    const cached = rdapResultCache.get(domain);
    if (cached && cached.expiresAt > Date.now()) return cached.value;
    if (typeof fetchImpl !== 'function') return { status: 'UNSUPPORTED' };

    const services = await getRdapBootstrap(signal, fetchImpl);
    if (!services) return { status: 'ERROR', detail: 'BOOTSTRAP_UNAVAILABLE' };
    const tld = domain.split('.').pop();
    const baseUrl = services.get(tld);
    if (!baseUrl) {
        const value = { status: 'UNSUPPORTED' };
        setRdapCache(domain, value, RDAP_RESULT_TTL_MS);
        return value;
    }

    const url = new URL(`domain/${encodeURIComponent(domain)}`, baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`).href;
    let value;
    try {
        const { httpStatus, json } = await fetchJsonLimited(url, signal, fetchImpl);
        if (httpStatus === 404) value = { status: 'NOT_FOUND', url };
        else if (httpStatus === 200) value = { status: 'FOUND', url, ...parseRdapDomain(json) };
        else value = { status: 'ERROR', url, detail: `HTTP ${httpStatus}` };
    } catch (error) {
        value = { status: 'ERROR', url, detail: fetchErrorDetail(error, signal) };
    }
    if (!signal?.aborted) setRdapCache(domain, value, value.status === 'ERROR' ? RDAP_ERROR_TTL_MS : RDAP_RESULT_TTL_MS);
    return value;
}

const ctResultCache = new Map();

// Certificate Transparency ログの検索結果から、domain の下のホスト名を新しい証明書の順に取り出す。
function parseCtNames(entries, domain) {
    const latest = new Map();
    for (const entry of Array.isArray(entries) ? entries : []) {
        if (typeof entry?.name_value !== 'string') continue;
        const time = Date.parse(entry.entry_timestamp) || 0;
        for (const value of entry.name_value.split('\n')) {
            // ワイルドカード証明書は、その下にゾーンや名前があることを示す手がかりとして基底の名前を使う。
            const name = normalizeUserDomain(value.trim().replace(/^\*\./, ''));
            if (!name || !name.endsWith(`.${domain}`)) continue;
            if (!(latest.get(name) >= time)) latest.set(name, time);
        }
    }
    return [...latest]
        .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
        .slice(0, CT_MAX_NAMES)
        .map(([name]) => name);
}

function fetchErrorDetail(error, signal) {
    return signal?.aborted ? 'ABORTED' : (error?.name === 'TimeoutError' ? 'TIMEOUT' : 'FETCH_FAILED');
}

async function fetchCtJson(url, signal, fetchImpl) {
    return fetchJsonLimited(url, signal, fetchImpl, { timeoutMs: CT_TIMEOUT_MS, maxBytes: CT_MAX_BYTES });
}

async function searchCrtSh(domain, signal, fetchImpl) {
    const url = `${CT_CRTSH_URL}?q=${encodeURIComponent(`%.${domain}`)}&output=json&deduplicate=Y`;
    const { httpStatus, json } = await fetchCtJson(url, signal, fetchImpl);
    if (httpStatus !== 200) return { detail: `HTTP ${httpStatus}` };
    if (!Array.isArray(json)) return { detail: 'INVALID_RESPONSE' };
    return { entries: json };
}

// Cert Spotter は発行の古い順に最大でページ単位で返すため、ページ数の上限に達したら一部だけを取得したものとして扱う。
async function searchCertSpotter(domain, signal, fetchImpl, timeoutMs = CT_TIMEOUT_MS) {
    const entries = [];
    let after = null;
    const deadline = AbortSignal.timeout(timeoutMs);
    const sourceSignal = combineSignals([signal, deadline]);
    for (let page = 0; page < CT_CERTSPOTTER_MAX_PAGES; page++) {
        const url = `${CT_CERTSPOTTER_URL}?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`
            + (after === null ? '' : `&after=${encodeURIComponent(after)}`);
        let response;
        try {
            response = await fetchCtJson(url, sourceSignal, fetchImpl);
        } catch (error) {
            if (deadline.aborted && !signal?.aborted && entries.length > 0) return { entries, partial: true };
            throw error;
        }
        const { httpStatus, json } = response;
        if (httpStatus !== 200) return { detail: `HTTP ${httpStatus}` };
        if (!Array.isArray(json)) return { detail: 'INVALID_RESPONSE' };
        if (json.length === 0) return { entries };
        for (const issuance of json) {
            if (Array.isArray(issuance?.dns_names)) {
                entries.push({ name_value: issuance.dns_names.filter(name => typeof name === 'string').join('\n'), entry_timestamp: issuance.not_before });
            }
        }
        after = json.at(-1)?.id;
        if (typeof after !== 'string' && typeof after !== 'number') return { entries, partial: true };
    }
    return { entries, partial: true };
}

const CT_SOURCES = [
    { name: 'crt.sh', search: searchCrtSh },
    { name: 'certspotter', search: searchCertSpotter }
];

async function lookupCt(domain, { signal, fetchImpl = globalThis.fetch } = {}) {
    const cached = ctResultCache.get(domain);
    if (cached && cached.expiresAt > Date.now()) return cached.value;
    if (typeof fetchImpl !== 'function') return { status: 'ERROR', detail: 'UNSUPPORTED' };

    const failures = [];
    let value = null;
    for (const source of CT_SOURCES) {
        if (signal?.aborted) break;
        try {
            const result = await source.search(domain, signal, fetchImpl);
            if (result.entries) {
                value = { status: 'OK', source: source.name, names: parseCtNames(result.entries, domain), ...(result.partial ? { partial: true } : {}) };
                break;
            }
            failures.push(`${source.name} ${result.detail}`);
        } catch (error) {
            failures.push(`${source.name} ${fetchErrorDetail(error, signal)}`);
        }
    }
    if (!value) value = { status: 'ERROR', detail: signal?.aborted ? 'ABORTED' : failures.join(', ') };
    if (!signal?.aborted) {
        if (ctResultCache.size >= CT_CACHE_MAX_ENTRIES) ctResultCache.delete(ctResultCache.keys().next().value);
        ctResultCache.set(domain, { value, expiresAt: Date.now() + (value.status === 'OK' ? CT_RESULT_TTL_MS : CT_ERROR_TTL_MS) });
    }
    return value;
}

function evaluateDomain(dns, rdap, now = Date.now()) {
    let severity = 'ok';
    const reasons = [];
    const raise = (level, reason) => {
        reasons.push(reason);
        if (SEVERITY_ORDER.indexOf(level) > SEVERITY_ORDER.indexOf(severity)) severity = level;
    };

    if (dns.status === 'NXDOMAIN') {
        if (rdap.status === 'FOUND') raise('warning', 'NXDOMAIN_BUT_REGISTERED');
        else if (rdap.status === 'NOT_FOUND') raise('danger', 'NOT_REGISTERED');
        else raise('warning', 'NXDOMAIN');
    } else if (dns.status === 'TLD_NOT_FOUND') {
        raise('warning', 'TLD_NOT_FOUND');
    } else if (dns.status === 'NOT_DELEGATED') {
        raise('warning', 'NOT_DELEGATED');
    } else if (dns.status === 'LAME') {
        raise('warning', 'LAME');
    } else if (dns.status === 'UNKNOWN') {
        raise('caution', 'DNS_UNKNOWN');
    }

    if (rdap.status === 'FOUND') {
        const statuses = rdap.statuses || [];
        if (statuses.includes('pending delete')) raise('warning', 'RDAP_PENDING_DELETE');
        if (statuses.includes('redemption period')) raise('warning', 'RDAP_REDEMPTION_PERIOD');
        if (statuses.some(status => status === 'client hold' || status === 'server hold')) raise('warning', 'RDAP_HOLD');
        if (rdap.expiration) {
            const remainingMs = Date.parse(rdap.expiration) - now;
            if (remainingMs < 0) raise('warning', 'EXPIRED');
            else if (remainingMs < EXPIRY_WARNING_DAYS * 24 * 60 * 60 * 1000) raise('warning', 'EXPIRING_SOON');
        }
    } else if (rdap.status === 'NOT_FOUND' && dns.status === 'DELEGATED') {
        raise('caution', 'RDAP_NOT_FOUND_BUT_DELEGATED');
    }
    return { severity, reasons };
}

function findTakeoverService(hostname) {
    const name = normalizeDnsName(hostname);
    return TAKEOVER_NXDOMAIN_SERVICES.find(({ suffixes }) =>
        suffixes.some(suffix => name !== suffix && isSubdomainOrEqual(name, suffix)))?.service || null;
}

// CNAME の参照先の名前だけが存在しない (ドメインは存在する) 場合の、サブドメインテイクオーバーの可能性。
// 参照先のドメイン自体が存在しない場合は、登録単位のドメインの判定で扱うため、ここでは判定しない。
// 連鎖の途中の名前は別名にすぎないため、内部かどうかは入力したドメインの登録単位と比べる。
function evaluateCnameReference(reference, registrableDnsStatus, targetRegistrable) {
    if (reference.targetOutcome === 'CNAME_LOOP') return { severity: 'warning', reason: 'CNAME_LOOP' };
    if (reference.targetOutcome !== 'NXDOMAIN' || registrableDnsStatus === 'NXDOMAIN' || registrableDnsStatus === 'TLD_NOT_FOUND') return {};
    const service = findTakeoverService(reference.value);
    if (service) return { severity: 'warning', reason: 'TAKEOVER_SERVICE', service };
    if (reference.registrableDomain && reference.registrableDomain === targetRegistrable) {
        return { severity: 'caution', reason: 'DANGLING_CNAME_INTERNAL' };
    }
    return { severity: 'warning', reason: 'DANGLING_CNAME' };
}

async function runWithConcurrency(items, limit, worker) {
    const results = new Array(items.length);
    let next = 0;
    const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
        while (next < items.length) {
            const index = next++;
            results[index] = await worker(items[index], index);
        }
    });
    await Promise.all(runners);
    return results;
}

function findHttpFingerprint(hostname) {
    const name = normalizeDnsName(hostname);
    return TAKEOVER_HTTP_FINGERPRINTS.find(({ hostPattern, suffixes }) =>
        hostPattern ? hostPattern.test(name) : suffixes.some(suffix => isSubdomainOrEqual(name, suffix))) || null;
}

// CNAME の連鎖をたどり、本文で判別できるサービスを参照している CNAME レコードを探す。
function findFingerprintReference(owner, references) {
    const visited = new Set();
    let current = owner;
    while (!visited.has(current)) {
        visited.add(current);
        const reference = references.find(item => item.type === 'CNAME' && item.owner === current);
        if (!reference) return null;
        const fingerprint = findHttpFingerprint(reference.value);
        if (fingerprint) return { reference, fingerprint };
        current = reference.value;
    }
    return null;
}

async function checkHttpOwners(target, references, dependencies, signal) {
    const candidates = [...new Set(references
        .filter(reference => reference.type === 'CNAME' && isSubdomainOrEqual(reference.owner, target))
        .map(reference => reference.owner))];
    const selected = candidates.slice(0, MAX_HTTP_CHECK_NAMES);
    const probe = dependencies.probeHttpHostname || probeHttpHostname;
    const results = await runWithConcurrency(selected, HTTP_CHECK_CONCURRENCY, async name => {
        const match = findFingerprintReference(name, references);
        const result = await probe(name, dependencies, signal, match?.fingerprint || null);
        if (match && result.fingerprint?.matched) {
            const reference = references.find(item => item.type === 'CNAME' && item.owner === name);
            const statusCode = result[result.fingerprint.scheme]?.statusCode;
            const severity = statusCode >= 400 && statusCode < 600 ? 'warning' : 'caution';
            if (SEVERITY_ORDER.indexOf(severity) > SEVERITY_ORDER.indexOf(reference.severity || 'ok')) {
                Object.assign(reference, { severity, reason: 'TAKEOVER_FINGERPRINT', service: match.fingerprint.service });
            }
        }
        return result;
    });
    const failed = results
        .filter(result => result.http.status !== 'RESPONSE' || result.https.status !== 'RESPONSE')
        .map(({ name, http, https: httpsStatus }) => ({
            name,
            http: http.status === 'RESPONSE' ? null : http.error,
            https: httpsStatus.status === 'RESPONSE' ? null : httpsStatus.error
        }));
    return {
        candidates: candidates.length,
        checked: results.length - failed.length,
        skipped: candidates.length - selected.length,
        failed,
        results
    };
}

// 入力した名前の下のサブドメイン (指定された名前と CT ログの名前) の CNAME をたどり、参照を追加する。
async function enumerateSubdomains(target, zoneStart, ctx, references, dependencies) {
    const ct = { status: 'NOT_REQUESTED' };
    let ctNames = [];
    if (dependencies.useCt) {
        if (dependencies.ctEnabled === false) {
            ct.status = 'DISABLED';
        } else {
            setCheckPhase(ctx, 'CT_LOOKUP');
            const result = await (dependencies.lookupCt || lookupCt)(target, { signal: ctx.signal, fetchImpl: dependencies.fetch });
            ct.status = result.status === 'OK' ? 'OK' : 'ERROR';
            if (result.status === 'OK') {
                ctNames = result.names;
                ct.source = result.source || null;
                ct.count = ctNames.length;
                if (result.partial) ct.partial = true;
            } else {
                ct.detail = result.detail || null;
            }
        }
    }

    const sourcesByName = new Map();
    const addCandidateSource = (name, source) => {
        if (name === target) return;
        const sources = sourcesByName.get(name) || [];
        if (!sources.some(existing => existing.type === source.type && existing.provider === source.provider)) {
            sources.push(source);
        }
        sourcesByName.set(name, sources);
    };
    (dependencies.requestedSubdomains || []).forEach(name => addCandidateSource(name, { type: 'REQUESTED' }));
    ctNames.forEach(name => addCandidateSource(name, { type: 'CT_LOG', provider: ct.source || null }));
    const candidates = [...sourcesByName.keys()];
    const selected = candidates.slice(0, MAX_SUBDOMAINS);
    setCheckPhase(ctx, 'SUBDOMAIN_CHECKS');
    // 並行して調べても結果の順序が変わらないよう、名前ごとの参照を集めてから、候補の順に統合する。
    const found = await runWithConcurrency(selected, PROBE_CONCURRENCY, async name => {
        const local = [];
        const status = await followCnameChain(name, ctx, local, zoneStart);
        return { name, references: local, ...status };
    });
    const known = new Set(references.filter(reference => reference.type === 'CNAME').map(reference => `${reference.owner}|${reference.value}`));
    for (const reference of found.flatMap(item => item.references)) {
        const key = `${reference.owner}|${reference.value}`;
        if (known.has(key)) continue;
        known.add(key);
        references.push(reference);
    }
    const failed = found.filter(item => !item.complete).map(({ name, error }) => ({
        name, error, sources: sourcesByName.get(name)
    }));
    return {
        candidates: candidates.length,
        checked: found.length - failed.length,
        skipped: candidates.length - selected.length,
        failed,
        ct
    };
}

async function checkDomain(target, dependencies = {}) {
    if (!getRegistrableDomain(target)) throw new Error('INVALID_DOMAIN');
    const signal = dependencies.signal;
    if (dependencies.httpCheck === true) {
        if (dependencies.httpCheckEnabled !== true) throw new Error('HTTP_CHECK_DISABLED');
        if (!isHttpCheckAllowed(target, dependencies.httpCheckAllowedDomains || [])) {
            throw new Error('HTTP_CHECK_NOT_ALLOWED');
        }
    }
    const enumerate = (dependencies.requestedSubdomains?.length > 0) || dependencies.useCt === true;
    const ctx = createCheckContext(dependencies, signal, enumerate ? MAX_QUERIES_WITH_SUBDOMAINS : MAX_QUERIES_PER_CHECK);
    const rdapEnabled = dependencies.rdapEnabled !== false;
    const lookup = dependencies.lookupRdap || lookupRdap;
    const now = dependencies.now ? dependencies.now() : Date.now();

    const { zone, references, targetRegistrable, zoneStart, mail, cnameChecks } = await collectReferences(target, ctx);
    if (enumerate) setCheckPhase(ctx, 'SUBDOMAIN_CHECKS');
    const subdomains = enumerate ? await enumerateSubdomains(target, zoneStart, ctx, references, dependencies) : null;
    setCheckPhase(ctx, 'DELEGATIONS');
    const { delegations, skipped: skippedDelegations } = await checkDelegations(ctx, zone.apex, targetRegistrable, references);
    references.forEach(reference => {
        reference.registrableDomain = getRegistrableDomain(reference.value);
    });

    const registrableDomains = [...new Set(references.map(reference => reference.registrableDomain).filter(Boolean))];
    const maxDomains = enumerate ? MAX_REGISTRABLE_DOMAINS_WITH_SUBDOMAINS : MAX_REGISTRABLE_DOMAINS;
    const checkedDomains = registrableDomains.slice(0, maxDomains);
    const skippedDomains = registrableDomains.slice(maxDomains);

    setCheckPhase(ctx, 'DOMAIN_PROBES');
    const domains = await runWithConcurrency(checkedDomains, PROBE_CONCURRENCY, async domain => {
        const dns = await probeRegistrableDomain(domain, ctx);
        // 存在しない TLD はレジストリがないため、RDAP には問い合わせない。
        const rdap = dns.status === 'TLD_NOT_FOUND' ? { status: 'UNSUPPORTED' } : rdapEnabled && !signal?.aborted
            ? await lookup(domain, { signal, fetchImpl: dependencies.fetch })
            : { status: rdapEnabled ? 'ERROR' : 'DISABLED', ...(rdapEnabled ? { detail: 'ABORTED' } : {}) };
        const { severity, reasons } = evaluateDomain(dns, rdap, now);
        const registrationStatus = dns.status === 'TLD_NOT_FOUND' ? 'NOT_APPLICABLE'
            : rdap.status === 'FOUND' ? 'REGISTERED'
            : rdap.status === 'NOT_FOUND' ? 'NOT_REGISTERED'
            : 'UNKNOWN';
        return {
            domain,
            isTarget: domain === targetRegistrable,
            referenceTypes: [...new Set(references.filter(reference => reference.registrableDomain === domain).map(reference => reference.type))],
            severity,
            registrationStatus,
            reasons,
            dns,
            rdap
        };
    });

    const dnsStatusByDomain = new Map(domains.map(domain => [domain.domain, domain.dns.status]));
    references.filter(reference => reference.type === 'CNAME').forEach(reference => {
        Object.assign(reference, evaluateCnameReference(reference, dnsStatusByDomain.get(reference.registrableDomain), targetRegistrable));
    });

    if (dependencies.httpCheck === true) setCheckPhase(ctx, 'HTTP_CHECKS');
    const httpChecks = dependencies.httpCheck === true ? await checkHttpOwners(target, references, dependencies, signal) : null;
    const severityRank = item => SEVERITY_ORDER.indexOf(item.severity || 'ok');
    domains.sort((a, b) => severityRank(b) - severityRank(a));
    const overall = [...domains, ...references, zone, ...delegations].reduce((worst, item) =>
        severityRank(item) > SEVERITY_ORDER.indexOf(worst) ? item.severity : worst, 'ok');

    return {
        success: true,
        target,
        targetRegistrable,
        zone,
        mail,
        cnameChecks,
        delegations,
        skippedDelegations,
        references,
        domains,
        skippedDomains,
        subdomains,
        httpChecks,
        severity: overall,
        rdapEnabled,
        registrationIncomplete: skippedDomains.length > 0 || domains.some(domain => domain.registrationStatus === 'UNKNOWN'),
        incomplete: signal?.aborted === true || ctx.queryBudget.exhausted === true || skippedDomains.length > 0
            || zone.targetOutcome === 'ERROR'
            || domains.some(domain => domain.rdap.status === 'ERROR')
            || mail.failed.length > 0 || mail.spfLookupLimitReached || cnameChecks.failed.length > 0
            || skippedDelegations > 0 || zone.skippedNameservers > 0 || delegations.some(item => item.skippedNameservers > 0)
            || zone.nameserverChecks.some(server => server.status === 'UNKNOWN')
            || delegations.some(item => item.nameserverChecks.some(server => server.status === 'UNKNOWN'))
            || subdomains?.skipped > 0 || subdomains?.failed.length > 0
            || subdomains?.ct.status === 'ERROR' || subdomains?.ct.partial === true
            || httpChecks?.skipped > 0 || httpChecks?.failed.length > 0
            || httpChecks?.results.some(result => result.fingerprint?.matched === null) === true,
        queryLimitExceeded: ctx.queryBudget.exhausted === true,
        aborted: signal?.aborted === true,
        ...(signal?.aborted ? {
            abortedAt: signal.reason?.type === 'CHECK_TIMEOUT' ? signal.reason.phase : ctx.checkProgress.phase
        } : {}),
        checkedAt: new Date(now).toISOString()
    };
}

const activeChecksByClient = new Map();
const recentRequestsByClient = new Map();
let activeCheckCount = 0;

function pruneRateLimitEntries(now) {
    for (const [client, timestamps] of recentRequestsByClient) {
        const recent = timestamps.filter(timestamp => now - timestamp < RATE_LIMIT_WINDOW_MS);
        if (recent.length > 0) recentRequestsByClient.set(client, recent);
        else recentRequestsByClient.delete(client);
    }
}
setInterval(() => pruneRateLimitEntries(Date.now()), RATE_LIMIT_WINDOW_MS).unref();

function acquireCheckSlot(req, res) {
    const client = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const recent = (recentRequestsByClient.get(client) || []).filter(timestamp => now - timestamp < RATE_LIMIT_WINDOW_MS);

    if (recent.length >= RATE_LIMIT_MAX_REQUESTS_PER_CLIENT) {
        res.set('Retry-After', String(Math.ceil((RATE_LIMIT_WINDOW_MS - (now - recent[0])) / 1000)));
        res.status(429).json({ success: false, error: 'RATE_LIMITED' });
        return null;
    }
    if (activeCheckCount >= MAX_CONCURRENT_CHECKS || (activeChecksByClient.get(client) || 0) >= MAX_CONCURRENT_CHECKS_PER_CLIENT) {
        res.set('Retry-After', '10');
        res.status(503).json({ success: false, error: 'BUSY' });
        return null;
    }

    recent.push(now);
    recentRequestsByClient.set(client, recent);
    activeCheckCount++;
    activeChecksByClient.set(client, (activeChecksByClient.get(client) || 0) + 1);

    let released = false;
    return () => {
        if (released) return;
        released = true;
        activeCheckCount--;
        const remaining = (activeChecksByClient.get(client) || 1) - 1;
        if (remaining > 0) activeChecksByClient.set(client, remaining);
        else activeChecksByClient.delete(client);
    };
}

// リクエストの subdomains は、入力したドメイン名の下のホスト名の配列。不正な値があれば null を返す。
function parseRequestedSubdomains(value, domain) {
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.length > MAX_REQUESTED_SUBDOMAINS) return null;
    const names = [];
    for (const item of value) {
        const name = typeof item === 'string' ? normalizeUserDomain(item) : '';
        if (!name || !name.endsWith(`.${domain}`)) return null;
        names.push(name);
    }
    return [...new Set(names)];
}

async function handleCheck(req, res, dependencies) {
    const domain = typeof req.body?.domain === 'string' ? normalizeUserDomain(req.body.domain) : '';
    if (!domain || !getRegistrableDomain(domain)) return res.status(400).json({ success: false, error: 'INVALID_DOMAIN' });
    const requestedSubdomains = parseRequestedSubdomains(req.body.subdomains, domain);
    if (!requestedSubdomains || (req.body.ct !== undefined && typeof req.body.ct !== 'boolean')) {
        return res.status(400).json({ success: false, error: 'INVALID_SUBDOMAINS' });
    }
    if (req.body.http !== undefined && typeof req.body.http !== 'boolean') {
        return res.status(400).json({ success: false, error: 'INVALID_HTTP_CHECK' });
    }
    if (dependencies.subdomainCheckEnabled !== true && (req.body.ct === true || requestedSubdomains.length > 0)) {
        return res.status(403).json({ success: false, error: 'SUBDOMAIN_CHECK_DISABLED' });
    }
    if (req.body.http === true && dependencies.httpCheckEnabled !== true) {
        return res.status(403).json({ success: false, error: 'HTTP_CHECK_DISABLED' });
    }
    if (req.body.http === true && !isHttpCheckAllowed(domain, dependencies.httpCheckAllowedDomains)) {
        return res.status(403).json({ success: false, error: 'HTTP_CHECK_NOT_ALLOWED' });
    }

    const release = acquireCheckSlot(req, res);
    if (!release) return;

    const abortController = new AbortController();
    const abortOnClose = () => {
        if (!res.writableEnded) abortController.abort({ type: 'CLIENT_DISCONNECTED' });
    };
    res.once('close', abortOnClose);
    const checkProgress = { phase: 'ZONE_LOOKUP' };
    const timer = setTimeout(() => abortController.abort({
        type: 'CHECK_TIMEOUT',
        phase: checkProgress.phase
    }), dependencies.checkTimeoutMs ?? CHECK_TIMEOUT_MS);

    try {
        const result = await checkDomain(domain, {
            ...dependencies,
            requestedSubdomains,
            useCt: req.body.ct === true,
            httpCheck: req.body.http === true,
            checkProgress,
            signal: abortController.signal
        });
        if (!res.destroyed) res.json(result);
    } catch (error) {
        console.error(`[check] ${domain}:`, error);
        if (!res.destroyed && !res.headersSent) res.status(500).json({ success: false, error: 'INTERNAL_ERROR' });
    } finally {
        clearTimeout(timer);
        res.off('close', abortOnClose);
        release();
    }
}

function createApp(dependencies = {}) {
    const httpCheckAllowedDomains = normalizeHttpCheckAllowedDomains(dependencies.httpCheckAllowedDomains || []);
    const httpCheckEnabled = dependencies.httpCheckEnabled === true;
    if (httpCheckEnabled && httpCheckAllowedDomains.length === 0) {
        throw new Error('HTTP_CHECK_ENABLED requires HTTP_CHECK_ALLOWED_DOMAINS');
    }
    const appDependencies = { ...dependencies, httpCheckEnabled, httpCheckAllowedDomains };
    const app = express();
    app.disable('x-powered-by');
    // nginx 等のローカルリバースプロキシ経由の X-Forwarded-For のみ信頼する。
    app.set('trust proxy', 'loopback');
    app.use((req, res, next) => {
        res.set({
            'Content-Security-Policy': CONTENT_SECURITY_POLICY,
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'no-referrer',
            'Cross-Origin-Opener-Policy': 'same-origin',
            'Cross-Origin-Resource-Policy': 'same-origin'
        });
        next();
    });
    app.use(express.json({ limit: '32kb' }));
    app.get(['/', '/en', '/en/'], (req, res) => {
        const enabled = appDependencies.subdomainCheckEnabled === true;
        const httpEnabled = appDependencies.httpCheckEnabled;
        const language = req.path.startsWith('/en') ? 'en' : 'ja';
        let html = indexHtml.replace('<html lang="ja">', `<html lang="${language}" data-subdomain-check-enabled="${enabled}" data-http-check-enabled="${httpEnabled}">`)
            .replace('id="include-subdomains-control" hidden', `id="include-subdomains-control"${enabled ? '' : ' hidden'}`)
            .replace('id="subdomain-check-disabled-note"', `id="subdomain-check-disabled-note"${enabled ? ' hidden' : ''}`)
            .replace('id="include-http-check-control" hidden', `id="include-http-check-control"${httpEnabled ? '' : ' hidden'}`)
            .replace('id="http-check-disabled-note"', `id="http-check-disabled-note"${httpEnabled ? ' hidden' : ''}`);
        if (language === 'en') {
            html = html.replace('<title>DNS参照先の失効・放置チェッカー</title>', '<title>DNS Reference Expiration and Abandonment Checker</title>');
        }
        res.type('html').send(html);
    });
    app.post('/api/check', (req, res) => handleCheck(req, res, appDependencies));

    // 不正な JSON 等でスタックトレースを含む既定のエラーページを返さない。
    app.use((error, req, res, next) => {
        if (res.headersSent) return next(error);
        const status = Number.isInteger(error?.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
        if (status === 500) console.error('[http]', error);
        res.status(status).json({ success: false, error: status === 500 ? 'INTERNAL_ERROR' : 'BAD_REQUEST' });
    });
    return app;
}

function startServer() {
    const host = process.env.HOST || '127.0.0.1';
    const port = Number(process.env.PORT) || 3004;
    const rdapEnabled = process.env.RDAP_DISABLED !== '1';
    const ctEnabled = process.env.CT_DISABLED !== '1';
    const subdomainCheckEnabled = process.env.SUBDOMAIN_CHECK_ENABLED === '1';
    const httpCheckEnabled = process.env.HTTP_CHECK_ENABLED === '1';
    const httpCheckAllowedDomains = process.env.HTTP_CHECK_ALLOWED_DOMAINS || '';
    const app = createApp({ rdapEnabled, ctEnabled, subdomainCheckEnabled, httpCheckEnabled, httpCheckAllowedDomains });
    const server = app.listen(port, host, () => console.log(`Server running on http://${host}:${port}`));
    server.timeout = 120000;
    return server;
}

export {
    checkDomain,
    collectReferences,
    createApp,
    evaluateCnameReference,
    evaluateZone,
    evaluateDomain,
    findHttpFingerprint,
    findTakeoverService,
    getRegistrableDomain,
    lookupCt,
    lookupRdap,
    parseCtNames,
    probeHttpHostname,
    requestHttpStatus,
    searchCertSpotter,
    normalizeUserDomain,
    parseRdapDomain,
    probeRegistrableDomain,
    startServer,
    walkFromRoot
};
