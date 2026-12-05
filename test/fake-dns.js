// 権威サーバーの応答をまねる、テスト用の偽 DNS。
// zones の各要素は 1 台のサーバー (ip) が 1 つのゾーンを提供する。
//   records: 権威を持つレコード, delegations: { 子ゾーン: [{ ns, ip? }] }, rcode: 固定の応答コード (lame の再現)
function isSubdomainOrEqual(name, zone) {
    return zone === '.' || name === zone || name.endsWith(`.${zone}`);
}

export const ROOT_IP = '198.41.0.4';

export function createFakeDns(zones, nameserverAddresses = {}) {
    const byIp = new Map(zones.map(zone => [zone.ip, zone]));
    const queries = [];

    function answer(zone, name, type) {
        if (zone.rcode) return { rcode: zone.rcode, flags: 0, answers: [], authorities: [], additionals: [] };
        const delegations = Object.entries(zone.delegations || {})
            .filter(([child]) => isSubdomainOrEqual(name, child))
            .sort(([a], [b]) => b.length - a.length);
        if (delegations.length > 0) {
            const [child, servers] = delegations[0];
            return {
                rcode: 'NOERROR',
                flags: 0,
                answers: [],
                authorities: servers.map(server => ({ type: 'NS', name: child, data: server.ns, ttl: 3600 })),
                additionals: servers.filter(server => server.ip).map(server => ({ type: 'A', name: server.ns, data: server.ip, ttl: 3600 }))
            };
        }
        const records = zone.records || [];
        const matched = records.filter(record => record.name === name && record.type === type);
        if (matched.length > 0) return { rcode: 'NOERROR', flags: 0x400, answers: matched, authorities: [], additionals: [] };
        const cname = records.find(record => record.name === name && record.type === 'CNAME');
        const soa = [{ type: 'SOA', name: zone.name, data: {}, ttl: 300 }];
        if (cname) {
            // CNAME の参照先が同じゾーン内で存在しない場合、実際の権威サーバーは CNAME を含めて NXDOMAIN を返す。
            const target = cname.data;
            const targetMissing = isSubdomainOrEqual(target, zone.name)
                && !Object.keys(zone.delegations || {}).some(child => isSubdomainOrEqual(target, child))
                && !records.some(record => isSubdomainOrEqual(record.name, target));
            return { rcode: targetMissing ? 'NXDOMAIN' : 'NOERROR', flags: 0x400, answers: [cname], authorities: targetMissing ? soa : [], additionals: [] };
        }
        if (name === zone.name || records.some(record => isSubdomainOrEqual(record.name, name))) {
            return { rcode: 'NOERROR', flags: 0x400, answers: [], authorities: soa, additionals: [] };
        }
        return { rcode: 'NXDOMAIN', flags: 0x400, answers: [], authorities: soa, additionals: [] };
    }

    return {
        queries,
        dependencies: {
            rootServers: [ROOT_IP],
            rdapEnabled: false,
            queryDirectlyUDP: async (name, serverIp, cache, type) => {
                const normalized = name.toLowerCase().replace(/\.$/, '');
                queries.push(`${serverIp}|${normalized}|${type}`);
                const zone = byIp.get(serverIp);
                if (!zone) return { error: 'TIMEOUT', name, serverIp, qType: type };
                return answer(zone, normalized, type);
            },
            resolveServerIPs: async (nsName) => nameserverAddresses[nsName] || null
        }
    };
}

// root → com / net → 各ドメイン、という基本の構成。overrides で各ゾーンを差し替える。
export function buildWorld({ comDelegations = {}, netDelegations = {}, extraZones = [], nameserverAddresses = {} } = {}) {
    const zones = [
        {
            name: '.', ip: ROOT_IP,
            delegations: {
                com: [{ ns: 'a.gtld-servers.net', ip: '192.5.6.30' }],
                net: [{ ns: 'b.gtld-servers.net', ip: '192.33.14.30' }]
            }
        },
        { name: 'com', ip: '192.5.6.30', delegations: comDelegations },
        { name: 'net', ip: '192.33.14.30', delegations: netDelegations },
        ...extraZones
    ];
    return createFakeDns(zones, nameserverAddresses);
}
