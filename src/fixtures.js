const HCM = 'envoy.filters.network.http_connection_manager';
const TCP_PROXY = 'envoy.filters.network.tcp_proxy';
const PROXY_PROTOCOL = 'envoy.filters.listener.proxy_protocol';
const TLS_INSPECTOR = 'envoy.filters.listener.tls_inspector';
const ORIGINAL_DST = 'envoy.filters.listener.original_dst';

export function buildCorrectListener() {
  return {
    name: 'ingress_8443',
    listenerFilters: [
      { name: 'pp', type: PROXY_PROTOCOL },
      { name: 'ti', type: TLS_INSPECTOR },
      { name: 'od', type: ORIGINAL_DST }
    ],
    filterChains: [
      {
        name: 'https_hcm',
        match: {
          transportProtocol: 'tls',
          serverNames: ['*.example.com'],
          applicationProtocols: ['h2', 'http/1.1']
        },
        filters: [{ name: 'hcm', type: HCM }]
      },
      {
        name: 'tcp_mesh',
        match: {
          transportProtocol: 'raw_buffer',
          sourcePrefixes: ['10.0.0.0/8'],
          destinationPorts: [8443]
        },
        filters: [{ name: 'tcp', type: TCP_PROXY }]
      },
      {
        name: 'fallback_catch_all',
        match: {},
        filters: [{ name: 'fallback_tcp', type: TCP_PROXY }]
      }
    ]
  };
}

export function buildBrokenOrderListener() {
  const listener = buildCorrectListener();
  return {
    ...listener,
    name: 'ingress_8443_broken_order',
    listenerFilters: [
      { name: 'ti', type: TLS_INSPECTOR },
      { name: 'pp', type: PROXY_PROTOCOL },
      { name: 'od', type: ORIGINAL_DST }
    ]
  };
}

export function buildConnections() {
  return [
    {
      id: 'conn-https-ok',
      intendedProtocol: 'http',
      sourceIp: '203.0.113.9',
      sourcePort: 51000,
      destinationIp: '10.0.0.1',
      destinationPort: 8443,
      metadata: { region: 'cn', request_id: 'abc' },
      extraMetadata: [
        { key: 'region', value: 'us', source: PROXY_PROTOCOL },
        { key: 'request_id', value: 'zzz', source: TLS_INSPECTOR }
      ],
      events: [
        {
          type: 'proxy_protocol',
          ok: true,
          version: 'v2',
          sourceIp: '198.51.100.7',
          sourcePort: 41002,
          destinationIp: '10.0.0.1',
          destinationPort: 8443
        },
        {
          type: 'tls',
          ok: true,
          detected: true,
          serverName: 'api.example.com',
          alpn: 'h2'
        },
        {
          type: 'original_destination',
          ok: true,
          destinationIp: '10.0.0.1',
          destinationPort: 8443
        }
      ]
    },
    {
      id: 'conn-proxy-bad-header',
      intendedProtocol: 'tcp',
      sourceIp: '203.0.113.10',
      destinationIp: '10.0.0.1',
      destinationPort: 8443,
      events: [
        { type: 'proxy_protocol', ok: false, reason: 'bad_v2_header' },
        { type: 'proxy_protocol', ok: false, reason: 'bad_v2_header' }
      ]
    },
    {
      id: 'conn-broken-order-http-as-tcp',
      intendedProtocol: 'http',
      sourceIp: '203.0.113.20',
      destinationIp: '10.0.0.1',
      destinationPort: 8443,
      events: [
        {
          type: 'proxy_protocol',
          ok: true,
          version: 'v2',
          sourceIp: '198.51.100.9',
          sourcePort: 41005,
          destinationIp: '10.0.0.1',
          destinationPort: 8443
        },
        {
          type: 'tls',
          ok: true,
          detected: true,
          serverName: 'web.example.com',
          alpn: 'http/1.1'
        },
        {
          type: 'original_destination',
          ok: true,
          destinationIp: '10.0.0.1',
          destinationPort: 8443
        }
      ]
    },
    {
      id: 'conn-tls-handshake-failure',
      intendedProtocol: 'tcp',
      sourceIp: '10.0.0.5',
      destinationIp: '10.0.0.1',
      destinationPort: 8443,
      events: [
        {
          type: 'proxy_protocol',
          ok: true,
          version: 'v2',
          sourceIp: '10.0.0.5',
          sourcePort: 52000,
          destinationIp: '10.0.0.1',
          destinationPort: 8443
        },
        { type: 'tls', ok: false, detected: true, reason: 'certificate_unknown' },
        {
          type: 'original_destination',
          ok: true,
          destinationIp: '10.0.0.1',
          destinationPort: 8443
        }
      ]
    },
    {
      id: 'conn-original-dst-failure',
      intendedProtocol: 'tcp',
      sourceIp: '10.0.0.8',
      destinationIp: '10.0.0.1',
      destinationPort: 8443,
      events: [
        {
          type: 'proxy_protocol',
          ok: true,
          version: 'v2',
          sourceIp: '10.0.0.8',
          sourcePort: 52010,
          destinationIp: '10.0.0.1',
          destinationPort: 8443
        },
        { type: 'original_destination', ok: false, reason: 'socket_option_missing' }
      ]
    },
    {
      id: 'conn-network-filter-failure',
      intendedProtocol: 'http',
      sourceIp: '203.0.113.40',
      destinationIp: '10.0.0.1',
      destinationPort: 8443,
      metadata: { request_id: 'req-fail-1' },
      events: [
        {
          type: 'proxy_protocol',
          ok: true,
          version: 'v2',
          sourceIp: '198.51.100.40',
          sourcePort: 41099,
          destinationIp: '10.0.0.1',
          destinationPort: 8443
        },
        {
          type: 'tls',
          ok: true,
          detected: true,
          serverName: 'api.example.com',
          alpn: 'h2'
        },
        {
          type: 'filter_failure',
          filter: HCM,
          filterName: 'hcm',
          reason: 'route_config_missing'
        }
      ]
    },
    {
      id: 'conn-no-fallback-match',
      intendedProtocol: 'tcp',
      sourceIp: '172.16.0.9',
      destinationIp: '10.0.0.1',
      destinationPort: 9999,
      events: [
        {
          type: 'proxy_protocol',
          ok: true,
          version: 'v2',
          sourceIp: '172.16.0.9',
          sourcePort: 33000,
          destinationIp: '10.0.0.1',
          destinationPort: 9999
        }
      ]
    }
  ];
}

export function buildListenerWithoutFallback() {
  const listener = buildCorrectListener();
  return {
    ...listener,
    name: 'ingress_8443_no_fallback',
    filterChains: listener.filterChains.filter((chain) => chain.name !== 'fallback_catch_all')
  };
}

export function buildListenerMissingFilters() {
  const listener = buildCorrectListener();
  return {
    ...listener,
    name: 'ingress_8443_missing_filters',
    filterChains: [
      ...listener.filterChains,
      { name: 'broken_empty_chain', match: { destinationPorts: 7777 }, filters: [] },
      {
        name: 'broken_unknown_filter',
        match: { destinationPorts: 7778 },
        filters: [{ name: 'x', type: 'envoy.filters.network.mystery' }]
      }
    ]
  };
}
