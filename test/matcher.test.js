import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateConnection } from '../src/engine.js';
import { buildCorrectListener } from '../src/fixtures.js';
import { matchCidrV4 } from '../src/cidr.js';
import { chainMatches, isFallbackChain } from '../src/matcher.js';

const HCM = 'envoy.filters.network.http_connection_manager';
const TCP_PROXY = 'envoy.filters.network.tcp_proxy';

test('CIDR 前缀匹配按掩码比较', () => {
  assert.equal(matchCidrV4('10.1.2.3', '10.0.0.0/8'), true);
  assert.equal(matchCidrV4('192.168.1.5', '192.168.1.0/24'), true);
  assert.equal(matchCidrV4('172.16.0.9', '10.0.0.0/8'), false);
  assert.equal(matchCidrV4('10.0.0.1', '10.0.0.1/32'), true);
  assert.equal(matchCidrV4('8.8.8.8', '0.0.0.0/0'), true);
});

test('isFallbackChain 只把无条件 chain 视为 fallback', () => {
  assert.equal(isFallbackChain({ name: 'fb', match: {} }), true);
  assert.equal(
    isFallbackChain({ name: 'tls', match: { transportProtocol: 'tls' } }),
    false
  );
});

test('transport protocol 不一致时 chain 不匹配', () => {
  const chain = {
    name: 'tls-only',
    match: { transportProtocol: 'tls' },
    filters: [{ type: HCM }]
  };
  assert.equal(
    chainMatches(chain, {
      transportProtocol: 'raw_buffer',
      destinationPort: 8443
    }),
    false
  );
  assert.equal(
    chainMatches(chain, {
      transportProtocol: 'tls',
      destinationPort: 8443
    }),
    true
  );
});

test('chain 按配置顺序首个命中优先于 fallback', () => {
  const listener = {
    name: 'ordered',
    listenerFilters: [],
    filterChains: [
      {
        name: 'explicit',
        match: { destinationPorts: [8443] },
        filters: [{ name: 'tcp1', type: TCP_PROXY }]
      },
      {
        name: 'fallback',
        match: {},
        filters: [{ name: 'tcp2', type: TCP_PROXY }]
      }
    ]
  };

  const result = evaluateConnection(listener, {
    id: 'c1',
    sourceIp: '203.0.113.1',
    destinationIp: '10.0.0.1',
    destinationPort: 8443,
    events: []
  });

  assert.equal(result.matchedChain.name, 'explicit');
  assert.equal(result.matchedChain.via, 'first_match');
});

test('多个 fallback chain 触发 MULTIPLE_FALLBACK_CHAINS 静态错误', () => {
  const listener = {
    name: 'double-fb',
    listenerFilters: [],
    filterChains: [
      { name: 'fb1', match: {}, filters: [{ type: TCP_PROXY }] },
      { name: 'fb2', match: {}, filters: [{ type: TCP_PROXY }] }
    ]
  };

  const result = evaluateConnection(listener, {
    id: 'c2',
    destinationPort: 1000,
    events: []
  });
  assert.ok(
    result.validationErrors.some(
      (error) => error.code === 'MULTIPLE_FALLBACK_CHAINS'
    )
  );
});

test('原始目标不可用后仍可用连接自身端口完成匹配', () => {
  const result = evaluateConnection(buildCorrectListener(), {
    id: 'od-fail',
    sourceIp: '10.2.3.4',
    destinationIp: '10.0.0.1',
    destinationPort: 8443,
    events: [
      {
        type: 'proxy_protocol',
        ok: true,
        version: 'v2',
        sourceIp: '10.2.3.4',
        sourcePort: 40000,
        destinationIp: '10.0.0.1',
        destinationPort: 8443
      },
      { type: 'original_destination', ok: false, reason: 'unsupported' }
    ]
  });

  assert.equal(result.matchedChain.name, 'tcp_mesh');
  assert.equal(result.protocol, 'tcp');
  assert.equal(result.recoveryOrder[0].fallback, 'listener_destination');
});
