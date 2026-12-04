import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateConnection } from '../src/engine.js';
import { buildCorrectListener, buildConnections } from '../src/fixtures.js';
import { ERRORS } from '../src/errors.js';

const listener = buildCorrectListener();
const connections = Object.fromEntries(
  buildConnections().map((connection) => [connection.id, connection])
);

test('合法 PROXY v2 头会重写连接五元组并继续 TLS 解析', () => {
  const result = evaluateConnection(listener, connections['conn-https-ok']);

  assert.equal(result.shortCircuit, null);
  assert.equal(result.state.sourceIp, '198.51.100.7');
  assert.equal(result.state.proxyProtocol.version, 'v2');
  assert.equal(result.state.transportProtocol, 'tls');
  assert.equal(result.matchedChain.name, 'https_hcm');
  assert.equal(result.matchedChain.via, 'first_match');
  assert.equal(result.protocol, 'http');
  assert.equal(result.wrongProtocol, false);
});

test('PROXY protocol 头部损坏时在 listener filter 阶段短路，不进入 chain 匹配', () => {
  const result = evaluateConnection(listener, connections['conn-proxy-bad-header']);

  assert.ok(result.shortCircuit);
  assert.equal(result.shortCircuit.phase, 'listener_filter');
  assert.equal(result.shortCircuit.at, 'envoy.filters.listener.proxy_protocol');
  assert.equal(result.shortCircuit.error.code, ERRORS.PROXY_PROTOCOL_FAILED);
  assert.equal(result.matchedChain.name, null);
  assert.equal(result.protocol, 'none');
});

test('重复的 proxy_protocol 事件只消费第一次并记录 DUPLICATE_EVENT', () => {
  const result = evaluateConnection(listener, connections['conn-proxy-bad-header']);

  assert.equal(result.duplicateEvents.length, 1);
  assert.equal(result.duplicateEvents[0].code, ERRORS.DUPLICATE_EVENT);
  assert.equal(result.duplicateEvents[0].type, 'proxy_protocol');
});

test('配置了 proxy_protocol 但缺少事件时短路为 PROXY_PROTOCOL_FAILED', () => {
  const result = evaluateConnection(listener, {
    id: 'conn-missing-event',
    sourceIp: '203.0.113.1',
    destinationIp: '10.0.0.1',
    destinationPort: 8443,
    events: []
  });

  assert.equal(result.shortCircuit?.error.code, ERRORS.PROXY_PROTOCOL_FAILED);
  assert.equal(result.shortCircuit.error.reason, 'missing_event');
  assert.deepEqual(result.shortCircuit.path, [
    'envoy.filters.listener.proxy_protocol'
  ]);
});
