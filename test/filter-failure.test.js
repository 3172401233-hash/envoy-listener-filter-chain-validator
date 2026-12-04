import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateConnection, evaluateAll } from '../src/engine.js';
import { validateListener } from '../src/validator.js';
import {
  buildCorrectListener,
  buildConnections,
  buildListenerWithoutFallback,
  buildListenerMissingFilters
} from '../src/fixtures.js';
import { ERRORS } from '../src/errors.js';

const listener = buildCorrectListener();
const connections = Object.fromEntries(
  buildConnections().map((connection) => [connection.id, connection])
);

test('original_dst 失败时回退 listener 目标并记录恢复顺序', () => {
  const result = evaluateConnection(
    listener,
    connections['conn-original-dst-failure']
  );

  assert.equal(result.shortCircuit, null);
  const recovery = result.recoveryOrder.find(
    (item) => item.step === 'envoy.filters.listener.original_dst'
  );
  assert.ok(recovery);
  assert.equal(recovery.fallback, 'listener_destination');
  assert.equal(result.state.destinationPort, 8443);
  assert.equal(result.matchedChain.name, 'tcp_mesh');
});

test('网络 filter 失败会短路 filter chain，路径包含前置 listener filter', () => {
  const result = evaluateConnection(
    listener,
    connections['conn-network-filter-failure']
  );

  assert.ok(result.shortCircuit);
  assert.equal(result.shortCircuit.phase, 'network_filter');
  assert.equal(result.shortCircuit.at, 'hcm');
  assert.equal(result.shortCircuit.error.code, ERRORS.FILTER_CHAIN_ABORTED);
  assert.deepEqual(result.shortCircuit.path, [
    'envoy.filters.listener.proxy_protocol',
    'envoy.filters.listener.tls_inspector',
    'envoy.filters.listener.original_dst',
    'https_hcm',
    'hcm'
  ]);
  assert.equal(result.protocol, 'none');
});

test('没有 chain 命中且没有 fallback 时返回 NO_FILTER_CHAIN_MATCH', () => {
  const result = evaluateConnection(
    buildListenerWithoutFallback(),
    connections['conn-no-fallback-match']
  );

  assert.equal(result.shortCircuit?.phase, 'chain_selection');
  assert.equal(result.shortCircuit.error.code, ERRORS.NO_FILTER_CHAIN_MATCH);
  assert.equal(result.matchedChain.name, null);
});

test('存在 fallback chain 时未命中条件的连接进入 fallback', () => {
  const result = evaluateConnection(
    listener,
    connections['conn-no-fallback-match']
  );

  assert.equal(result.shortCircuit, null);
  assert.equal(result.matchedChain.name, 'fallback_catch_all');
  assert.equal(result.matchedChain.via, 'fallback');
  assert.equal(result.protocol, 'tcp');
});

test('缺失/未知网络 filter 在静态校验中被识别', () => {
  const report = validateListener(buildListenerMissingFilters());

  assert.equal(report.valid, false);
  const codes = report.errors.map((error) => error.code);
  assert.ok(codes.includes(ERRORS.FILTER_CHAIN_WITHOUT_FILTERS));
  assert.ok(codes.includes(ERRORS.UNKNOWN_NETWORK_FILTER));
});

test('重复 metadata 保留首次写入并上报 DUPLICATE_METADATA', () => {
  const result = evaluateConnection(
    listener,
    connections['conn-https-ok']
  );

  const keys = result.duplicateMetadata.map((item) => item.key);
  assert.ok(keys.includes('region'));
  assert.ok(keys.includes('request_id'));
  for (const duplicate of result.duplicateMetadata) {
    assert.equal(duplicate.code, ERRORS.DUPLICATE_METADATA);
    assert.notEqual(duplicate.kept, duplicate.ignored);
  }
});

test('evaluateAll 为每个连接输出独立的命中 chain、协议与 trace', () => {
  const results = evaluateAll(listener, buildConnections());

  assert.equal(results.length, 7);
  for (const result of results) {
    assert.ok(typeof result.connectionId === 'string');
    assert.ok(Array.isArray(result.trace));
    assert.ok(result.matchedChain.via === 'first_match' ||
      result.matchedChain.via === 'fallback' ||
      result.matchedChain.via === 'none');
  }

  const summary = Object.fromEntries(
    results.map((item) => [
      item.connectionId,
      { chain: item.matchedChain.name, protocol: item.protocol }
    ])
  );
  assert.deepEqual(summary['conn-https-ok'], {
    chain: 'https_hcm',
    protocol: 'http'
  });
  assert.deepEqual(summary['conn-proxy-bad-header'], {
    chain: null,
    protocol: 'none'
  });
});
