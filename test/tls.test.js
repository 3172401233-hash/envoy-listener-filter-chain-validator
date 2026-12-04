import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateConnection } from '../src/engine.js';
import {
  buildCorrectListener,
  buildBrokenOrderListener,
  buildConnections
} from '../src/fixtures.js';
import { ERRORS } from '../src/errors.js';

const connections = Object.fromEntries(
  buildConnections().map((connection) => [connection.id, connection])
);

test('TLS SNI 与 ALPN 正确解析并命中 http_connection_manager', () => {
  const result = evaluateConnection(
    buildCorrectListener(),
    connections['conn-https-ok']
  );

  assert.equal(result.state.transportProtocol, 'tls');
  assert.equal(result.state.serverName, 'api.example.com');
  assert.equal(result.state.alpn, 'h2');
  assert.equal(result.matchedChain.name, 'https_hcm');
  assert.equal(result.protocol, 'http');
});

test('tls_inspector 排在 proxy_protocol 之前会产生静态顺序错误', () => {
  const result = evaluateConnection(
    buildBrokenOrderListener(),
    connections['conn-broken-order-http-as-tcp']
  );

  const orderError = result.validationErrors.find(
    (error) => error.code === ERRORS.TLS_BEFORE_PROXY_PROTOCOL
  );
  assert.ok(orderError);
  assert.equal(orderError.tlsInspectorIndex, 0);
  assert.equal(orderError.proxyProtocolIndex, 1);
});

test('错误顺序下 TLS inspector 无法解析 transport protocol，HTTP 请求被当作 TCP 代理', () => {
  const result = evaluateConnection(
    buildBrokenOrderListener(),
    connections['conn-broken-order-http-as-tcp']
  );

  assert.equal(result.state.transportProtocol, 'raw_buffer');
  assert.equal(result.recoveryOrder[0].step, 'envoy.filters.listener.tls_inspector');
  assert.equal(result.recoveryOrder[0].fallback, 'raw_buffer');
  assert.equal(result.matchedChain.name, 'fallback_catch_all');
  assert.equal(result.protocol, 'tcp');
  assert.equal(result.wrongProtocol, true);
});

test('TLS 握手检查失败是可恢复错误，回退 raw_buffer 并继续后续 filter', () => {
  const result = evaluateConnection(
    buildCorrectListener(),
    connections['conn-tls-handshake-failure']
  );

  assert.equal(result.shortCircuit, null);
  const tlsRecovery = result.recoveryOrder.find(
    (item) => item.step === 'envoy.filters.listener.tls_inspector'
  );
  assert.ok(tlsRecovery);
  assert.equal(tlsRecovery.fallback, 'raw_buffer');
  assert.equal(result.state.transportProtocol, 'raw_buffer');
  assert.equal(result.matchedChain.name, 'tcp_mesh');
  assert.equal(result.protocol, 'tcp');
});

test('通配符 SNI 可以匹配子域名', () => {
  const result = evaluateConnection(
    buildCorrectListener(),
    connections['conn-https-ok']
  );
  assert.equal(result.matchedChain.name, 'https_hcm');
});
