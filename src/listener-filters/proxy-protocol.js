import { makeError, ERRORS } from '../errors.js';

export const PROXY_PROTOCOL = 'envoy.filters.listener.proxy_protocol';

export function handleProxyProtocol(ctx) {
  const event = ctx.events.find((item) => item.type === 'proxy_protocol');

  if (!event) {
    return {
      stop: true,
      error: makeError(
        ERRORS.PROXY_PROTOCOL_FAILED,
        '配置了 proxy_protocol 但连接未提供 PROXY protocol 头部事件，连接在 listener filter 阶段挂起/关闭',
        { filter: PROXY_PROTOCOL, reason: 'missing_event' }
      )
    };
  }

  if (event.ok === false) {
    return {
      stop: true,
      error: makeError(
        ERRORS.PROXY_PROTOCOL_FAILED,
        event.reason ?? 'PROXY protocol 头部解析失败，连接被短路关闭',
        { filter: PROXY_PROTOCOL, reason: event.reason ?? 'bad_header' }
      )
    };
  }

  if (ctx.state.proxyProtocol) {
    return {
      stop: false,
      error: makeError(
        ERRORS.DUPLICATE_METADATA,
        'PROXY protocol 信息已存在，重复的头部事件被忽略',
        { filter: PROXY_PROTOCOL, key: 'proxyProtocol' }
      )
    };
  }

  ctx.state.proxyProtocol = {
    version: event.version,
    sourceIp: event.sourceIp,
    sourcePort: event.sourcePort,
    destinationIp: event.destinationIp,
    destinationPort: event.destinationPort
  };

  if (event.sourceIp) {
    ctx.state.sourceIp = event.sourceIp;
  }
  if (event.sourcePort !== undefined) {
    ctx.state.sourcePort = event.sourcePort;
  }

  ctx.consumed.add('proxy_protocol');
  ctx.ingest(
    {
      'proxy.protocol_version': event.version,
      'proxy.source_ip': event.sourceIp,
      'proxy.source_port': event.sourcePort
    },
    PROXY_PROTOCOL
  );

  return { stop: false, error: null };
}
