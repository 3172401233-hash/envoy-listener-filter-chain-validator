import { makeError, ERRORS } from '../errors.js';

export const TLS_INSPECTOR = 'envoy.filters.listener.tls_inspector';

export function handleTlsInspector(ctx) {
  const proxyEvent = ctx.events.find((item) => item.type === 'proxy_protocol');
  if (proxyEvent && !ctx.consumed.has('proxy_protocol')) {
    ctx.consumed.add('tls');
    return {
      stop: false,
      recoverable: true,
      error: makeError(
        ERRORS.TLS_INSPECT_FAILED,
        'tls_inspector 先于 proxy_protocol 读取到未解析的 PROXY 头字节，无法识别 transport protocol，回退为 raw_buffer',
        {
          filter: TLS_INSPECTOR,
          reason: 'tls_inspector_before_proxy_protocol',
          fallbackTransport: 'raw_buffer'
        }
      )
    };
  }

  const event = ctx.consumed.has('tls')
    ? null
    : ctx.events.find((item) => item.type === 'tls');

  if (!event || event.detected === false) {
    ctx.state.transportProtocol = 'raw_buffer';
    return { stop: false, error: null };
  }

  if (event.ok === false) {
    return {
      stop: false,
      recoverable: true,
      error: makeError(
        ERRORS.TLS_INSPECT_FAILED,
        event.reason ?? 'TLS 握手检查失败，按原始字节(raw_buffer)继续匹配',
        {
          filter: TLS_INSPECTOR,
          reason: event.reason ?? 'handshake_failure',
          fallbackTransport: 'raw_buffer'
        }
      )
    };
  }

  ctx.state.transportProtocol = 'tls';
  ctx.state.serverName = event.serverName ?? ctx.state.serverName;
  ctx.state.alpn = event.alpn ?? ctx.state.alpn;

  ctx.ingest(
    {
      'tls.sni': ctx.state.serverName,
      'tls.alpn': ctx.state.alpn
    },
    TLS_INSPECTOR
  );

  return { stop: false, error: null };
}
