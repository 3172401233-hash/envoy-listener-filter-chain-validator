import { makeError, ERRORS } from './errors.js';
import { PROXY_PROTOCOL } from './listener-filters/proxy-protocol.js';
import { TLS_INSPECTOR } from './listener-filters/tls-inspector.js';
import { ORIGINAL_DESTINATION } from './listener-filters/original-destination.js';
import { NETWORK_FILTERS } from './network-filters.js';
import { isFallbackChain } from './matcher.js';

const KNOWN_LISTENER_FILTERS = new Set([
  PROXY_PROTOCOL,
  TLS_INSPECTOR,
  ORIGINAL_DESTINATION
]);

export function validateListener(listener) {
  const errors = [];
  const listenerFilters = listener.listenerFilters ?? [];

  listenerFilters.forEach((filter, index) => {
    if (!filter || !filter.type) {
      errors.push(
        makeError(ERRORS.MISSING_LISTENER_FILTER, 'listener filter 缺少 type 字段', {
          index
        })
      );
      return;
    }
    if (!KNOWN_LISTENER_FILTERS.has(filter.type)) {
      errors.push(
        makeError(
          ERRORS.UNKNOWN_LISTENER_FILTER,
          `未知 listener filter "${filter.type}"`,
          { index, filter: filter.type }
        )
      );
    }
  });

  const proxyIndex = listenerFilters.findIndex((filter) => filter?.type === PROXY_PROTOCOL);
  const tlsIndex = listenerFilters.findIndex((filter) => filter?.type === TLS_INSPECTOR);
  if (proxyIndex !== -1 && tlsIndex !== -1 && tlsIndex < proxyIndex) {
    errors.push(
      makeError(
        ERRORS.TLS_BEFORE_PROXY_PROTOCOL,
        'tls_inspector 位于 proxy_protocol 之前：TLS inspector 会把 PROXY 头当作 ClientHello 解析，transport protocol 无法确定',
        {
          tlsInspectorIndex: tlsIndex,
          proxyProtocolIndex: proxyIndex,
          expectedOrder: [PROXY_PROTOCOL, TLS_INSPECTOR]
        }
      )
    );
  }

  const chains = listener.filterChains ?? [];
  const names = new Set();
  let fallbackCount = 0;

  for (const chain of chains) {
    if (names.has(chain.name)) {
      errors.push(
        makeError(ERRORS.DUPLICATE_CHAIN_NAME, `filter chain 名称重复: ${chain.name}`, {
          chain: chain.name
        })
      );
    }
    names.add(chain.name);

    if (isFallbackChain(chain)) {
      fallbackCount += 1;
    }

    if (!Array.isArray(chain.filters) || chain.filters.length === 0) {
      errors.push(
        makeError(
          ERRORS.FILTER_CHAIN_WITHOUT_FILTERS,
          `filter chain "${chain.name}" 没有配置任何网络 filter`,
          { chain: chain.name }
        )
      );
      continue;
    }

    chain.filters.forEach((filter, index) => {
      if (!filter || !filter.type) {
        errors.push(
          makeError(ERRORS.MISSING_NETWORK_FILTER, '网络 filter 缺少 type 字段', {
            chain: chain.name,
            index
          })
        );
        return;
      }
      if (!Object.prototype.hasOwnProperty.call(NETWORK_FILTERS, filter.type)) {
        errors.push(
          makeError(
            ERRORS.UNKNOWN_NETWORK_FILTER,
            `filter chain "${chain.name}" 包含未知网络 filter "${filter.type}"`,
            { chain: chain.name, index, filter: filter.type }
          )
        );
      }
    });
  }

  if (fallbackCount > 1) {
    errors.push(
      makeError(
        ERRORS.MULTIPLE_FALLBACK_CHAINS,
        `存在 ${fallbackCount} 条没有任何匹配条件的 fallback chain，最多只能有一条`,
        { count: fallbackCount }
      )
    );
  }

  return {
    valid: errors.length === 0,
    errors
  };
}
