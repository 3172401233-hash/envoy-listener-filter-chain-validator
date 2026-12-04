import { makeError, ERRORS } from './errors.js';

export const NETWORK_FILTERS = Object.freeze({
  'envoy.filters.network.http_connection_manager': 'http',
  'envoy.filters.network.tcp_proxy': 'tcp'
});

export function resolveNetworkFilter(filter, ctx) {
  const known = Object.prototype.hasOwnProperty.call(NETWORK_FILTERS, filter.type);

  if (!known) {
    return {
      stop: true,
      error: makeError(
        ERRORS.UNKNOWN_NETWORK_FILTER,
        `未知网络 filter "${filter.type}"，filter chain 中止`,
        { filter: filter.type }
      )
    };
  }

  const failure = ctx.events.find(
    (event) =>
      event.type === 'filter_failure' &&
      (event.filter === filter.type ||
        event.filterName === filter.name)
  );

  if (failure) {
    return {
      stop: true,
      error: makeError(
        ERRORS.FILTER_CHAIN_ABORTED,
        failure.reason ?? `网络 filter ${filter.name ?? filter.type} 执行失败，filter chain 短路`,
        {
          filter: filter.type,
          name: filter.name,
          reason: failure.reason ?? 'runtime_failure'
        }
      )
    };
  }

  ctx.consumed.add(`filter:${filter.name ?? filter.type}`);
  return { stop: false, error: null, protocol: NETWORK_FILTERS[filter.type] };
}

export function lastNetworkProtocol(filters = []) {
  for (let index = filters.length - 1; index >= 0; index -= 1) {
    const protocol = NETWORK_FILTERS[filters[index].type];
    if (protocol) {
      return protocol;
    }
  }
  return 'unknown';
}
