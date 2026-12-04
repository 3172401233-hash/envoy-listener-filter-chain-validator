import { matchPrefix } from './cidr.js';

function normalizeTransport(value) {
  if (!value) {
    return undefined;
  }
  return value === 'raw_buffer' ? value : value.toLowerCase();
}

function normalizeAlpn(value) {
  if (!value) {
    return undefined;
  }
  return String(value).toLowerCase();
}

function serverNameMatches(pattern, serverName) {
  if (!pattern) {
    return true;
  }
  if (!serverName) {
    return false;
  }
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1);
    return serverName.endsWith(suffix) && serverName.replace(suffix, '').length > 1;
  }
  return pattern === serverName;
}

export function isFallbackChain(chain) {
  const criteria = chain.match ?? {};
  return (
    criteria.transportProtocol === undefined &&
    (criteria.serverNames === undefined || criteria.serverNames.length === 0) &&
    (criteria.applicationProtocols === undefined ||
      criteria.applicationProtocols.length === 0) &&
    (criteria.destinationPorts === undefined ||
      criteria.destinationPorts.length === 0) &&
    (criteria.sourcePrefixes === undefined || criteria.sourcePrefixes.length === 0)
  );
}

export function chainMatches(chain, state) {
  const criteria = chain.match ?? {};

  if (criteria.transportProtocol !== undefined) {
    const wanted = normalizeTransport(criteria.transportProtocol);
    const actual = normalizeTransport(state.transportProtocol);
    if (wanted !== actual) {
      return false;
    }
  }

  if (criteria.destinationPorts?.length) {
    if (!criteria.destinationPorts.includes(state.destinationPort)) {
      return false;
    }
  }

  if (criteria.serverNames?.length) {
    const name = state.serverName;
    if (!name || !criteria.serverNames.some((pattern) => serverNameMatches(pattern, name))) {
      return false;
    }
  }

  if (criteria.applicationProtocols?.length) {
    const alpn = normalizeAlpn(state.alpn);
    if (
      !alpn ||
      !criteria.applicationProtocols
        .map(normalizeAlpn)
        .includes(alpn)
    ) {
      return false;
    }
  }

  if (criteria.sourcePrefixes?.length) {
    if (!matchPrefix(state.sourceIp, criteria.sourcePrefixes)) {
      return false;
    }
  }

  return true;
}

export function selectFilterChain(listener, state) {
  const chains = listener.filterChains ?? [];
  const candidates = chains.filter((chain) => !isFallbackChain(chain));

  for (const chain of candidates) {
    if (chainMatches(chain, state)) {
      return { chain, via: 'first_match' };
    }
  }

  const fallback = chains.find((chain) => isFallbackChain(chain));
  if (fallback) {
    return { chain: fallback, via: 'fallback' };
  }

  return { chain: null, via: 'none' };
}
