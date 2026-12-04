import { makeError, ERRORS } from './errors.js';
import {
  PROXY_PROTOCOL,
  handleProxyProtocol
} from './listener-filters/proxy-protocol.js';
import {
  TLS_INSPECTOR,
  handleTlsInspector
} from './listener-filters/tls-inspector.js';
import {
  ORIGINAL_DESTINATION,
  handleOriginalDestination
} from './listener-filters/original-destination.js';
import { selectFilterChain } from './matcher.js';
import { resolveNetworkFilter, lastNetworkProtocol } from './network-filters.js';
import { validateListener } from './validator.js';
import { ingestMetadata, detectDuplicateEvents } from './metadata.js';

const LISTENER_FILTER_HANDLERS = {
  [PROXY_PROTOCOL]: handleProxyProtocol,
  [TLS_INSPECTOR]: handleTlsInspector,
  [ORIGINAL_DESTINATION]: handleOriginalDestination
};

function inferIntendedProtocol(connection) {
  if (connection.intendedProtocol) {
    return connection.intendedProtocol;
  }
  const tlsEvent = connection.events?.find((event) => event.type === 'tls');
  const alpn = tlsEvent?.alpn;
  if (typeof alpn === 'string' && alpn.toLowerCase().startsWith('http')) {
    return 'http';
  }
  if (tlsEvent?.detected && tlsEvent.ok !== false) {
    return 'unknown';
  }
  return 'unknown';
}

export function evaluateConnection(listener, connection) {
  const validation = validateListener(listener);

  const events = connection.events ?? [];
  const duplicateEvents = detectDuplicateEvents(events);
  const initialIngest = ingestMetadata(connection.metadata, connection.extraMetadata ?? []);
  const metadata = initialIngest.metadata;
  const duplicateMetadata = [...initialIngest.duplicates];

  const state = {
    sourceIp: connection.sourceIp,
    sourcePort: connection.sourcePort,
    destinationIp: connection.destinationIp,
    destinationPort: connection.destinationPort,
    transportProtocol: 'raw_buffer',
    serverName: undefined,
    alpn: undefined,
    proxyProtocol: null
  };

  const trace = [];
  const recoveryOrder = [];
  const consumed = new Set();
  const pendingMetadata = [];

  const ctx = {
    events,
    state,
    consumed,
    ingest(entries, source) {
      for (const [key, value] of Object.entries(entries)) {
        pendingMetadata.push({ key, value, source });
      }
    }
  };

  let shortCircuit = null;
  let terminalError = null;

  const recordTrace = (phase, step, status, detail = {}) => {
    trace.push({ phase, step, status, ...detail });
  };

  for (const filter of listener.listenerFilters ?? []) {
    const handler = LISTENER_FILTER_HANDLERS[filter?.type];
    if (!handler) {
      const error = makeError(
        ERRORS.MISSING_LISTENER_FILTER,
        `没有可执行的 listener filter 处理器: ${filter?.type ?? '(空)'}，跳过该步骤`,
        { filter: filter?.type ?? null }
      );
      recoveryOrder.push({
        step: filter?.type ?? 'unknown',
        fallback: 'skip',
        reason: error.message
      });
      recordTrace('listener_filter', filter?.type ?? 'unknown', 'skipped', {
        error: error.code
      });
      continue;
    }

    const outcome = handler(ctx);
    recordTrace(
      'listener_filter',
      filter.type,
      outcome.error ? (outcome.stop ? 'short_circuit' : 'recovered') : 'ok',
      outcome.error ? { error: outcome.error.code } : {}
    );

    if (outcome.error) {
      if (outcome.recoverable) {
        recoveryOrder.push({
          step: filter.type,
          fallback: outcome.error.fallbackTransport ??
            outcome.error.fallback ??
            'continue_with_default',
          reason: outcome.error.message
        });
      }
      if (outcome.stop) {
        shortCircuit = {
          phase: 'listener_filter',
          at: filter.type,
          path: trace.map((entry) => entry.step),
          error: outcome.error
        };
        terminalError = outcome.error;
        break;
      }
    }
  }

  const pendingIngest = ingestMetadata({}, pendingMetadata);
  Object.assign(metadata, pendingIngest.metadata);
  duplicateMetadata.push(...pendingIngest.duplicates);

  let selected = null;
  let selectionVia = 'none';

  if (!shortCircuit) {
    const result = selectFilterChain(listener, state);
    selected = result.chain;
    selectionVia = result.via;
    recordTrace('chain_selection', selected ? selected.name : 'none', selectionVia, {
      transportProtocol: state.transportProtocol,
      serverName: state.serverName,
      alpn: state.alpn,
      destinationPort: state.destinationPort,
      sourceIp: state.sourceIp
    });

    if (!selected) {
      terminalError = makeError(
        ERRORS.NO_FILTER_CHAIN_MATCH,
        '没有任何 filter chain 命中，且不存在 fallback chain，连接被拒绝',
        {
          transportProtocol: state.transportProtocol,
          serverName: state.serverName,
          alpn: state.alpn
        }
      );
      shortCircuit = {
        phase: 'chain_selection',
        at: 'filter_chain_match',
        path: trace.map((entry) => entry.step),
        error: terminalError
      };
    }
  }

  let resolvedProtocol = 'none';

  if (selected && !shortCircuit) {
    if (!Array.isArray(selected.filters) || selected.filters.length === 0) {
      terminalError = makeError(
        ERRORS.MISSING_NETWORK_FILTER,
        `命中的 filter chain "${selected.name}" 没有网络 filter`,
        { chain: selected.name }
      );
      shortCircuit = {
        phase: 'network_filter',
        at: selected.name,
        path: trace.map((entry) => entry.step),
        error: terminalError
      };
    } else {
      for (const filter of selected.filters) {
        const outcome = resolveNetworkFilter(filter, ctx);
        recordTrace(
          'network_filter',
          filter.name ?? filter.type,
          outcome.error ? 'short_circuit' : 'ok',
          outcome.error ? { error: outcome.error.code } : { protocol: outcome.protocol }
        );
        if (outcome.error) {
          terminalError = outcome.error;
          shortCircuit = {
            phase: 'network_filter',
            at: filter.name ?? filter.type,
            path: trace.map((entry) => entry.step),
            error: outcome.error
          };
          break;
        }
        resolvedProtocol = outcome.protocol;
      }
    }
  }

  if (selected && resolvedProtocol === 'none' && !shortCircuit) {
    resolvedProtocol = lastNetworkProtocol(selected.filters);
  }

  const intendedProtocol = inferIntendedProtocol(connection);
  const wrongProtocol =
    !shortCircuit &&
    intendedProtocol !== 'unknown' &&
    resolvedProtocol !== 'none' &&
    intendedProtocol !== resolvedProtocol;

  return {
    connectionId: connection.id,
    validationErrors: validation.errors,
    listenerFilterOrder: (listener.listenerFilters ?? []).map((filter) => filter.type),
    state: {
      transportProtocol: state.transportProtocol,
      serverName: state.serverName,
      alpn: state.alpn,
      sourceIp: state.sourceIp,
      sourcePort: state.sourcePort,
      destinationIp: state.destinationIp,
      destinationPort: state.destinationPort,
      proxyProtocol: state.proxyProtocol
    },
    matchedChain: selected
      ? { name: selected.name, via: selectionVia }
      : { name: null, via: selectionVia },
    protocol: shortCircuit ? 'none' : resolvedProtocol,
    intendedProtocol,
    wrongProtocol,
    shortCircuit,
    recoveryOrder,
    duplicateMetadata,
    duplicateEvents,
    trace
  };
}

export function evaluateAll(listener, connections) {
  return connections.map((connection) => evaluateConnection(listener, connection));
}
