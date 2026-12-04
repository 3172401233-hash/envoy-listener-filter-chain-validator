import { makeError, ERRORS } from '../errors.js';

export const ORIGINAL_DESTINATION = 'envoy.filters.listener.original_dst';

export function handleOriginalDestination(ctx) {
  const event = ctx.events.find((item) => item.type === 'original_destination');

  if (!event) {
    return { stop: false, error: null };
  }

  if (event.ok === false) {
    return {
      stop: false,
      recoverable: true,
      error: makeError(
        ERRORS.ORIGINAL_DEST_FAILED,
        event.reason ?? '原始目标(SO_ORIGINAL_DST)不可用，回退到 listener 目标地址',
        {
          filter: ORIGINAL_DESTINATION,
          reason: event.reason ?? 'unavailable',
          fallback: 'listener_destination'
        }
      )
    };
  }

  ctx.state.destinationIp = event.destinationIp ?? ctx.state.destinationIp;
  ctx.state.destinationPort =
    event.destinationPort ?? ctx.state.destinationPort;

  ctx.ingest(
    {
      'original_dst.ip': ctx.state.destinationIp,
      'original_dst.port': ctx.state.destinationPort
    },
    ORIGINAL_DESTINATION
  );

  return { stop: false, error: null };
}
