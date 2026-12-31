/**
 * Latest-request-only gate for workspace view loading.
 * Pure enough to unit-test in Node; AbortController is optional so the DOM
 * audit harness can still run the module without browser globals.
 */
export function createLatestOnlyGate() {
  let current = 0;
  let controller = null;
  return {
    start(requestedId) {
      const token = ++current;
      if (controller) { try { controller.abort(); } catch { /* ignore */ } }
      controller = typeof AbortController === 'function' ? new AbortController() : null;
      return {token, requestedId, signal: controller ? controller.signal : undefined};
    },
    isCurrent(ticket) {
      return Boolean(ticket) && ticket.token === current;
    },
    invalidate() {
      current += 1;
      if (controller) { try { controller.abort(); } catch { /* ignore */ } }
      controller = null;
    },
  };
}
