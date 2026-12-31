/**
 * Keyed transcript helpers. Message ids are stable for the lifetime of a
 * page; unchanged rows are reused and only changed rows are rebuilt.
 */
export function createMessageIdFactory(prefix = 'msg', now = () => Date.now()) {
  let sequence = 0;
  return () => prefix + '-' + (++sequence) + '-' + now();
}

export function messageRenderSignature(item) {
  return JSON.stringify([
    item?.role ?? null,
    item?.text ?? '',
    item?.mode ?? null,
    item?.at ?? null,
  ]);
}

export function planTranscriptRows(previousIds, entries, keyOf = entry => entry.key) {
  const previous = [...previousIds];
  const previousSet = new Set(previous);
  const order = entries.map(keyOf);
  const nextSet = new Set(order);
  return {
    order,
    removed: previous.filter(key => !nextSet.has(key)),
    created: order.filter(key => !previousSet.has(key)),
    reused: order.filter(key => previousSet.has(key)),
  };
}
