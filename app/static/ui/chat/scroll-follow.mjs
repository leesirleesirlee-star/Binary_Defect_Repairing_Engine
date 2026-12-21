/**
 * Auto-scroll is intentionally conservative: follow only when the reader was
 * already near the bottom before the update. Reading history must never be
 * interrupted by a new message or by a workspace refresh.
 */
export const SCROLL_FOLLOW_THRESHOLD_PX = 48;

export function isNearBottom(metrics, threshold = SCROLL_FOLLOW_THRESHOLD_PX) {
  if (!metrics) return false;
  const height = Number(metrics.scrollHeight) || 0;
  const top = Number(metrics.scrollTop) || 0;
  const client = Number(metrics.clientHeight) || 0;
  return height - (top + client) <= threshold;
}

export function shouldFollowUpdate(metrics, autoScroll, threshold = SCROLL_FOLLOW_THRESHOLD_PX) {
  return Boolean(autoScroll) && isNearBottom(metrics, threshold);
}
