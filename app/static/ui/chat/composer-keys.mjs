/**
 * Decide whether a composer keydown should submit the form.
 * The preference is read by the caller on every keydown, so changing the
 * Settings option takes effect without reloading the page.
 */
export function shouldSubmitOnEnter(event, enterToSend) {
  if (!event || event.key !== 'Enter') return false;
  if (event.isComposing || event.keyCode === 229 || event.repeat) return false;
  const modified = Boolean(event.ctrlKey || event.metaKey);
  if (enterToSend) return !event.shiftKey && !event.altKey;
  return modified && !event.shiftKey && !event.altKey;
}
