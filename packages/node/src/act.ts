/**
 * Helpers for deciding how to respond to an event in `onDetect`.
 */
import type { LurensicEvent } from './types.js';

/**
 * True when a link, image or form that someone else made could have made a
 * real visitor's browser send what the event is about. That covers a link
 * opened from an email or a chat app, a link or form on another site, and
 * browsers too old to say where a request came from. Lurensic marks these
 * events with `request.lured` and never contains for them. Scripts and tools
 * that send a planted value themselves are never lured.
 */
export function wasLured(event: LurensicEvent): boolean {
  if (event.request?.lured === true) return true;
  const site = event.request?.site;
  return site === 'cross-site' || site === 'same-site';
}

/**
 * True when it is safe to act automatically on `event.subject`, such as
 * locking that account. False when the event names no account, when the
 * request could have been lured (see `wasLured`), or when the evidence was in
 * a cookie, which a sibling subdomain can plant in a visitor's browser.
 *
 * Events it rejects are still real detections. Alert on them instead, and
 * block the address unless `wasLured` is true.
 */
export function safeToActOnSubject(event: LurensicEvent): boolean {
  if (!event.subject || wasLured(event)) return false;
  if ((event.evidence as { location?: unknown } | undefined)?.location === 'cookie') return false;
  return true;
}
