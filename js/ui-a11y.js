/**
 * Quantro Messenger v15.0 — WCAG 2.1 AA Modal Focus-Trap & Keyboard Accessibility Helper
 */

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

let activeContainer = null;
let previousFocus = null;
let boundKeydown = null;

export function getFocusableElements(container) {
  if (!container || typeof container.querySelectorAll !== 'function') return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter(
    (el) => el.offsetParent !== null || el.getBoundingClientRect?.().width > 0,
  );
}

export function activateFocusTrap(container) {
  if (!container || typeof document === 'undefined') return;
  releaseFocusTrap(false);
  previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  activeContainer = container;

  const list = getFocusableElements(container);
  if (list.length) list[0].focus();

  boundKeydown = (e) => {
    if (e.key !== 'Tab' || !activeContainer) return;
    const focusables = getFocusableElements(activeContainer);
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey) {
      if (document.activeElement === first || !activeContainer.contains(document.activeElement)) {
        e.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !activeContainer.contains(document.activeElement)) {
      e.preventDefault();
      first.focus();
    }
  };
  document.addEventListener('keydown', boundKeydown, true);
}

export function releaseFocusTrap(restoreFocus = true) {
  if (boundKeydown && typeof document !== 'undefined') {
    document.removeEventListener('keydown', boundKeydown, true);
  }
  boundKeydown = null;
  activeContainer = null;
  if (restoreFocus && previousFocus && typeof previousFocus.focus === 'function') {
    try { previousFocus.focus(); } catch { /* ignore */ }
  }
  previousFocus = null;
}

/**
 * Automatically traps keyboard focus inside ANY modal/overlay/viewer in the app
 * whenever its `.hidden` class is removed, and restores focus when hidden again.
 */
export function attachUniversalModalFocusTraps() {
  if (typeof document === 'undefined' || typeof MutationObserver === 'undefined') return null;
  const targets = document.querySelectorAll('.overlay, .settings-modal, .vo-viewer');
  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      const el = m.target;
      if (!(el instanceof HTMLElement)) continue;
      if (!el.classList.contains('hidden')) {
        activateFocusTrap(el);
      } else if (activeContainer === el) {
        releaseFocusTrap(true);
      }
    }
  });
  targets.forEach((el) => observer.observe(el, { attributes: true, attributeFilter: ['class'] }));
  return observer;
}
