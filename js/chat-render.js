/**
 * Quantro Messenger v18.0 — Message Stream Rendering Helpers
 * - Calm matte chat loading skeleton
 * - Native consecutive message clustering (<= 3 min same sender)
 * - Chronological date divider synchronization
 */

import { formatDateDividerLabel } from './chat-features.js';

export function renderChatSkeleton(box) {
  if (!box) return;
  box.innerHTML = `<div class="msg-skeleton-wrap" aria-hidden="true">
    <div class="skel-row them"><div class="skel-bubble skel-w-md"></div></div>
    <div class="skel-row me"><div class="skel-bubble skel-w-sm"></div></div>
    <div class="skel-row them"><div class="skel-bubble skel-w-lg"></div></div>
    <div class="skel-row me"><div class="skel-bubble skel-w-md"></div></div>
  </div>`;
}

export function applyMessageClustering(box) {
  if (!box) return;
  const rows = Array.from(box.querySelectorAll('.msg-row[data-message-id]'));
  for (let i = 0; i < rows.length; i++) {
    const cur = rows[i];
    cur.classList.remove('cluster-first', 'cluster-mid', 'cluster-last');
    const prev = cur.previousElementSibling;
    const next = cur.nextElementSibling;
    const curSender = cur.dataset.senderId || '';
    const curTs = cur.dataset.createdAt ? Date.parse(cur.dataset.createdAt) : 0;

    const samePrev = Boolean(
      prev?.classList?.contains('msg-row') &&
      (prev.dataset.senderId || '') === curSender &&
      curSender &&
      Math.abs(curTs - (prev.dataset.createdAt ? Date.parse(prev.dataset.createdAt) : 0)) <= 180_000,
    );
    const sameNext = Boolean(
      next?.classList?.contains('msg-row') &&
      (next.dataset.senderId || '') === curSender &&
      curSender &&
      Math.abs((next.dataset.createdAt ? Date.parse(next.dataset.createdAt) : 0) - curTs) <= 180_000,
    );

    if (samePrev && sameNext) cur.classList.add('cluster-mid');
    else if (!samePrev && sameNext) cur.classList.add('cluster-first');
    else if (samePrev && !sameNext) cur.classList.add('cluster-last');
  }
}

export function rebuildDateDividers(box) {
  if (!box) return '';
  box.querySelectorAll('.date-divider').forEach((d) => d.remove());
  let lastKey = '';
  const rows = box.querySelectorAll('.msg-row[data-message-id]');
  for (const row of rows) {
    const iso = row.dataset.createdAt;
    if (!iso) continue;
    const dt = new Date(iso);
    const key = `${dt.getFullYear()}-${dt.getMonth()}-${dt.getDate()}`;
    if (key !== lastKey) {
      lastKey = key;
      const lbl = formatDateDividerLabel(dt);
      if (lbl) {
        const div = document.createElement('div');
        div.className = 'date-divider';
        div.textContent = lbl;
        box.insertBefore(div, row);
      }
    }
  }
  return lastKey;
}
