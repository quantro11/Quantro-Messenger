(() => {
  'use strict';

  const tabs = document.querySelectorAll('[data-stage-tab]');
  const panels = document.querySelectorAll('[data-stage-panel]');

  function activateTab(key) {
    tabs.forEach((btn) => {
      const isActive = btn.getAttribute('data-stage-tab') === key;
      btn.classList.toggle('active', isActive);
      btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
    });
    panels.forEach((panel) => {
      const isMatch = panel.getAttribute('data-stage-panel') === key;
      panel.classList.toggle('hidden', !isMatch);
    });
  }

  tabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.getAttribute('data-stage-tab');
      if (key) activateTab(key);
    });
  });
})();
