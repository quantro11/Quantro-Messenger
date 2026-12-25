/**
 * Quantro Messenger v26.6 — Promo Site Windows .exe Download Banner (Zero Inline JS, Strict CSP)
 */
(function mountWindowsDownloadBar() {
  if (typeof document === 'undefined') return;
  const mount = () => {
    if (document.getElementById('quantro-win-cta-bar')) return;
    const bar = document.createElement('section');
    bar.id = 'quantro-win-cta-bar';
    bar.setAttribute('aria-label', 'Windows Masaüstü İndirme');
    bar.style.cssText = [
      'max-width:1120px',
      'margin:84px auto 16px',
      'padding:18px 22px',
      'border-radius:16px',
      'border:1px solid rgba(255,255,255,0.14)',
      'background:linear-gradient(135deg,#131722,#090b10)',
      'color:#f8fafc',
      'display:flex',
      'flex-wrap:wrap',
      'align-items:center',
      'justify-content:space-between',
      'gap:16px',
      'position:relative',
      'z-index:20',
      'font-family:Inter,-apple-system,BlinkMacSystemFont,sans-serif',
    ].join(';');

    const info = document.createElement('div');
    info.style.cssText = 'flex:1;min-width:260px;';

    const title = document.createElement('div');
    title.textContent = 'Windows Masaüstü Kurulum Sihirbazı (v26.6.0 · 32 KB)';
    title.style.cssText = 'font-size:16px;font-weight:600;color:#ffffff;margin-bottom:4px;';

    const sub = document.createElement('div');
    sub.textContent = 'Özel Obsidian kurulum sihirbazı: klasör seçimi, Masaüstü & Başlat kısayolu, otomatik başlatma, README, Cloudflare Global TURN, Zero-Knowledge Bulut Anahtar Yedeği ve 6 kişilik grup konferansı.';
    sub.style.cssText = 'font-size:13px;line-height:1.5;color:#94a3b8;';

    info.appendChild(title);
    info.appendChild(sub);

    const actions = document.createElement('div');
    actions.style.cssText = 'display:flex;gap:10px;flex-wrap:wrap;align-items:center;';

    const exeLink = document.createElement('a');
    exeLink.href = '/downloads/quantro-messenger-latest.exe';
    exeLink.setAttribute('download', 'QuantroMessenger-Setup.exe');
    exeLink.textContent = 'Windows Kurulum Sihirbazı (.exe) İndir';
    exeLink.style.cssText = [
      'display:inline-flex',
      'align-items:center',
      'justify-content:center',
      'padding:10px 18px',
      'border-radius:10px',
      'background:#f8fafc',
      'color:#090b10',
      'font-size:13.5px',
      'font-weight:600',
      'text-decoration:none',
    ].join(';');

    const webLink = document.createElement('a');
    webLink.href = '/';
    webLink.textContent = 'Web Uygulamasını Aç';
    webLink.style.cssText = [
      'display:inline-flex',
      'align-items:center',
      'justify-content:center',
      'padding:10px 16px',
      'border-radius:10px',
      'border:1px solid rgba(255,255,255,0.16)',
      'background:rgba(255,255,255,0.04)',
      'color:#f8fafc',
      'font-size:13.5px',
      'font-weight:500',
      'text-decoration:none',
    ].join(';');

    actions.appendChild(exeLink);
    actions.appendChild(webLink);
    bar.appendChild(info);
    bar.appendChild(actions);
    const root = document.getElementById('root');
    if (root && root.parentNode) {
      root.parentNode.insertBefore(bar, root);
    } else {
      document.body.prepend(bar);
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mount);
  } else {
    mount();
  }
})();
