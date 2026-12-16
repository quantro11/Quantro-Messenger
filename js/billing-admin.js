/**
 * Quantro Messenger v24.0 — Monetization, Plan Entitlements & Enterprise Admin Utilities
 * Zero external deps · Pure ES Module · Used by Settings Pro/Teams Admin Console & Promo Site.
 */

export const QUANTRO_PLANS = Object.freeze([
  {
    id: 'free',
    name: 'Quantro Free',
    badge: 'BİREYSEL',
    priceTr: '0 TL',
    priceUsd: '$0',
    period: '/ sonsuza dek',
    maxFileMb: 50,
    maxWorkspaces: 2,
    maxSeats: 1,
    features: [
      'Gerçek NIST FIPS 203 ML-KEM-768 + RSA-4096 E2EE',
      'Sınırsız mesajlaşma, sesli & aynasız görüntülü arama',
      'Kalkanlı gizli oda, sticker stüdyosu & numarasız davet linki',
      '50 MB parçalı E2EE dosya paylaşımı',
    ],
  },
  {
    id: 'pro',
    name: 'Quantro Pro',
    badge: 'PROFESYONEL',
    priceTr: '149 TL',
    priceUsd: '$4.99',
    period: '/ ay',
    maxFileMb: 2048,
    maxWorkspaces: 12,
    maxSeats: 1,
    features: [
      '2 GB’a kadar parçalı E2EE dosya ve şifreli bulut .qbackup',
      'Sınırsız çalışma alanı (İş / Aile / Müvekkil / Kişisel)',
      'Sınırsız cihaz içi sesli döküm arama & zamanlanmış mesaj',
      'Özel takma ad davet linki ve öncelikli TURN röle ağı',
    ],
  },
  {
    id: 'teams',
    name: 'Quantro Vault Teams',
    badge: 'EN POPÜLER · B2B',
    priceTr: '290 TL',
    priceUsd: '$9.90',
    period: '/ kullanıcı / ay',
    maxFileMb: 2048,
    maxWorkspaces: 50,
    maxSeats: 25,
    features: [
      'Merkezi Kurumsal Yönetim Paneli (koltuk ekle / anında oturum iptal et)',
      'Zorunlu Android FLAG_SECURE ekran koruması & şirket filigranı politikası',
      'Müvekkil / Hasta için kurulumsuz tek kullanımlık şifreli web misafir odası',
      'KVKK & GDPR metadata denetim kaydı (Audit Log) + JSON uyumluluk raporu',
    ],
  },
  {
    id: 'sovereign',
    name: 'Quantro Sovereign',
    badge: 'ON-PREMISE · KURUM',
    priceTr: 'Özel Lisans',
    priceUsd: '$15K+/yıl',
    period: '/ kurum',
    maxFileMb: 10240,
    maxWorkspaces: 500,
    maxSeats: 500,
    features: [
      'Tek komut Docker Compose / Kubernetes kapalı devre kurum içi kurulum',
      'Kendi PostgreSQL 16 + Redis 7 + Kalıcı WebSocket + coturn TLS TURN sunucunuz',
      'Tam veri egemenliği: tek bir byte veriniz kurum dışına çıkmaz',
      'Özel SLA, 7/24 güvenlik desteği ve kurumsal SSO entegrasyonu',
    ],
  },
]);

export function getPlanEntitlements(planId = 'free') {
  const clean = String(planId || 'free').trim().toLowerCase();
  return QUANTRO_PLANS.find((p) => p.id === clean) || QUANTRO_PLANS[0];
}

export function canUploadFileSize(planId, fileBytes) {
  const plan = getPlanEntitlements(planId);
  const maxBytes = plan.maxFileMb * 1024 * 1024;
  return {
    allowed: Number(fileBytes || 0) <= maxBytes,
    maxFileMb: plan.maxFileMb,
    planId: plan.id,
  };
}

export function buildKvkkComplianceReportJson({ organization, members = [], audits = [], exportedBy = '' }) {
  return JSON.stringify({
    report_format: 'QUANTRO-KVKK-GDPR-COMPLIANCE-V1',
    generated_at: new Date().toISOString(),
    exported_by: String(exportedBy || 'Kurum Yöneticisi').slice(0, 80),
    zero_plaintext_guarantee: true,
    post_quantum_kem: 'NIST FIPS 203 ML-KEM-768 + RSA-OAEP-4096 + AES-256-GCM',
    organization: organization ? {
      id: organization.id,
      name: organization.name,
      plan_tier: organization.plan_tier,
      seat_limit: organization.seat_limit,
      enforce_shield_mode: Boolean(organization.enforce_shield_mode),
      watermark_prefix: organization.watermark_prefix,
      kvkk_retention_days: organization.kvkk_retention_days,
    } : null,
    active_seats: (members || []).filter((m) => m.status === 'active').length,
    revoked_seats: (members || []).filter((m) => m.status === 'revoked').length,
    audit_events: (audits || []).map((a) => ({
      event_type: a.event_type,
      target_label: a.target_label,
      created_at: a.created_at,
    })),
  }, null, 2);
}
