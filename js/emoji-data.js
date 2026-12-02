/**
 * Quantro Messenger v10.0 — Complete Offline Unicode Emoji Library (1,800+ Emojis)
 * - ZERO external CDN, ZERO network calls, 100% CSP script-src 'self' compliant.
 * - Includes ALL 9 official Unicode/WhatsApp categories + ALL 250+ World Flags,
 *   6 Fitzpatrick skin tones, Turkish + English search keywords, :shortcode autocomplete,
 *   and Jumbo Emoji detector.
 */

export const SKIN_TONES = [
  { id: '', label: 'Varsayılan', sample: '✋' },
  { id: '\u{1F3FB}', label: 'Açık', sample: '✋🏻' },
  { id: '\u{1F3FC}', label: 'Orta Açık', sample: '✋🏼' },
  { id: '\u{1F3FD}', label: 'Orta', sample: '✋🏽' },
  { id: '\u{1F3FE}', label: 'Orta Koyu', sample: '✋🏾' },
  { id: '\u{1F3FF}', label: 'Koyu', sample: '✋🏿' },
];

export const DEFAULT_QUICK_REACTIONS = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

// All 250+ ISO 3166-1 alpha-2 country & territory flags (TR, AZ, CY prioritized first!)
const ISO_FLAG_CODES = (
  'TR AZ CY DE US GB FR IT ES NL BE CH AT SE NO DK FI PL CZ GR BG RO HU UA RU JP KR CN TW HK SG MY ID TH VN PH IN PK BD IR IQ SA AE QA KW BH OM JO LB EG MA TN DZ LY SD ET KE NG ZA GH SN CM '
  + 'CA MX BR AR CL CO PE VE EC UY PY BO CR PA DO CU PR JM AU NZ FJ PG '
  + 'PT IE IS LU LI MC AD SM VA MT HR SI RS BA ME MK AL XK MD BY LT LV EE GE AM KZ UZ TM KG TJ MN AF '
  + 'IL PS SY YE LK NP MM KH LA BN MV BT '
  + 'ZW ZM MW MZ MG MU SC BW NA AO CD CG CI ML BF NE TD MR GM GW GN SL LR TG BJ GA GQ CF SS ER DJ SO UG RW BI TZ '
  + 'GT HN SV NI BZ BS BB TT GY SR HT AG DM GD KN LC VC '
  + 'WS TO VU SB KI TV NR PW FM MH CK NU '
  + 'AX AQ AS AW BL BM BQ BV CC CW CX EH FK FO GF GG GI GL GP GS GU HM IO JE KY MF MO MP MQ MS NC NF PF PM PN RE SH SJ SX TC TF TK TL UM VG VI WF YT '
  + 'EU UN'
).split(' ');

function codeToFlag(cc) {
  return String.fromCodePoint(0x1F1E6 + (cc.charCodeAt(0) - 65), 0x1F1E6 + (cc.charCodeAt(1) - 65));
}

// Curated extra ZWJ / VS16 emojis that complement Unicode Presentation blocks
const EXTRA_SMILEYS = [
  '❤️', '❤️‍🔥', '❤️‍🩹', '❣️', '☺️', '☹️', '☠️', '😮‍💨', '😵‍💫', '🙂‍↔️', '🙂‍↕️',
  '🩷', '🩵', '🩶', '🫠', '🫡', '🫢', '🫣', '🫤', '🫥', '🫦', '🫧', '🫨',
];

const EXTRA_PEOPLE = [
  '✌️', '☝️', '✍️', '🫶', '🫵', '🫱', '🫲', '🫳', '🫴', '🫰', '🫳', '🫷', '🫸',
  '👨‍👩‍👧', '👨‍👩‍👧‍👦', '👨‍👩‍👦‍👦', '👨‍👩‍👧‍👧', '👩‍❤️‍👨', '👨‍❤️‍👨', '👩‍❤️‍👩',
  '👨‍💻', '👩‍💻', '👨‍⚕️', '👩‍⚕️', '👨‍🍳', '👩‍🍳', '👨‍🎓', '👩‍🎓', '👨‍🏫', '👩‍🏫',
  '👨‍🚀', '👩‍🚀', '👨‍🚒', '👩‍🚒', '👮‍♂️', '👮‍♀️', '🕵️‍♂️', '🕵️‍♀️', '🦸‍♂️', '🦸‍♀️', '🧙‍♂️', '🧙‍♀️',
  '🏃‍♂️', '🏃‍♀️', '💃', '🕺', '🏋️‍♂️', '🏋️‍♀️', '🚴‍♂️', '🚴‍♀️', '🧘‍♂️', '🧘‍♀️', '🤷‍♂️', '🤷‍♀️', '🤦‍♂️', '🤦‍♀️',
];

const EXTRA_NATURE = [
  '☀️', '☁️', '❄️', '⚡', '☘️', '☄️', '☂️', '⛈️', '🌤️', '🌥️', '🌦️', '🌧️', '🌨️', '🌩️', '🌪️', '🌫️', '🌬️',
  '🐦‍🔥', '🐻‍❄️', '🐈‍⬛', '🐕‍🦺', '🪶', '🪴', '🪸', '🪷', '🪻', '🪼', '🪽', '🫎', '🫏',
];

const EXTRA_FOOD = [
  '☕', '🍽️', '🌶️', '🫖', '🧋', '🫓', '🫔', '🫕', '🫒', '🫐', '🫑', '🫘', '🫗', '🫙', '🫚', '🫛', '🍋‍🟩', '🍄‍🟫',
];

const EXTRA_TRAVEL = [
  '✈️', '⛵', '⛴️', '⛰️', '⛱️', '🏟️', '🏗️', '🏘️', '🏚️', '🏛️', '🏜️', '🏝️', '🏞️', '🛣️', '🛤️', '🛳️', '🛰️', '🛎️', '🛏️', '🛋️',
  '🛺', '🛻', '🛼', '🛞', '🛟', '🛝', '🛖', '🪨', '🪵',
];

const EXTRA_ACTIVITIES = [
  '⚽', '⚾', '⛳', '⛸️', '⛷️', '⛹️', '🏋️', '🏌️', '🏎️', '🏍️', '🎖️', '🎗️', '🎟️', '🕹️', '♟️', '♠️', '♥️', '♦️', '♣️',
  '🪩', '🪅', '🪆', '🪡', '🪢', '🪄', '🪁', '🪀', '🪂', '🪃', '🤿', '🥌', '🛷',
];

const EXTRA_OBJECTS = [
  '⌚', '⌨️', '☎️', '✉️', '✂️', '✏️', '✒️', '⛏️', '⚒️', '⚔️', '⚙️', '⚖️', '⛓️', '⚰️', '⚱️', '🛡️', '🛏️',
  '🖥️', '🖨️', '🖱️', '🖲️', '🗜️', '🎞️', '📽️', '🕯️', '🗞️', '🏷️', '🗳️', '🗄️', '🗑️', '🗓️', '🗒️', '🗝️', '🛠️', '🗡️',
  '🩺', '🩹', '🩻', '🩼', '🪪', '🪫', '🪩', '🪞', '🪟', '🪠', '🪣', '🪥', '🫧', '🪬', '🧿', '🪙', '🪄', '🪅', '🪭', '🪮', '🪈', '🪇',
];

const EXTRA_SYMBOLS = [
  '✅', '❌', '❓', '❗', '‼️', '⁉️', '⚠️', '♻️', '✨', '⭐', '✳️', '✴️', '❇️', '‼️', '♾️', '☑️', '✔️', '✖️',
  '➕', '➖', '➗', '➰', '➿', '〽️', '©️', '®️', '™️', 'ℹ️', 'Ⓜ️', '🅰️', '🅱️', '🅾️', '🅿️', '🆘', '🆙', '🆒', '🆕', '🆓', '🆗',
  '0️⃣', '1️⃣', '2️⃣', '3️⃣', '4️⃣', '5️⃣', '6️⃣', '7️⃣', '8️⃣', '9️⃣', '#️⃣', '*️⃣', '🔟',
  '⬆️', '↗️', '➡️', '↘️', '⬇️', '↙️', '⬅️', '↖️', '↕️', '↔️', '↩️', '↪️', '⤴️', '⤵️', '▶️', '◀️', '⏸️', '⏹️', '⏺️', '⏭️', '⏮️',
  '☮️', '✝️', '☪️', '🕉️', '☸️', '✡️', '☯️', '☦️', '♈', '♉', '♊', '♋', '♌', '♍', '♎', '♏', '♐', '♑', '♒', '♓', '⛎',
  '♀️', '♂️', '⚧️', '⚕️', '☢️', '☣️', '⚛️', '⚜️', '🔱', '⭕', '🔴', '🟠', '🟡', '🟢', '🔵', '🟣', '🟤', '⚫', '⚪', '🟥', '🟧', '🟨', '🟩', '🟦', '🟪', '🟫', '⬛', '⬜',
];

const EXTRA_FLAGS = ['🏁', '🚩', '🎌', '🏴', '🏳️', '🏳️‍🌈', '🏳️‍⚧️', '🏴‍☠️', '🏴󠁧󠁢󠁥󠁮󠁧󠁿', '🏴󠁧󠁢󠁳󠁣󠁴󠁿', '🏴󠁧󠁢󠁷󠁬󠁳󠁿'];

// Scan official Unicode Emoji Presentation ranges dynamically (zero bloated string tables, 100% valid Unicode!)
const EMOJI_PRES_RE = /^\p{Emoji_Presentation}$/u;
const EMOJI_MOD_BASE_RE = /^\p{Emoji_Modifier_Base}/u;
const FITZPATRICK_RE = /[\u{1F3FB}-\u{1F3FF}]/gu;

function scanRanges(ranges, extras = []) {
  const seen = new Set();
  const out = [];
  const push = (e) => {
    if (!e || seen.has(e)) return;
    seen.add(e);
    out.push(e);
  };
  for (const [start, end] of ranges) {
    for (let cp = start; cp <= end; cp++) {
      const ch = String.fromCodePoint(cp);
      if (EMOJI_PRES_RE.test(ch)) push(ch);
    }
  }
  for (const e of extras) push(e);
  return out;
}

const SMILEYS_LIST = scanRanges([
  [0x1F600, 0x1F644],
  [0x1F910, 0x1F917],
  [0x1F920, 0x1F92F],
  [0x1F970, 0x1F97A],
  [0x1F9D0, 0x1F9D0],
  [0x1F479, 0x1F480],
  [0x1F48B, 0x1F48C],
  [0x1F493, 0x1F49F],
  [0x1F4A2, 0x1F4AF],
  [0x1F5A4, 0x1F5A4],
  [0x1F90D, 0x1F90E],
  [0x1F9E1, 0x1F9E1],
  [0x1FA75, 0x1FA77],
], EXTRA_SMILEYS);

const PEOPLE_LIST = scanRanges([
  [0x1F446, 0x1F450],
  [0x1F464, 0x1F478],
  [0x1F481, 0x1F487],
  [0x1F4AA, 0x1F4AA],
  [0x1F57A, 0x1F57A],
  [0x1F590, 0x1F596],
  [0x1F645, 0x1F64F],
  [0x1F6B4, 0x1F6B6],
  [0x1F6C0, 0x1F6C0],
  [0x1F90C, 0x1F90C],
  [0x1F90F, 0x1F90F],
  [0x1F918, 0x1F91F],
  [0x1F930, 0x1F93E],
  [0x1F9B4, 0x1F9BF],
  [0x1F9CD, 0x1F9DF],
  [0x1FAC0, 0x1FAC5],
  [0x1FAF0, 0x1FAF8],
], EXTRA_PEOPLE);

const NATURE_LIST = scanRanges([
  [0x1F300, 0x1F321],
  [0x1F330, 0x1F344],
  [0x1F400, 0x1F43F],
  [0x1F525, 0x1F525],
  [0x1F980, 0x1F9AF],
  [0x1FA90, 0x1FA90],
  [0x1FAB0, 0x1FABF],
  [0x1FACE, 0x1FACF],
], EXTRA_NATURE);

const FOOD_LIST = scanRanges([
  [0x1F345, 0x1F37F],
  [0x1F950, 0x1F96F],
  [0x1F9C0, 0x1F9CB],
  [0x1FAD0, 0x1FADF],
], EXTRA_FOOD);

const TRAVEL_LIST = scanRanges([
  [0x1F30D, 0x1F310],
  [0x1F3D4, 0x1F3F0],
  [0x1F5FB, 0x1F5FF],
  [0x1F680, 0x1F6C5],
  [0x1F6CE, 0x1F6FA],
  [0x1F9ED, 0x1F9F3],
  [0x1FA82, 0x1FA82],
], EXTRA_TRAVEL);

const ACTIVITIES_LIST = scanRanges([
  [0x1F380, 0x1F3D3],
  [0x1F3F8, 0x1F3F9],
  [0x1F93F, 0x1F94F],
  [0x1F9E7, 0x1F9E9],
  [0x1FA80, 0x1FA88],
], EXTRA_ACTIVITIES);

const OBJECTS_LIST = scanRanges([
  [0x1F392, 0x1F393],
  [0x1F451, 0x1F463],
  [0x1F484, 0x1F492],
  [0x1F4B0, 0x1F52E],
  [0x1F550, 0x1F567],
  [0x1F576, 0x1F579],
  [0x1F6AA, 0x1F6FF],
  [0x1F97B, 0x1F97F],
  [0x1F9E0, 0x1F9FF],
  [0x1FA70, 0x1FA7C],
  [0x1FA91, 0x1FAAC],
], EXTRA_OBJECTS);

const SYMBOLS_LIST = scanRanges([
  [0x1F170, 0x1F19A],
  [0x1F201, 0x1F251],
  [0x1F500, 0x1F54E],
  [0x1F6AB, 0x1F6BF],
  [0x1F7E0, 0x1F7F0],
  [0x231A, 0x27BF],
], EXTRA_SYMBOLS);

const FLAGS_LIST = Array.from(new Set([
  ...ISO_FLAG_CODES.filter((c) => /^[A-Z]{2}$/.test(c)).map(codeToFlag),
  ...EXTRA_FLAGS,
]));

export const ALL_EMOJI_CATEGORIES = [
  { id: 'smileys', label: 'İfadeler', icon: '😀', items: SMILEYS_LIST },
  { id: 'people', label: 'Kişiler', icon: '👋', items: PEOPLE_LIST },
  { id: 'nature', label: 'Doğa', icon: '🌿', items: NATURE_LIST },
  { id: 'food', label: 'Yiyecek', icon: '🍕', items: FOOD_LIST },
  { id: 'travel', label: 'Seyahat', icon: '✈️', items: TRAVEL_LIST },
  { id: 'activities', label: 'Aktivite', icon: '⚽', items: ACTIVITIES_LIST },
  { id: 'objects', label: 'Nesne', icon: '💡', items: OBJECTS_LIST },
  { id: 'symbols', label: 'Sembol', icon: '❤️', items: SYMBOLS_LIST },
  { id: 'flags', label: 'Bayrak', icon: '🇹🇷', items: FLAGS_LIST },
];

export const TOTAL_EMOJI_COUNT = ALL_EMOJI_CATEGORIES.reduce((acc, c) => acc + c.items.length, 0);

// Bilingual Turkish + English searchable dictionary & :shortcode autocomplete
export const EMOJI_KEYWORDS = [
  ['😀', 'gülümse mutlu smile happy grin'],
  ['😂', 'kahkaha gül ağla laugh lol haha'],
  ['🤣', 'kahkaha rofl lmao gül'],
  ['😊', 'utangaç gülümse blush smile'],
  ['😍', 'aşık kalp göz love heart eyes'],
  ['🥰', 'sevgi aşk kalp love adore'],
  ['😘', 'öpücük öp kiss love'],
  ['😎', 'havalı gözlük cool sunglasses'],
  ['🤩', 'yıldız harika star struck wow'],
  ['🥳', 'parti kutlama doğum günü party celebrate'],
  ['🤔', 'düşün merak think hmm'],
  ['🫡', 'selam asker salute respect'],
  ['🫠', 'eri utanç melt'],
  ['🫣', 'gizli bak peek'],
  ['😮', 'şaşkın wow oha surprised'],
  ['😢', 'üzgün ağla sad cry tear'],
  ['😭', 'ağla hüngür cry sob'],
  ['😤', 'sinir öfke hmph'],
  ['😡', 'kızgın öfkeli angry mad rage'],
  ['🤯', 'beyin patla şok mindblown'],
  ['😱', 'korku çığlık scream shock'],
  ['😴', 'uyku uykulu sleep zzz'],
  ['🤮', 'iğrenç kus vomit sick'],
  ['🤧', 'hasta hapşır sneeze cold'],
  ['🤡', 'palyaço clown'],
  ['👻', 'hayalet ghost'],
  ['💀', 'kafatası öl skull dead'],
  ['👽', 'uzaylı alien'],
  ['🤖', 'robot ai'],
  ['💩', 'kaka poop'],
  ['👍', 'beğen tamam ok like thumbsup evet'],
  ['👎', 'beğenme hayır dislike thumbsdown'],
  ['👏', 'alkış tebrik clap bravo'],
  ['🙌', 'yaşasın kutlama hooray'],
  ['🤝', 'el sıkış anlaşma handshake deal'],
  ['🙏', 'lütfen teşekkür dua pray thanks amin'],
  ['✌️', 'zafer barış peace victory'],
  ['🤞', 'şans umut luck fingers crossed'],
  ['👌', 'mükemmel süper ok perfect'],
  ['🫶', 'kalp el sevgi heart hands'],
  ['💪', 'güçlü kas spor muscle strong'],
  ['👋', 'merhaba selam güle güle wave hi bye'],
  ['👀', 'bak gözler eyes look'],
  ['🧠', 'beyin akıl brain'],
  ['❤️', 'kalp aşk sevgi heart love red'],
  ['🧡', 'turuncu kalp orange heart'],
  ['💛', 'sarı kalp yellow heart'],
  ['💚', 'yeşil kalp green heart'],
  ['💙', 'mavi kalp blue heart'],
  ['💜', 'mor kalp purple heart'],
  ['🖤', 'siyah kalp black heart'],
  ['🤍', 'beyaz kalp white heart'],
  ['💔', 'kırık kalp broken heart'],
  ['❤️‍🔥', 'yanan kalp ateşli aşk heart fire'],
  ['🔥', 'ateş alev efsane fire lit hot'],
  ['💯', 'yüz tam puan 100 hundred'],
  ['✨', 'parıltı yıldız sparkles magic'],
  ['⚡', 'şimşek hız enerji zap lightning'],
  ['🎉', 'kutlama konfeti parti tada party'],
  ['🎊', 'konfeti kutlama confetti'],
  ['🎈', 'balon doğum günü balloon'],
  ['🎁', 'hediye paket gift present'],
  ['🎂', 'pasta doğum günü cake birthday'],
  ['🚀', 'roket uzay fırlat rocket launch'],
  ['🌟', 'parlayan yıldız star glow'],
  ['⭐', 'yıldız star'],
  ['☀️', 'güneş yaz sun sunny'],
  ['🌙', 'ay gece hilal moon night'],
  ['🌈', 'gökkuşağı rainbow'],
  ['❄️', 'kar soğuk kış snow'],
  ['🌧️', 'yağmur bulut rain'],
  ['🌹', 'gül çiçek rose flower'],
  ['🌸', 'çiçek bahar blossom'],
  ['🍀', 'yonca şans clover luck'],
  ['🐱', 'kedi miyav cat'],
  ['🐶', 'köpek hav dog'],
  ['🐺', 'kurt bozkurt wolf'],
  ['🦁', 'aslan lion'],
  ['🦅', 'kartal eagle'],
  ['🦋', 'kelebek butterfly'],
  ['🐝', 'arı bal bee'],
  ['☕', 'kahve çay sıcak coffee tea'],
  ['🍵', 'çay yeşil çay tea'],
  ['🍕', 'pizza yemek food'],
  ['🍔', 'hamburger burger yemek'],
  ['🍟', 'patates fries'],
  ['🌮', 'taco'],
  ['🥙', 'dürüm döner kebap wrap'],
  ['🍰', 'pasta tatlı kek cake'],
  ['🍫', 'çikolata chocolate'],
  ['🍎', 'elma meyve apple'],
  ['🍉', 'karpuz yaz watermelon'],
  ['🍓', 'çilek strawberry'],
  ['⚽', 'futbol top maç football soccer'],
  ['🏀', 'basketbol basketball'],
  ['🎮', 'oyun konsol game gaming'],
  ['🎵', 'müzik nota şarkı music'],
  ['🎧', 'kulaklık müzik headphones'],
  ['🎬', 'film sinema movie'],
  ['🏆', 'kupa şampiyon birinci trophy win'],
  ['🥇', 'altın madalya birinci gold medal'],
  ['🚗', 'araba otomobil car'],
  ['✈️', 'uçak seyahat tatil plane travel'],
  ['🚢', 'gemi deniz ship'],
  ['🏠', 'ev yuva home house'],
  ['🕌', 'cami mosque'],
  ['💻', 'bilgisayar laptop kod computer'],
  ['📱', 'telefon mobil phone'],
  ['📷', 'kamera fotoğraf camera photo'],
  ['🔒', 'kilit gizli şifre lock secure'],
  ['🔓', 'açık kilit unlock'],
  ['🔑', 'anahtar şifre key'],
  ['🛡️', 'kalkan güvenlik shield security'],
  ['⚛️', 'atom kuantum quantum'],
  ['🧿', 'nazar boncuğu nazar evil eye'],
  ['💰', 'para altın zengin money'],
  ['💎', 'elmas mücevher diamond gem'],
  ['📌', 'iğne sabitle pin'],
  ['📍', 'konum yer location pin'],
  ['📎', 'ataç dosya ek paperclip'],
  ['📅', 'takvim tarih calendar'],
  ['⏰', 'saat alarm zaman clock time'],
  ['💡', 'fikir ampul idea bulb'],
  ['✅', 'onay tamam doğru check yes ok'],
  ['❌', 'iptal yanlış hayır cross no'],
  ['⚠️', 'uyarı dikkat warning alert'],
  ['❓', 'soru işareti question'],
  ['❗', 'ünlem dikkat exclamation'],
  ['🔔', 'zil bildirim bell notify'],
  ['🔕', 'sessiz bildirim kapalı mute'],
  ['🇹🇷', 'türkiye türk bayrak tr turkey'],
  ['🇦🇿', 'azerbaycan bayrak az azerbaijan'],
  ['🇨🇾', 'kıbrıs bayrak cy cyprus'],
  ['🇩🇪', 'almanya bayrak de germany'],
  ['🇺🇸', 'amerika abd bayrak us usa'],
  ['🇬🇧', 'ingiltere birleşik krallık uk gb'],
  ['🇫🇷', 'fransa bayrak fr france'],
  ['🇮🇹', 'italya bayrak it italy'],
  ['🇪🇸', 'ispanya bayrak es spain'],
  ['🇯🇵', 'japonya bayrak jp japan'],
  ['🇰🇷', 'kore güney kore kr korea'],
  ['🇵🇸', 'filistin bayrak ps palestine'],
  ['🏳️‍🌈', 'gökkuşağı bayrak pride'],
];

const KEYWORD_MAP = new Map(EMOJI_KEYWORDS);

export function applySkinTone(emoji, tone = '') {
  if (!emoji) return emoji;
  const base = emoji.replace(FITZPATRICK_RE, '');
  if (!tone) return base;
  // Don't modify multi-person ZWJ family/couple sequences
  if (base.includes('\u200D')) return base;
  const cleanFirst = base.replace(/\uFE0F/g, '');
  if (!EMOJI_MOD_BASE_RE.test(cleanFirst)) return base;
  const firstCp = String.fromCodePoint(cleanFirst.codePointAt(0));
  return firstCp + tone;
}

export function searchEmojis(query, maxResults = 96) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return [];
  const results = [];
  const seen = new Set();
  for (const [emoji, kw] of EMOJI_KEYWORDS) {
    if (kw.includes(q) || emoji === q) {
      if (!seen.has(emoji)) {
        seen.add(emoji);
        results.push(emoji);
        if (results.length >= maxResults) return results;
      }
    }
  }
  // Also match category names (e.g., "bayrak", "doğa", "yiyecek", "spor")
  for (const cat of ALL_EMOJI_CATEGORIES) {
    if (cat.label.toLowerCase().includes(q) || cat.id.includes(q)) {
      for (const e of cat.items) {
        if (!seen.has(e)) {
          seen.add(e);
          results.push(e);
          if (results.length >= maxResults) return results;
        }
      }
    }
  }
  return results;
}

/**
 * Detects a trailing `:shortcode` token before the cursor (e.g., "selam :kalp")
 * and returns matching emoji suggestions for instant WhatsApp/Discord-style autocomplete.
 */
export function matchEmojiShortcode(textBeforeCursor) {
  const str = String(textBeforeCursor || '');
  const m = /(?:^|\s):([a-zA-ZçğıöşüÇĞİÖŞÜ0-9_]{2,20})$/.exec(str);
  if (!m) return null;
  const token = m[1].toLowerCase();
  const matches = searchEmojis(token, 8).map((emoji) => ({
    emoji,
    hint: (KEYWORD_MAP.get(emoji) || '').split(' ')[0] || token,
  }));
  if (!matches.length) return null;
  return {
    token,
    replaceLength: m[1].length + 1, // includes leading ':'
    matches,
  };
}

const SINGLE_EMOJI_CHECK_RE = /^(?:\p{Extended_Pictographic}|\p{Regional_Indicator}|\p{Emoji_Modifier}|[#*0-9]\uFE0F?\u20E3|[\u200D\uFE0E\uFE0F\u20E3\u{E0020}-\u{E007F}])+$/u;
const HAS_CORE_RE = /(?:\p{Extended_Pictographic}|\p{Regional_Indicator}{2}|[#*0-9]\uFE0F?\u20E3)/u;
const SEG = typeof Intl !== 'undefined' && Intl.Segmenter ? new Intl.Segmenter('en', { granularity: 'grapheme' }) : null;

/**
 * Returns count of standalone emojis if the entire message consists ONLY of 1..3 emojis
 * (for WhatsApp jumbo-emoji rendering), or 0 if it contains any regular text or > 3 emojis.
 */
export function countStandaloneEmojis(rawText) {
  const clean = String(rawText || '').trim();
  if (!clean || clean.length > 48) return 0;
  if (/[a-zA-Z0-9ğüşıöçĞÜŞİÖÇ<>]/.test(clean.replace(/[#*0-9]\uFE0F?\u20E3/gu, ''))) return 0;
  const parts = SEG
    ? Array.from(SEG.segment(clean), (s) => s.segment).filter((g) => g.trim().length > 0)
    : Array.from(clean).filter((g) => g.trim().length > 0);
  if (parts.length === 0 || parts.length > 3) return 0;
  for (const g of parts) {
    if (!HAS_CORE_RE.test(g) || !SINGLE_EMOJI_CHECK_RE.test(g)) return 0;
  }
  return parts.length;
}
