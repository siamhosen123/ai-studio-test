// Pure JavaScript RFC 1321 compliant MD5 and HMAC-MD5 implementation
// 100% portable across Node.js, Cloudflare Workers, Pages Functions, Browsers & Edge Runtimes
function md5(input) {
  let bytes;
  if (typeof input === 'string') {
    bytes = new TextEncoder().encode(input);
  } else if (input instanceof Uint8Array || (typeof Buffer !== 'undefined' && Buffer.isBuffer(input))) {
    bytes = input;
  } else {
    bytes = new TextEncoder().encode(String(input));
  }

  function safeAdd(x, y) {
    const lsw = (x & 0xffff) + (y & 0xffff);
    const msw = (x >> 16) + (y >> 16) + (lsw >> 16);
    return (msw << 16) | (lsw & 0xffff);
  }
  function bitRol(num, cnt) {
    return (num << cnt) | (num >>> (32 - cnt));
  }
  function md5cmn(q, a, b, x, s, t) {
    return safeAdd(bitRol(safeAdd(safeAdd(a, q), safeAdd(x, t)), s), b);
  }
  function md5ff(a, b, c, d, x, s, t) { return md5cmn((b & c) | (~b & d), a, b, x, s, t); }
  function md5gg(a, b, c, d, x, s, t) { return md5cmn((b & d) | (c & ~d), a, b, x, s, t); }
  function md5hh(a, b, c, d, x, s, t) { return md5cmn(b ^ c ^ d, a, b, x, s, t); }
  function md5ii(a, b, c, d, x, s, t) { return md5cmn(c ^ (b | ~d), a, b, x, s, t); }

  const nWords = (((bytes.length + 8) >> 6) + 1) * 16;
  const x = new Int32Array(nWords);
  for (let i = 0; i < bytes.length; i++) {
    x[i >> 2] |= (bytes[i] & 0xff) << ((i % 4) * 8);
  }
  x[bytes.length >> 2] |= 0x80 << ((bytes.length % 4) * 8);
  const bitLength = bytes.length * 8;
  x[nWords - 2] = bitLength & 0xffffffff;
  x[nWords - 1] = Math.floor(bitLength / 0x100000000);

  let a = 1732584193;
  let b = -271733879;
  let c = -1732584194;
  let d = 271733878;

  for (let i = 0; i < nWords; i += 16) {
    const olda = a, oldb = b, oldc = c, oldd = d;
    a = md5ff(a, b, c, d, x[i], 7, -680876936);
    d = md5ff(d, a, b, c, x[i + 1], 12, -389564586);
    c = md5ff(c, d, a, b, x[i + 2], 17, 606105819);
    b = md5ff(b, c, d, a, x[i + 3], 22, -1044525330);
    a = md5ff(a, b, c, d, x[i + 4], 7, -176418897);
    d = md5ff(d, a, b, c, x[i + 5], 12, 1200080426);
    c = md5ff(c, d, a, b, x[i + 6], 17, -1473231341);
    b = md5ff(b, c, d, a, x[i + 7], 22, -45705983);
    a = md5ff(a, b, c, d, x[i + 8], 7, 1770035416);
    d = md5ff(d, a, b, c, x[i + 9], 12, -1958414417);
    c = md5ff(c, d, a, b, x[i + 10], 17, -42063);
    b = md5ff(b, c, d, a, x[i + 11], 22, -1990404162);
    a = md5ff(a, b, c, d, x[i + 12], 7, 1804603682);
    d = md5ff(d, a, b, c, x[i + 13], 12, -40341101);
    c = md5ff(c, d, a, b, x[i + 14], 17, -1502002290);
    b = md5ff(b, c, d, a, x[i + 15], 22, 1236535329);

    a = md5gg(a, b, c, d, x[i + 1], 5, -165796510);
    d = md5gg(d, a, b, c, x[i + 6], 9, -1069501632);
    c = md5gg(c, d, a, b, x[i + 11], 14, 643717713);
    b = md5gg(b, c, d, a, x[i], 20, -373897302);
    a = md5gg(a, b, c, d, x[i + 5], 5, -701558691);
    d = md5gg(d, a, b, c, x[i + 10], 9, 38016083);
    c = md5gg(c, d, a, b, x[i + 15], 14, -660478335);
    b = md5gg(b, c, d, a, x[i + 4], 20, -405537848);
    a = md5gg(a, b, c, d, x[i + 9], 5, 568446438);
    d = md5gg(d, a, b, c, x[i + 14], 9, -1019803690);
    c = md5gg(c, d, a, b, x[i + 3], 14, -187363961);
    b = md5gg(b, c, d, a, x[i + 8], 20, 1163531501);
    a = md5gg(a, b, c, d, x[i + 13], 5, -1444681467);
    d = md5gg(d, a, b, c, x[i + 2], 9, -51403784);
    c = md5gg(c, d, a, b, x[i + 7], 14, 1735328473);
    b = md5gg(b, c, d, a, x[i + 12], 20, -1926607734);

    a = md5hh(a, b, c, d, x[i + 5], 4, -378558);
    d = md5hh(d, a, b, c, x[i + 8], 11, -2022574463);
    c = md5hh(c, d, a, b, x[i + 11], 16, 1839030562);
    b = md5hh(b, c, d, a, x[i + 14], 23, -35309556);
    a = md5hh(a, b, c, d, x[i + 1], 4, -1530992060);
    d = md5hh(d, a, b, c, x[i + 4], 11, 1272893353);
    c = md5hh(c, d, a, b, x[i + 7], 16, -155497632);
    b = md5hh(b, c, d, a, x[i + 10], 23, -1094730640);
    a = md5hh(a, b, c, d, x[i + 13], 4, 681279174);
    d = md5hh(d, a, b, c, x[i], 11, -358537222);
    c = md5hh(c, d, a, b, x[i + 3], 16, -722521979);
    b = md5hh(b, c, d, a, x[i + 6], 23, 76029189);
    a = md5hh(a, b, c, d, x[i + 9], 4, -640364487);
    d = md5hh(d, a, b, c, x[i + 12], 11, -421815835);
    c = md5hh(c, d, a, b, x[i + 15], 16, 530742520);
    b = md5hh(b, c, d, a, x[i + 2], 23, -995338651);

    a = md5ii(a, b, c, d, x[i], 6, -198630844);
    d = md5ii(d, a, b, c, x[i + 7], 10, 1126891415);
    c = md5ii(c, d, a, b, x[i + 14], 15, -1416354905);
    b = md5ii(b, c, d, a, x[i + 5], 21, -57434055);
    a = md5ii(a, b, c, d, x[i + 12], 6, 1700485571);
    d = md5ii(d, a, b, c, x[i + 3], 10, -1894986606);
    c = md5ii(c, d, a, b, x[i + 10], 15, -1051523);
    b = md5ii(b, c, d, a, x[i + 1], 21, -2054922799);
    a = md5ii(a, b, c, d, x[i + 8], 6, 1873313359);
    d = md5ii(d, a, b, c, x[i + 15], 10, -30611744);
    c = md5ii(c, d, a, b, x[i + 6], 15, -1560198380);
    b = md5ii(b, c, d, a, x[i + 13], 21, 1309151649);
    a = md5ii(a, b, c, d, x[i + 4], 6, -145523070);
    d = md5ii(d, a, b, c, x[i + 11], 10, -1120210379);
    c = md5ii(c, d, a, b, x[i + 2], 15, 718787259);
    b = md5ii(b, c, d, a, x[i + 9], 21, -343485551);

    a = safeAdd(a, olda);
    b = safeAdd(b, oldb);
    c = safeAdd(c, oldc);
    d = safeAdd(d, oldd);
  }

  const out = new Uint8Array(16);
  const words = [a, b, c, d];
  for (let i = 0; i < 16; i++) {
    out[i] = (words[i >> 2] >> ((i % 4) * 8)) & 0xff;
  }
  return out;
}

function md5Hex(input) {
  const bytes = md5(input);
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function hmacMd5(key, message) {
  let kBytes = typeof key === 'string' ? new TextEncoder().encode(key) : (key instanceof Uint8Array ? key : Buffer.from(key));
  let mBytes = typeof message === 'string' ? new TextEncoder().encode(message) : (message instanceof Uint8Array ? message : Buffer.from(message));
  if (kBytes.length > 64) {
    kBytes = md5(kBytes);
  }
  const kPad = new Uint8Array(64);
  kPad.set(kBytes);

  const oKeyPad = new Uint8Array(64);
  const iKeyPad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    oKeyPad[i] = kPad[i] ^ 0x5c;
    iKeyPad[i] = kPad[i] ^ 0x36;
  }

  const innerMsg = new Uint8Array(64 + mBytes.length);
  innerMsg.set(iKeyPad, 0);
  innerMsg.set(mBytes, 64);
  const innerHash = md5(innerMsg);

  const outerMsg = new Uint8Array(64 + 16);
  outerMsg.set(oKeyPad, 0);
  outerMsg.set(innerHash, 64);
  return md5(outerMsg);
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function getRandomHex(len = 16) {
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    const bytes = new Uint8Array(len);
    crypto.getRandomValues(bytes);
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  }
  let s = '';
  for (let i = 0; i < len * 2; i++) s += Math.floor(Math.random() * 16).toString(16);
  return s;
}

const SECRET_KEY_DEFAULT_B64 = 'NzZpUmwwN3MweFNOOWpxbUVXQXQ3OUVCSlp1bElRSXNWNjRGWnIyTw==';
const MODERN_USER_AGENT = 'com.community.mbox.in/50020130 (Linux; U; Android 14; en_IN; Pixel 8; Build/UD1A.230803.041; Cronet/145.0.7582.0)';
const WEB_USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const BOOTSTRAP_URL = 'https://apig.inmoviebox.com/wefeed-mobile-bff/tab/ranking-list?tabId=0&categoryType=4516404531735022304&page=1&perPage=1';
const NATIVE_API_BASE = 'https://api3.aoneroom.com';
const H5_API = 'https://h5-api.aoneroom.com';

const DEFAULT_BOOTSTRAP_TOKEN = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1aWQiOjM0NjAxNDA0MzgyNjk3MTY4NjQsImV4cCI6MTgwMTk3ODU1NywiaWF0IjoxNzk0MjAyMjU3fQ.tSv09S1MYBgQe4NnlsRzk7OrYoHG5KZqL9nAIrvxag0';
let cachedToken = DEFAULT_BOOTSTRAP_TOKEN;
let tokenExpiry = 1801978557000; // Verified valid until February 2027
let cachedH5Domain = 'https://mzfi.me';
let h5DomainExpiry = 0;

function b64decode(s) {
  let str = s.replace(/-/g, '+').replace(/_/g, '/');
  str += '='.repeat((4 - (str.length % 4)) % 4);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(str, 'base64');
  }
  const bin = atob(str);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

function getSecretBytes() {
  const inner = typeof Buffer !== 'undefined'
    ? Buffer.from(b64decode(SECRET_KEY_DEFAULT_B64)).toString('utf-8')
    : new TextDecoder().decode(b64decode(SECRET_KEY_DEFAULT_B64));
  return b64decode(inner);
}

function buildCanonicalString(method, accept, contentType, urlStr, bodyStr, timestamp) {
  const u = new URL(urlStr);
  const path = u.pathname || '/';
  let canonicalUrl = path;
  if (u.search && u.search.length > 1) {
    const params = [...u.searchParams.entries()];
    params.sort((a, b) => a[0].localeCompare(b[0]));
    canonicalUrl = `${path}?${params.map(([k, v]) => `${k}=${v}`).join('&')}`;
  }
  let bodyLength = '';
  let bodyHash = '';
  if (bodyStr) {
    const buf = new TextEncoder().encode(bodyStr);
    bodyLength = String(buf.length);
    bodyHash = md5Hex(buf.subarray(0, 102400));
  }
  return [
    method.toUpperCase(),
    accept || '',
    contentType || '',
    bodyLength,
    String(timestamp),
    bodyHash,
    canonicalUrl
  ].join('\n');
}

function generateXTrSignature(method, accept, contentType, urlStr, bodyStr, timestamp) {
  const canonical = buildCanonicalString(method, accept, contentType, urlStr, bodyStr, timestamp);
  const key = getSecretBytes();
  const digest = bytesToBase64(hmacMd5(key, new TextEncoder().encode(canonical)));
  return `${timestamp}|2|${digest}`;
}

function generateXClientToken(timestamp) {
  const tsStr = String(timestamp);
  const reversed = tsStr.split('').reverse().join('');
  const hash = md5Hex(reversed);
  return `${tsStr},${hash}`;
}

function generateClientInfo(deviceId) {
  return JSON.stringify({
    package_name: 'com.community.mbox.in',
    version_name: '4.0.03.0920.03',
    version_code: 50020130,
    os: 'android',
    os_version: '14',
    device_id: deviceId,
    install_store: 'official',
    gaid: '1b2212c1-dadf-43c3-a0c8-bd6ce48ae22d',
    brand: 'Google',
    model: 'Pixel 8',
    system_language: 'en',
    net: 'NETWORK_WIFI',
    region: 'IN',
    timezone: 'Asia/Calcutta',
    sp_code: ''
  });
}

function buildAuthHeaders(method, url, bodyStr = null, token = null, deviceId = null) {
  const ts = Date.now();
  const devId = deviceId || getRandomHex(16);
  const headers = {
    'user-agent': MODERN_USER_AGENT,
    'accept': 'application/json',
    'content-type': 'application/json',
    'connection': 'keep-alive',
    'x-client-token': generateXClientToken(ts),
    'x-tr-signature': generateXTrSignature(method, 'application/json', 'application/json', url, bodyStr, ts),
    'x-client-info': generateClientInfo(devId),
    'x-client-status': '0'
  };
  if (token) {
    headers['authorization'] = `Bearer ${token}`;
  }
  return headers;
}

export async function getBootstrapToken(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedToken && now < tokenExpiry) {
    return cachedToken;
  }
  try {
    const devId = getRandomHex(16);
    const headers = buildAuthHeaders('GET', BOOTSTRAP_URL, null, null, devId);
    const res = await fetch(BOOTSTRAP_URL, { headers, signal: AbortSignal.timeout(6000) });
    const xUser = res.headers.get('x-user');
    if (!xUser) throw new Error('Missing x-user token header in bootstrap response');
    const parsed = JSON.parse(xUser);
    cachedToken = parsed.token;
    tokenExpiry = now + 3600 * 1000; // Cache 1 hour
    return cachedToken;
  } catch (err) {
    console.error('[Cyntria CDN Auth] Bootstrap token error:', err.message);
    return cachedToken || DEFAULT_BOOTSTRAP_TOKEN;
  }
}

export async function getH5PlayerDomain(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedH5Domain && now < h5DomainExpiry) {
    return cachedH5Domain;
  }
  try {
    const res = await fetch(`${H5_API}/wefeed-h5api-bff/media-player/get-domain`, {
      headers: { 'User-Agent': WEB_USER_AGENT, 'X-Client-Type': 'h5' },
      signal: AbortSignal.timeout(4000)
    });
    if (res.ok) {
      const data = await res.json();
      if (data?.data) {
        cachedH5Domain = data.data.replace(/\/+$/, '');
        h5DomainExpiry = now + 1800 * 1000; // 30 min
        return cachedH5Domain;
      }
    }
  } catch (e) {
    console.warn('[Cyntria CDN] Domain discovery failed, using default:', cachedH5Domain);
  }
  return cachedH5Domain || 'https://mzfi.me';
}

export async function searchCyntriaStream(keyword, page = 1, perPage = 10) {
  try {
    const token = await getBootstrapToken();
    if (!token) {
      globalThis.__lastSearchError = 'No token from getBootstrapToken';
      return [];
    }
    const searchUrl = `${NATIVE_API_BASE}/wefeed-mobile-bff/subject-api/search`;
    const bodyStr = JSON.stringify({ keyword, page, perPage });
    const headers = buildAuthHeaders('POST', searchUrl, bodyStr, token);
    const res = await fetch(searchUrl, {
      method: 'POST',
      headers,
      body: bodyStr,
      signal: AbortSignal.timeout(8000)
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      globalThis.__lastSearchError = `Search HTTP ${res.status}: ${txt.slice(0, 200)}`;
      return [];
    }
    const json = await res.json();
    return json?.data?.items || json?.data?.list || [];
  } catch (err) {
    console.error('[Cyntria CDN Search Error]:', err.message);
    globalThis.__lastSearchError = `Search Exception: ${err.message}`;
    return [];
  }
}

export async function getCyntriaSubjectDetail(subjectId) {
  try {
    const token = await getBootstrapToken();
    if (!token) return null;
    const url = `${NATIVE_API_BASE}/wefeed-mobile-bff/subject-api/get?subjectId=${subjectId}`;
    const headers = buildAuthHeaders('GET', url, null, token);
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(8000) });
    if (!res.ok) return null;
    const json = await res.json();
    return json?.data || null;
  } catch (err) {
    console.error('[Cyntria CDN Detail Error]:', err.message);
    return null;
  }
}

// Known title aliases (e.g. Japanese anime names to English names & adult hentai titles)
const TITLE_ALIASES = {
  'hells paradise': ['hells paradise', 'jigokuraku'],
  'jigokuraku': ['hells paradise', 'jigokuraku'],
  'attack on titan': ['attack on titan', 'shingeki no kyojin', 'aot'],
  'demon slayer': ['demon slayer', 'kimetsu no yaiba'],
  'my hero academia': ['my hero academia', 'boku no hero academia', 'mha'],
  'jujutsu kaisen': ['jujutsu kaisen', 'jjk'],
  'solo leveling': ['solo leveling', 'ore dake level up na ken'],
  'chainsaw man': ['chainsaw man'],
  'bleach': ['bleach'],
  'one piece': ['one piece'],
  'naruto': ['naruto'],
  'pokemon': ['pokemon', 'poketto monsuta'],
  'adam s sweet agony': ['adam s sweet agony', 'adams sweet agony', 'sweet agony', 'adam sweet agony'],
  'adams sweet agony': ['adams sweet agony', 'adam s sweet agony', 'sweet agony', 'adam sweet agony'],
  'sweet agony': ['adams sweet agony', 'adam s sweet agony', 'sweet agony'],
  'overflow': ['overflow'],
  'tramp stamp': ['tramp stamp', 'swamp stamp'],
  'swamp stamp': ['swamp stamp', 'tramp stamp'],
  'redo of healer': ['redo of healer', 'kaifuku jutsushi no yarinaoshi'],
  'high school dxd': ['high school dxd', 'dxd'],
  'joshiochi': ['joshiochi', 'what she fell on was the tip of my dick', '2 kai kara onnanoko ga futtekita'],
  'kuroinu': ['kuroinu', 'kuroinu kedakaki seijo wa hakudaku ni somaru']
};

function normalizeTitleForMatch(str) {
  return (str || '')
    .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/\[(?:hindi|english|telugu|tamil|dual audio|dub)\]/gi, '')
    .replace(/\b(?:season\s*\d+|part\s*\d+|cour\s*\d+)\b/gi, '')
    .replace(/[^\w\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function isStrictTitleMatch(queryTitle, candidateTitle) {
  const normQ = normalizeTitleForMatch(queryTitle);
  const normC = normalizeTitleForMatch(candidateTitle);
  if (!normQ || !normC) return false;
  if (normQ === normC || normC.includes(normQ) || normQ.includes(normC)) return true;

  // Check aliases
  for (const [key, aliases] of Object.entries(TITLE_ALIASES)) {
    if (normQ.includes(key)) {
      for (const al of aliases) {
        if (normC.includes(al)) return true;
      }
    }
  }

  // Token match: check if all significant words in query exist in candidate
  const qWords = normQ.split(' ').filter(w => w.length > 2);
  if (qWords.length > 0) {
    const matchCount = qWords.filter(w => normC.includes(w)).length;
    if (matchCount === qWords.length) return true;
    if (qWords.length >= 3 && matchCount >= qWords.length - 1) return true;
  }
  return false;
}

export async function getCyntriaStream({
  title,
  year,
  season = 1,
  episode = 1,
  isMovie = true,
  proxyHost = 'localhost:5055',
  audio = 'sub',
  selectedAudio = '',
  isAnime = false,
  absEp = null,
  relEp = null
}) {
  try {
    const cleanTitle = (title || '')
      .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
      .replace(/[^\w\s-]/gi, ' ').trim();
    const isHindiReq = Boolean(
      audio === 'hin' || audio === 'hindi' ||
      (selectedAudio && selectedAudio.toLowerCase().includes('hindi'))
    );
    const isJpnReq = Boolean(
      audio === 'jpn' || audio === 'sub' ||
      (selectedAudio && (selectedAudio.toLowerCase().includes('japan') || selectedAudio.toLowerCase().includes('sub') || (isAnime && selectedAudio.toLowerCase().includes('original'))))
    );
    const isEngReq = Boolean(
      audio === 'eng' || (audio === 'dub' && !isHindiReq) ||
      (selectedAudio && selectedAudio.toLowerCase().includes('english'))
    );

    console.log(`[Cyntria CDN Engine] Searching for "${cleanTitle}" (${isMovie ? 'Movie' : `S${season}E${episode}`}, Audio: ${selectedAudio || audio})...`);

    // 1. Search for title
    let items = [];
    if (isHindiReq) {
      items = await searchCyntriaStream(`${cleanTitle} Hindi`, 1, 10);
    }
    if (!items || !items.length) {
      items = await searchCyntriaStream(cleanTitle, 1, 10);
    }
    if (!items.length) {
      // Retry with simplified title or alias
      const norm = normalizeTitleForMatch(cleanTitle);
      let aliasQuery = null;
      for (const [k, list] of Object.entries(TITLE_ALIASES)) {
        if (norm.includes(k)) {
          aliasQuery = list.find(a => a !== k);
          break;
        }
      }
      const fallbackQuery = aliasQuery || cleanTitle.split(' ')[0];
      if (fallbackQuery && fallbackQuery.length > 2) {
        items = await searchCyntriaStream(fallbackQuery, 1, 10);
      }
    }
    if (!items.length) {
      console.log(`[Cyntria CDN Engine] No results found for "${cleanTitle}"`);
      return null;
    }

    // 2. Strict Title Matching Filter (Completely eliminates false positives like Naruto for Hell's Paradise!)
    const validItems = items.filter(it => {
      if (it.subjectType === 6) return false;
      const t = (it.title || '').toLowerCase();
      if (/\\b(?:theme|ost|teaser|trailer|extended theme|bgm|soundtrack)\\b/i.test(t)) return false;
      return true;
    });
    const matchingItems = validItems.filter(it => isStrictTitleMatch(cleanTitle, it.title));
    if (matchingItems.length === 0) {
      console.log(`[Cyntria CDN Engine] No candidate matched title "${cleanTitle}" among:`, items.map(i => i.title));
      return null;
    }

    // 3. Audio & Subject Type Sorting
    const targetType = isMovie ? 1 : 2;
    const typeMatching = matchingItems.filter(it => it.subjectType === targetType || !it.subjectType);
    const candidatePool = typeMatching.length > 0 ? typeMatching : matchingItems;

    // Prioritize candidates based on user's selected language
    candidatePool.sort((a, b) => {
      const aHindi = /\[hindi\]/i.test(a.title);
      const bHindi = /\[hindi\]/i.test(b.title);
      if (isHindiReq) {
        if (aHindi && !bHindi) return -1;
        if (!aHindi && bHindi) return 1;
      } else {
        // Japanese / English / Original: ANY non-Hindi candidate MUST come before a [Hindi] candidate!
        if (!aHindi && bHindi) return -1;
        if (aHindi && !bHindi) return 1;

        if (isEngReq) {
          const aEng = /\[(?:english|dub)\]|\(english\)/i.test(a.title);
          const bEng = /\[(?:english|dub)\]|\(english\)/i.test(b.title);
          if (aEng && !bEng) return -1;
          if (!aEng && bEng) return 1;
        } else if (isJpnReq || (isAnime && !isEngReq && !isHindiReq)) {
          const aEng = /\[(?:english|dub)\]|\(english\)/i.test(a.title);
          const bEng = /\[(?:english|dub)\]|\(english\)/i.test(b.title);
          if (!aEng && bEng) return -1;
          if (aEng && !bEng) return 1;
        }
      }

      // Exact title match priority (e.g. "Bleach" over "Bleach TYBW", "Pokémon" over "Pokémon Master Journeys", "Naruto" over "Naruto Shippuden")
      const normA = normalizeTitleForMatch(a.title);
      const normB = normalizeTitleForMatch(b.title);
      const normQ = normalizeTitleForMatch(cleanTitle);
      const aIsExact = normA === normQ;
      const bIsExact = normB === normQ;
      if (aIsExact && !bIsExact) return -1;
      if (!aIsExact && bIsExact) return 1;

      // Release Year match priority (e.g. Dune 2024 vs Dune 2021 vs Dune 1984)
      if (year) {
        const targetYear = String(year).trim().slice(0, 4);
        const aYear = String(a.releaseDate || a.year || '').trim().slice(0, 4);
        const bYear = String(b.releaseDate || b.year || '').trim().slice(0, 4);
        if (targetYear) {
          const aMatch = aYear === targetYear;
          const bMatch = bYear === targetYear;
          if (aMatch && !bMatch) return -1;
          if (!aMatch && bMatch) return 1;
        }
      }

      // Title Subtitle differentiation: "Bleach [Hindi]" vs "Bleach: Thousand-Year Blood War [Hindi]", "Pokémon" vs "Pokémon Journeys"
      const aIsSubtitle = /thousand|blood\s*war|journeys|horizons|origins|concierge|sun\s*&\s*moon|ultra|arceus|evolutions/i.test(a.title);
      const bIsSubtitle = /thousand|blood\s*war|journeys|horizons|origins|concierge|sun\s*&\s*moon|ultra|arceus|evolutions/i.test(b.title);
      const qHasSubtitle = /thousand|blood\s*war|journeys|horizons|origins|concierge|sun\s*&\s*moon|ultra|arceus|evolutions/i.test(cleanTitle);
      if (!qHasSubtitle && Number(season) === 1) {
        if (!aIsSubtitle && bIsSubtitle) return -1;
        if (aIsSubtitle && !bIsSubtitle) return 1;
      } else if (Number(season) > 1 || qHasSubtitle) {
        if (aIsSubtitle && !bIsSubtitle) return -1;
        if (!aIsSubtitle && bIsSubtitle) return 1;
      }

      return 0;
    });

    // If Hindi Dub was strictly requested, verify if a Hindi candidate exists
    const hasHindiCandidate = candidatePool.some(it => /\[hindi\]/i.test(it.title));
    if (isHindiReq && !hasHindiCandidate) {
      if (isAnime) {
        console.log(`[Cyntria CDN Engine] Hindi Dub not available for anime "${cleanTitle}" in Cyntria CDN (will fall back to AnimeSalt/WatchAnimeWorld)`);
        return {
          success: false,
          isDubMissing: true,
          message: 'This dub is not available'
        };
      } else {
        // FOR MOVIES AND TV SERIES (Hollywood / English):
        // NEVER fail with isDubMissing! Gracefully fall back to Original Audio so the movie PLAYS!
        console.log(`[Cyntria CDN Engine] Hindi Dub not available for movie "${cleanTitle}", seamlessly falling back to Original Audio`);
      }
    }

    // For Anime: If English Dub was strictly requested, verify if an English candidate exists
    if (isAnime && isEngReq) {
      const normQ = normalizeTitleForMatch(cleanTitle);
      const hasEngCandidate = candidatePool.some(it => 
        /\[(?:english|dub)\]|\(english\)/i.test(it.title) ||
        normalizeTitleForMatch(it.title) === normQ
      );
      if (!hasEngCandidate) {
        console.log(`[Cyntria CDN Engine] English Dub not available in Cyntria CDN for anime "${cleanTitle}"`);
        return {
          success: false,
          isDubMissing: true,
          message: 'This dub is not available'
        };
      }
    }

    const domain = await getH5PlayerDomain();
    const proto = (/:\d+$/.test(proxyHost) || /^\d+\.\d+\.\d+\.\d+/.test(proxyHost) || proxyHost.includes('localhost') || proxyHost.includes('127.0.0.1')) ? 'http' : 'https';

    // Helper: format qualities map
    function formatQualities(rawStreams, detailPath, isH5 = true) {
      const qualities = {};
      const referer = isH5 ? `${domain}/spa/videoPlayPage/movies/${detailPath}` : '';
      for (const st of rawStreams) {
        const rawUrl = st.url || st.resourceLink || st.downloadUrl;
        if (!rawUrl) continue;
        // Strictly reject dummy filler placeholder video (Laurel & Hardy)
        if (
          rawUrl.includes('d738c22b30955ecebf7b371aff7b50a1') ||
          rawUrl.includes('79651cd0c0809d169ad5b24396931872') ||
          rawUrl.includes('5b192874044ea4f456be56de70c86da0') ||
          rawUrl.includes('92b15c7eee3f1b8c85d5ebb4955041ef')
        ) {
          console.warn('[Cyntria CDN] Discarded dummy placeholder video!');
          continue;
        }
        // Skip dummy/notice clips (< 2 MB)
        const size = parseInt(st.size || st.size_bytes || '0', 10);
        if (size > 0 && size < 2000000) continue;
        const resLabel = st.resolution ? String(st.resolution).replace('p', '') : (st.resolutions ? String(st.resolutions).split(',')[0] : '720');
        const qKey = resLabel || '720';
        const refQuery = referer ? `&ref=${encodeURIComponent(referer)}` : '';
        qualities[qKey] = {
          type: 'mp4',
          codec: st.codecName || 'h264',
          size: size ? String(size) : '',
          rawUrl,
          referer,
          url: `${proto}://${proxyHost}/api/stream-proxy?url=${encodeURIComponent(rawUrl)}${refQuery}`
        };
      }
      return qualities;
    }

    const isHellsParadise = /hells?\s*paradise|jigokuraku/i.test(cleanTitle);

    // Try candidates in pool
    for (const item of candidatePool) {
      const isCandidateHindi = /\[hindi\]/i.test(item.title);
      // If user specifically requested Japanese/Original and this candidate is marked [Hindi], skip if other candidates exist
      if (isJpnReq && isCandidateHindi && candidatePool.some(c => !/\[hindi\]/i.test(c.title))) {
        continue;
      }
      // If user specifically requested Hindi and this candidate is NOT [Hindi], skip
      if (isHindiReq && !isCandidateHindi) {
        continue;
      }
      // If user did NOT request Hindi (e.g. Japanese, English, Original), NEVER pick a [Hindi] candidate if non-Hindi candidates exist!
      if (!isHindiReq && isCandidateHindi && candidatePool.some(c => !/\[hindi\]/i.test(c.title))) {
        continue;
      }

      const subjectId = item.subjectId;
      let detailPath = item.detailPath;
      if (!detailPath && item.detailUrl) {
        const m = item.detailUrl.match(/\/detail\/([^\/?#]+)/);
        if (m) detailPath = m[1];
      }
      if (!detailPath) {
        detailPath = `${cleanTitle.toLowerCase().replace(/\s+/g, '-')}-${subjectId}`;
      }

      console.log(`[Cyntria CDN Engine] Probing candidate "${item.title}" [${subjectId}] (slug: ${detailPath})...`);

      // Determine season and episode combinations to probe
      const attempts = [];
      if (isMovie) {
        attempts.push({ se: 0, ep: 0 });
      } else {
        const s = Number(season) || 1;
        const e = Number(episode) || 1;
        const aEp = Number(absEp) || 0;
        const rEp = Number(relEp) || 0;

        const candidatePairs = [
          // 1. Direct requested season & episode
          { se: s, ep: e },
          // 2. Absolute episode in Season 1 (universal for continuous anime like Naruto, Bleach, One Piece, Shippuden)
          ...(aEp > 0 ? [{ se: 1, ep: aEp }] : []),
          ...(s > 1 && e > 20 ? [{ se: 1, ep: e }] : []),
          // 3. Relative episode in requested season (if e was passed as absolute > 50)
          ...(rEp > 0 && rEp !== e ? [{ se: s, ep: rEp }] : []),
          // 4. Absolute episode in requested season
          ...(aEp > 0 && aEp !== e ? [{ se: s, ep: aEp }] : []),
          // 5. Fallback: Season 1 with e
          ...(s > 1 ? [{ se: 1, ep: e }] : [])
        ];

        if (isHellsParadise && s === 2) {
          candidatePairs.push({ se: 1, ep: e + 13 });
        }

        // Deduplicate attempts
        const seenPairs = new Set();
        for (const p of candidatePairs) {
          const key = `${p.se}_${p.ep}`;
          if (!seenPairs.has(key)) {
            seenPairs.add(key);
            attempts.push(p);
          }
        }
      }

      for (const att of attempts) {
        try {
          const playUrl = `${domain}/wefeed-h5api-bff/subject/play?subjectId=${subjectId}&se=${att.se}&ep=${att.ep}&detailPath=${encodeURIComponent(detailPath)}`;
          const pResp = await fetch(playUrl, {
            headers: {
              'accept': 'application/json',
              'referer': `${domain}/spa/videoPlayPage/movies/${detailPath}`,
              'x-client-info': '{"timezone":"Asia/Dhaka"}',
              'cookie': 'uuid=d8c3539e-2e46-4000-af20-7046a856e30a',
              'User-Agent': WEB_USER_AGENT
            },
            signal: AbortSignal.timeout(6000)
          });

          if (pResp.ok) {
            const pJson = await pResp.json();
            const streams = pJson.data?.streams || [];
            if (streams.length > 0) {
              console.log(`[Cyntria CDN Engine] Found ${streams.length} direct streams via H5 Play API for "${item.title}" (se=${att.se}, ep=${att.ep})`);
              const qualities = formatQualities(streams, detailPath);
              if (Object.keys(qualities).length > 0) {
                const bestKey = qualities['1080'] ? '1080' : (qualities['720'] ? '720' : Object.keys(qualities)[0]);
                return {
                  success: true,
                  title: item.title,
                  source: 'Cyntria CDN',
                  subjectId,
                  url: qualities[bestKey].url,
                  qualities,
                  subtitles: []
                };
              }
            }
          }
        } catch (err) {
          console.warn(`[Cyntria CDN Engine] H5 play probe failed for ${subjectId}:`, err.message);
        }
      }

      // 2. Fallback: check resourceDetectors in subject detail (often populated for movies)
      if (isMovie) {
        try {
          const detail = await getCyntriaSubjectDetail(subjectId);
          const detectors = detail?.resourceDetectors || [];
          for (const det of detectors) {
            if (det.resolutionList && det.resolutionList.length > 0) {
              console.log(`[Cyntria CDN Engine] Found ${det.resolutionList.length} streams in resourceDetectors for "${item.title}"`);
              const qualities = formatQualities(det.resolutionList, detailPath, false);
              if (Object.keys(qualities).length > 0) {
                const bestKey = qualities['1080'] ? '1080' : (qualities['720'] ? '720' : Object.keys(qualities)[0]);
                return {
                  success: true,
                  title: item.title,
                  source: 'Cyntria CDN',
                  subjectId,
                  url: qualities[bestKey].url,
                  qualities,
                  subtitles: []
                };
              }
            }
          }
        } catch (err) {
          console.warn(`[Cyntria CDN Engine] Detector probe failed for ${subjectId}:`, err.message);
        }
      }
    }

    if (isHindiReq && isAnime) {
      return {
        success: false,
        isDubMissing: true,
        message: 'This dub is not available'
      };
    }

    console.log(`[Cyntria CDN Engine] No playable streams found for "${cleanTitle}"`);
    return null;
  } catch (err) {
    console.error('[Cyntria CDN Service Error]:', err.message);
    return null;
  }
}

// Backward-compatibility aliases
export const getMovieBoxStream = getCyntriaStream;
export const searchMovieBox = searchCyntriaStream;
export const getMovieBoxSubjectDetail = getCyntriaSubjectDetail;
