import express from 'express';
import cors from 'cors';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { getCyntriaSubjectDetail, getCyntriaStream } from './cyntria_service.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 8888;
app.set('trust proxy', 1);
app.disable('x-powered-by');

// Lightweight per-IP rate limiting & admin brute-force protection
const rateStore = new Map();
function hitRateLimit(key, maxHits, windowMs) {
  const now = Date.now();
  const entry = rateStore.get(key);
  if (!entry || now > entry.resetAt) {
    const next = { count: 1, resetAt: now + windowMs };
    rateStore.set(key, next);
    return { blocked: false, remaining: maxHits - 1, resetAt: next.resetAt };
  }
  entry.count += 1;
  return { blocked: entry.count > maxHits, remaining: Math.max(0, maxHits - entry.count), resetAt: entry.resetAt };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rateStore.entries()) {
    if (now > v.resetAt) rateStore.delete(k);
  }
}, 5 * 60 * 1000).unref();

function getClientIp(req) {
  const xf = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return xf || req.ip || req.socket?.remoteAddress || 'unknown';
}

app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', req.path.startsWith('/admin') ? 'DENY' : 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  if (req.path.startsWith('/admin') || req.path.startsWith('/api/')) {
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  }
  const pLower = req.path.toLowerCase();
  const blocked = ['/server.js', '/cyntria_service.js', '/package.json', '/package-lock.json', '/render.yaml', '/landing.html', '/admin.html', '/index.html', '/app.js', '/styles.css', '/.env', '/.gitignore'];
  if (blocked.includes(pLower) || pLower.startsWith('/data/') || pLower.startsWith('/.git') || pLower.startsWith('/node_modules')) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  if (pLower.startsWith('/api/')) {
    const rl = hitRateLimit(`api:${getClientIp(req)}`, 180, 60_000);
    if (rl.blocked) {
      return res.status(429).json({ success: false, error: 'Too many requests. Please slow down.' });
    }
  }
  next();
});
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

// =========================================================================
// 1. CONSTANTS, TOKEN SECURITY & IN-MEMORY TTL CACHE
// =========================================================================
const PRIMARY_HOSTS = [
  'https://h5-api.aoneroom.com',
  'https://moviebox01.com',
  'https://movie-box.co',
  'https://themoviebox.xyz'
];
const DEFAULT_REFERER = 'https://movie-box.co/';
const CHROME_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const MOBILE_APP_UA = 'com.community.mbox.in/50020130';
const STREAM_SECRET = crypto.createHash('sha256').update(process.env.STREAM_SALT || `cyntria-shield:${__dirname}`).digest();
const APP_STREAM_SECRET = crypto.createHash('sha256').update(process.env.APP_STREAM_SALT || 'cyntria-mobile-native-key-2026').digest();

function sealProxyPayload(obj, keyBuf = STREAM_SECRET) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  const enc = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, enc, tag]).toString('base64url');
}

function unsealProxyPayload(token) {
  try {
    const raw = Buffer.from(String(token || ''), 'base64url');
    if (raw.length < 29) return null;
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(raw.length - 16);
    const data = raw.subarray(12, raw.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', STREAM_SECRET, iv);
    decipher.setAuthTag(tag);
    const dec = Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
    return JSON.parse(dec);
  } catch {
    return null;
  }
}

function makeProxyUrl(endpoint, url, opts = {}, isNativeApp = false) {
  const payload = { u: url };
  if (opts.ref) payload.r = opts.ref;
  if (opts.ua) payload.a = opts.ua;
  if (isNativeApp && endpoint === '/api/stream-proxy') {
    return `http://127.0.0.1:18888/stream?t=${encodeURIComponent(sealProxyPayload(payload, APP_STREAM_SECRET))}`;
  }
  return `${endpoint}?t=${encodeURIComponent(sealProxyPayload(payload, STREAM_SECRET))}`;
}

let preferredHostIndex = 0;
let sessionBearerToken = '';

const cache = new Map();
function getCached(key) {
  const entry = cache.get(key);
  if (!entry) return null;
  if (Date.now() < entry.expiresAt) return entry.value;
  cache.delete(key);
  return null;
}
function setCached(key, value, ttlMs = 180_000) {
  cache.set(key, { value, expiresAt: Date.now() + ttlMs });
}

function generateClientToken(clockOffsetSec = 0) {
  const ts = Math.floor(Date.now() / 1000) + clockOffsetSec;
  const reversed = String(ts).split('').reverse().join('');
  const digest = crypto.createHash('md5').update(reversed).digest('hex');
  return `${ts},${digest}`;
}

function orderedHosts() {
  const out = [];
  for (let i = 0; i < PRIMARY_HOSTS.length; i++) {
    const idx = (preferredHostIndex + i) % PRIMARY_HOSTS.length;
    out.push({ idx, host: PRIMARY_HOSTS[idx] });
  }
  return out;
}

function isSafeText(text) {
  if (!text) return true;
  const s = String(text).toLowerCase();
  const blocked = ['porn', 'xxx', 'hentai', 'xvideo', 'xnxx', 'brazzers', 'jav ', 'uncensored', 'nude', 'erotica', '18+', 'ullu', 'kooku', 'besharam', 'nuefliks', 'hotshots', 'primeshots', 'rabbit movies', 'voovi', 'neonx', 'moodx', 'fliz movies', 'kangan'];
  return !blocked.some(b => s.includes(b));
}

function extractImageUrl(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return '';
  for (const k of keys) {
    const val = obj[k];
    if (!val) continue;
    if (typeof val === 'string' && val.startsWith('http')) return val;
    if (typeof val === 'object') {
      const inner = val.url || val.src || val.coverUrl || val.posterUrl || val.image;
      if (typeof inner === 'string' && inner.startsWith('http')) return inner;
    }
  }
  return '';
}

function firstNonBlank(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return '';
  for (const k of keys) {
    const v = obj[k];
    if (v !== undefined && v !== null) {
      const s = String(v).trim();
      if (s && s.toLowerCase() !== 'null' && s.toLowerCase() !== 'undefined') return s;
    }
  }
  return '';
}

async function bootstrapSessionToken(lang = 'en') {
  for (const { idx, host } of orderedHosts()) {
    try {
      const res = await fetch(`${host}/wefeed-h5api-bff/subject/everyone-search`, {
        headers: {
          'User-Agent': CHROME_UA,
          'Accept': 'application/json',
          'Referer': DEFAULT_REFERER,
          'X-Client-Info': '{"timezone":"Asia/Dhaka"}',
          'X-Vip-Restrict': '0',
          'X-No-High-Risk-Restrict': '1',
          'X-Request-Lang': lang || 'en',
          'X-Client-Token': generateClientToken(),
          'X-Forwarded-For': '103.106.238.10',
          'X-Real-IP': '103.106.238.10'
        },
        signal: AbortSignal.timeout(4500)
      });
      const xUser = res.headers.get('x-user');
      if (xUser) {
        try {
          const tok = JSON.parse(xUser).token;
          if (tok) {
            sessionBearerToken = tok;
            preferredHostIndex = idx;
            return;
          }
        } catch {}
      }
      const setCookie = res.headers.get('set-cookie') || '';
      const m = setCookie.match(/(?:^|;\s*)token=([^;]+)/);
      if (m && m[1]) {
        sessionBearerToken = m[1];
        preferredHostIndex = idx;
        return;
      }
    } catch {}
  }
}

async function mbRequest(pathStr, queryParams = {}, opts = {}) {
  const {
    method = 'GET',
    jsonBody = null,
    lang = 'en',
    referer = DEFAULT_REFERER,
    sports = false,
    useRealIp = false,
    requireBearer = false
  } = opts;

  if (requireBearer && !sports && !sessionBearerToken) {
    await bootstrapSessionToken(lang);
  }

  const hosts = sports ? [{ idx: 0, host: SPORTS_HOST }] : orderedHosts();
  let lastError = null;
  let retriedRefresh = false;

  for (const { idx, host } of hosts) {
    let attempt = 0;
    while (attempt < 2) {
      attempt++;
      let shouldRetryToken = false;
      try {
        const u = new URL(host + pathStr);
        for (const [k, v] of Object.entries(queryParams)) {
          if (v !== undefined && v !== null && String(v).trim() !== '') {
            u.searchParams.set(k, String(v));
          }
        }

        let origin = 'https://moviebox01.com';
        try {
          const refUrl = new URL(referer);
          origin = `${refUrl.protocol}//${refUrl.host}`;
        } catch {}

        const headers = {
          'User-Agent': CHROME_UA,
          'Accept': 'application/json',
          'Referer': referer,
          'Origin': origin,
          'X-Client-Info': '{"timezone":"Asia/Dhaka"}',
          'X-Vip-Restrict': '0',
          'X-No-High-Risk-Restrict': '1',
          'X-Request-Lang': lang || 'en'
        };

        if (!sports && sessionBearerToken) {
          headers['Authorization'] = `Bearer ${sessionBearerToken}`;
        } else {
          headers['X-Client-Token'] = generateClientToken();
        }

        if (!useRealIp) {
          headers['X-Forwarded-For'] = '103.106.238.10';
          headers['X-Real-IP'] = '103.106.238.10';
        }

        const fetchOpts = {
          method,
          headers,
          signal: AbortSignal.timeout(5000)
        };
        if (method === 'POST') {
          headers['Content-Type'] = 'application/json; charset=utf-8';
          fetchOpts.body = JSON.stringify(jsonBody || {});
        }

        const res = await fetch(u.toString(), fetchOpts);
        const xUser = res.headers.get('x-user');
        if (xUser) {
          try {
            const tok = JSON.parse(xUser).token;
            if (tok) sessionBearerToken = tok;
          } catch {}
        }

        const text = await res.text();
        if (!res.ok || !text) {
          if (!sports && (res.status === 400 || res.status === 401) && text.toLowerCase().includes('invalid token') && !retriedRefresh) {
            retriedRefresh = true;
            sessionBearerToken = '';
            shouldRetryToken = true;
          } else {
            lastError = new Error(`Host ${host} returned HTTP ${res.status}`);
          }
        } else {
          const json = JSON.parse(text);
          if (json && (json.code === 0 || json.data !== undefined)) {
            if (!sports) preferredHostIndex = idx;
            return json;
          }
          lastError = new Error(`Unexpected JSON from ${host}`);
        }
      } catch (err) {
        lastError = err;
      }

      if (shouldRetryToken) {
        await bootstrapSessionToken(lang);
        if (!sessionBearerToken) break;
      } else {
        break;
      }
    }
  }
  throw lastError || new Error(`All MovieBox hosts failed for ${pathStr}`);
}

// =========================================================================
// 2. JSON PARSERS (Matching CinePulseJsonParser.kt)
// =========================================================================
function parseMediaItem(obj, defaultSource = 'moviebox') {
  if (!obj || typeof obj !== 'object') return null;
  const title = firstNonBlank(obj, 'title', 'name', 'subjectTitle', 'movieTitle', 'label');
  if (!title) return null;

  const id = firstNonBlank(obj, 'subjectId', 'id', 'movieId', 'slug', 'detailPath', 'url') || title;
  const posterUrl = extractImageUrl(obj, 'poster', 'posterUrl', 'cover', 'coverUrl', 'thumbnail', 'thumb', 'image', 'img', 'verticalCover', 'pic');
  const backdropUrl = extractImageUrl(obj, 'backdrop', 'backdropUrl', 'banner', 'bannerUrl', 'horizontalCover', 'still', 'cover') || posterUrl;

  const source = firstNonBlank(obj, 'source', 'provider', 'site') || defaultSource;
  const rawType = firstNonBlank(obj, 'subjectType', 'type', 'mediaType', 'category', 'contentType');
  let mediaType = 'MOVIE';
  if (rawType === '2' || /series|tv|show/i.test(rawType)) mediaType = 'SERIES';
  else if (/anime/i.test(rawType) || /anime/i.test(firstNonBlank(obj, 'genre', 'genres'))) mediaType = 'ANIME';
  else if (/drama/i.test(rawType)) mediaType = 'DRAMA';
  else if (rawType === '6') mediaType = 'SHORT';

  const ratingRaw = firstNonBlank(obj, 'imdbRatingValue', 'rating', 'score', 'imdb', 'voteAverage');
  const rating = (ratingRaw === '0' || ratingRaw === '0.0') ? '' : ratingRaw.slice(0, 4);

  const releaseDate = firstNonBlank(obj, 'releaseDate', 'release_date', 'airDate', 'date');
  let year = firstNonBlank(obj, 'year', 'releaseYear');
  if (!year && /^\d{4}/.test(releaseDate)) year = releaseDate.slice(0, 4);

  let languageBadge = firstNonBlank(obj, 'dubs', 'language', 'lang', 'audio', 'subtitles', 'badge', 'corner');
  if (!languageBadge) {
    const m = title.match(/\[(Hindi|Bengali|Bangla|English|Dual Audio|Sub|Dub|Tamil|Telugu|Punjabi)\]/i);
    if (m) languageBadge = m[1];
  }
  if (languageBadge && languageBadge.includes(',')) {
    const parts = languageBadge.split(',').map(s => s.trim()).filter(Boolean);
    const hasBn = parts.some(p => /বাংলা|bengali|bangla/i.test(p));
    languageBadge = parts.length > 2 ? (hasBn ? 'Multi+BN' : 'Multi-Audio') : parts.join('+');
  } else if (languageBadge && languageBadge.length > 14) {
    languageBadge = languageBadge.slice(0, 12) + '..';
  }

  const genresRaw = firstNonBlank(obj, 'genre', 'genres');
  const genres = Array.isArray(obj.genres)
    ? obj.genres.map(g => typeof g === 'string' ? g : (g?.name || '')).filter(Boolean)
    : (genresRaw ? genresRaw.split(',').map(s => s.trim()).filter(Boolean) : []);

  if (genres.some(g => /anim/i.test(g)) && mediaType === 'MOVIE' && /japan/i.test(firstNonBlank(obj, 'country', 'countryName'))) {
    mediaType = 'ANIME';
  }

  const extractedSlug = firstNonBlank(obj, 'detailPath', 'slug', 'path') || (String(obj.detailUrl || '').match(/\/detail\/([^/?#]+)/)?.[1] || '');

  return {
    id: String(id),
    title,
    posterUrl,
    backdropUrl,
    mediaType,
    source,
    detailPath: extractedSlug,
    rating,
    year,
    country: firstNonBlank(obj, 'countryName', 'country', 'area'),
    languageBadge,
    description: firstNonBlank(obj, 'description', 'overview', 'synopsis', 'intro'),
    genres
  };
}

function parseMediaList(json, safeMode = true, defaultSource = 'moviebox') {
  const data = json?.data || json || {};
  const arr = data.items || data.subjectList || data.list || data.results || data.content || (Array.isArray(data) ? data : []);
  const out = [];
  const seen = new Set();
  for (const raw of arr) {
    const target = raw?.subject || raw;
    const item = parseMediaItem(target, defaultSource);
    if (!item || seen.has(item.id)) continue;
    if (safeMode && (!isSafeText(item.title) || !isSafeText(item.detailPath))) continue;
    seen.add(item.id);
    out.push(item);
  }
  return out;
}

function normalizeMbBaseTitle(title) {
  return String(title || '')
    .replace(/\[[^\]]*\]/g, ' ')
    .replace(/\((?:hindi|bengali|bangla|english|dub|sub|cam|hd|4k|dual audio|orig|original)\)/gi, ' ')
    .replace(/\bS\d+(?:\s*-\s*S?\d+)?\b/gi, ' ')
    .replace(/\bSeason\s*\d+(?:\s*-\s*\d+)?\b/gi, ' ')
    .replace(/[:|–—-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

function filterAndGroupMovieBox(items) {
  const cleanList = items.filter(it => {
    if (!it) return false;
    if (it.mediaType === 'SHORT') return false;
    if (/soundtrack|\bost\b|remix|extended ver\.?|lofi/i.test(it.title)) return false;
    return true;
  });

  const groups = new Map();
  for (const it of cleanList) {
    const base = normalizeMbBaseTitle(it.title) || it.title.toLowerCase();
    const kindGroup = it.mediaType === 'MOVIE' ? 'MOVIE' : 'SERIES';
    const key = `${base}::${kindGroup}`;

    const seasonMatch = it.title.match(/S(\d+)\s*-\s*S?(\d+)/i);
    const singleSeason = it.title.match(/\bS(\d+)\b/i);
    const seasonSpan = seasonMatch ? (parseInt(seasonMatch[2], 10) - parseInt(seasonMatch[1], 10) + 1) * 10 : (singleSeason ? parseInt(singleSeason[1], 10) : 1);
    const isCam = /\[cam\]/i.test(it.title);
    const isDubTag = /\[(hindi|bengali|bangla|tamil|telugu)\]/i.test(it.title);
    const score = seasonSpan + (isCam ? -25 : 20) + (it.rating ? 10 : 0) + (isDubTag ? 0 : 6);

    const dubMatch = it.title.match(/\[(Hindi|Bengali|Bangla|English|Dual Audio|Tamil|Telugu|CAM)\]/i);
    const variantLabel = dubMatch ? dubMatch[1] : (seasonMatch ? `Original (${seasonMatch[0].toUpperCase()})` : 'Original');

    if (!groups.has(key)) {
      groups.set(key, {
        bestScore: score,
        primary: { ...it },
        variants: [{ subjectId: it.id, detailPath: it.detailPath || 'movie', label: variantLabel }]
      });
    } else {
      const g = groups.get(key);
      if (!g.variants.some(v => v.subjectId === it.id)) {
        g.variants.push({ subjectId: it.id, detailPath: it.detailPath || 'movie', label: variantLabel });
      }
      if (score > g.bestScore) {
        g.bestScore = score;
        g.primary = { ...it };
      }
    }
  }

  return [...groups.values()].map(g => {
    const p = g.primary;
    if (g.variants.length > 1) {
      p.variants = g.variants;
      const labels = [...new Set(g.variants.map(v => v.label.replace(/\s*\(.*\)/, '')))];
      if (labels.length > 1) p.languageBadge = labels.slice(0, 2).join('+');
    }
    return p;
  });
}

function parseHomeFeed(json, safeMode = true) {
  const data = json?.data || json || {};
  const banners = [];
  const sections = [];
  const seenSec = new Set();

  const opArrays = ['operatingList', 'sections', 'rows', 'shelves', 'categories', 'blocks', 'lists'];
  for (const key of opArrays) {
    const arr = data[key];
    if (!Array.isArray(arr)) continue;
    for (const sec of arr) {
      if (!sec || typeof sec !== 'object') continue;
      const secType = String(sec.type || '').toUpperCase();
      const secTitle = firstNonBlank(sec, 'title', 'name', 'heading', 'label');
      const catPath = firstNonBlank(sec, 'path', 'category', 'url', 'moreUrl');

      if (secType === 'BANNER' && sec.banner?.items) {
        for (const b of sec.banner.items) {
          const item = parseMediaItem(b?.subject || b, 'moviebox');
          if (item && (!safeMode || isSafeText(item.title))) banners.push(item);
        }
        continue;
      }

      if (secType === 'SPORT_LIVE') continue;

      const rawItems = sec.subjects || sec.items || sec.list || sec.subjectList || sec.banner?.items;
      if (!Array.isArray(rawItems) || rawItems.length === 0) continue;
      if (safeMode && (!isSafeText(secTitle) || !isSafeText(catPath))) continue;

      const cleanTitle = (secTitle || 'Featured')
        .replace(/movie\s*link\s*bd/gi, 'Cyntria')
        .replace(/movie\s*box/gi, 'Cyntria')
        .trim();

      // Skip Coming Soon / Upcoming sections
      if (/coming\s*soon|upcoming/i.test(cleanTitle)) continue;

      const parsed = [];
      for (const raw of rawItems) {
        const item = parseMediaItem(raw?.subject || raw, 'moviebox');
        if (!item) continue;
        if (safeMode && (!isSafeText(item.title) || !isSafeText(item.detailPath))) continue;
        parsed.push(item);
      }
      if (!parsed.length) continue;

      const dedupKey = cleanTitle.toLowerCase();
      if (!seenSec.has(dedupKey)) {
        seenSec.add(dedupKey);
        sections.push({
          id: dedupKey.replace(/[^a-z0-9]+/g, '_'),
          title: cleanTitle,
          items: parsed,
          categoryPath: catPath,
          isRanked: /top|trending|rank/i.test(cleanTitle)
        });
      }
    }
  }

  return { banners, sections };
}

function findStreamUrlInObj(node, depth = 0) {
  if (!node || depth > 5) return '';
  if (typeof node === 'string' && /^https?:\/\//i.test(node) && (node.includes('.m3u8') || node.includes('.mp4') || node.includes('stream') || node.includes('play'))) {
    return node;
  }
  if (Array.isArray(node)) {
    for (const el of node) {
      const found = findStreamUrlInObj(el, depth + 1);
      if (found) return found;
    }
  } else if (typeof node === 'object') {
    const keys = Object.keys(node).sort((a, b) => {
      const score = k => ['m3u8', 'hls', 'stream', 'live', 'play', 'source', 'url', 'link'].filter(w => k.toLowerCase().includes(w)).length;
      return score(b) - score(a);
    });
    for (const k of keys) {
      const v = node[k];
      if (typeof v === 'string' && /^https?:\/\//i.test(v) && !/\.(png|jpg|jpeg|webp|svg)(\?|$)/i.test(v)) return v;
      const found = findStreamUrlInObj(v, depth + 1);
      if (found) return found;
    }
  }
  return '';
}

function parseSportsItem(obj) {
  const t1 = obj.team1 || obj.homeTeam || {};
  const t2 = obj.team2 || obj.awayTeam || {};
  const streamUrl = findStreamUrlInObj(obj);
  return {
    id: firstNonBlank(obj, 'matchId', 'id') || Math.random().toString(36).slice(2, 9),
    league: firstNonBlank(obj, 'league', 'tournament', 'competitionName', 'matchName') || 'Live Sports',
    team1Name: firstNonBlank(t1, 'name', 'teamName') || firstNonBlank(obj, 'team1Name', 'homeName') || 'Team A',
    team2Name: firstNonBlank(t2, 'name', 'teamName') || firstNonBlank(obj, 'team2Name', 'awayName') || 'Team B',
    team1Logo: extractImageUrl(t1, 'avatar', 'logo', 'icon') || extractImageUrl(obj, 'team1Logo'),
    team2Logo: extractImageUrl(t2, 'avatar', 'logo', 'icon') || extractImageUrl(obj, 'team2Logo'),
    score: `${obj.team1Score ?? obj.homeScore ?? ''} - ${obj.team2Score ?? obj.awayScore ?? ''}`.replace(/^ - $/, 'LIVE'),
    status: firstNonBlank(obj, 'statusDesc', 'status', 'matchStatus') || 'Live',
    streamUrl
  };
}

// =========================================================================
// 3. SERVER 2 CLIENT (Cloudflare Worker)
// =========================================================================
async function server2Fetch(pathStr) {
  const bases = [dynamicServer2Url, DEFAULT_SERVER2_URL].filter(Boolean);
  for (const b of [...new Set(bases)]) {
    try {
      const res = await fetch(b.replace(/\/+$/, '') + pathStr, {
        headers: { 'Accept': 'application/json', 'User-Agent': CHROME_UA },
        signal: AbortSignal.timeout(8000)
      });
      if (!res.ok) continue;
      const json = await res.json();
      if (json && !json.error) return json;
    } catch {}
  }
  return null;
}

function parseServer2Items(json) {
  const arr = json?.items || [];
  const out = [];
  const seen = new Set();
  for (const o of arr) {
    if (!o?.path || !o?.title || seen.has(o.path)) continue;
    seen.add(o.path);
    const p = o.path;
    const isSeries = !p.startsWith('/movie/') && (p.startsWith('/series/') || p.startsWith('/drama/') || p.startsWith('/anime/') || /season|episode|\bS\d+|web.?series/i.test(o.title));
    const kind = p.startsWith('/series/') ? 'SERIES' : p.startsWith('/anime/') ? 'ANIME' : p.startsWith('/drama/') ? 'DRAMA' : (isSeries ? 'SERIES' : 'MOVIE');
    const yrMatch = o.title.match(/(19|20)\d{2}/);
    out.push({
      id: p,
      title: o.title,
      posterUrl: o.poster || '',
      backdropUrl: o.poster || '',
      mediaType: kind,
      source: 'movielinkbd',
      detailPath: p,
      rating: '',
      year: yrMatch ? yrMatch[0] : '',
      country: '',
      languageBadge: /bangla|bengali/i.test(o.title) ? 'Bangla' : (/hindi/i.test(o.title) ? 'Hindi' : ''),
      description: '',
      genres: []
    });
  }
  return out;
}

// =========================================================================
// 4. API ROUTES
// =========================================================================

const CONFIG_PATH = path.join(__dirname, 'data', 'app-config.json');
const DOWNLOADS_DIR = path.join(__dirname, 'downloads');

function readAppConfig() {
  try {
    return JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
  } catch {
    return {
      maintenance: { enabled: false, title: 'Under Maintenance', message: 'Back shortly.' },
      announcement: { enabled: false, title: 'Welcome', message: '' },
      appUpdate: { latestVersion: '1.0.0', latestVersionCode: 1, forceUpdate: false, apkUrl: '', changelog: '', fileSize: '' },
      landing: { appName: 'Cyntria', tagline: 'Stream Movies, Anime, Series & Live TV', telegramUrl: '', downloadsCount: 0 },
      adminPassword: 'admin123'
    };
  }
}

function writeAppConfig(cfg) {
  fs.mkdirSync(path.dirname(CONFIG_PATH), { recursive: true });
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2), 'utf8');
  cache.delete('remote_config');
}

function publicSafeConfig(rawCfg) {
  const cfg = JSON.parse(JSON.stringify(rawCfg || {}));
  delete cfg.adminPassword;
  return cfg;
}

function safePwdMatch(provided, expected) {
  if (!provided || !expected) return false;
  const h1 = crypto.createHash('sha256').update(String(provided)).digest();
  const h2 = crypto.createHash('sha256').update(String(expected)).digest();
  return crypto.timingSafeEqual(h1, h2);
}

function checkAdminLockout(req, res) {
  const key = `adm_lock:${getClientIp(req)}`;
  const entry = rateStore.get(key);
  if (entry && Date.now() <= entry.resetAt && entry.count >= 6) {
    res.status(429).json({ success: false, error: 'Too many failed attempts. Try again in 15 minutes.' });
    return true;
  }
  return false;
}

function verifyAdmin(req, res) {
  if (checkAdminLockout(req, res)) return null;
  const cfg = readAppConfig();
  const expected = String(process.env.ADMIN_PASSWORD || cfg.adminPassword || 'admin123');
  const provided = String(req.get('x-admin-password') || req.query.pwd || '');
  if (!safePwdMatch(provided, expected)) {
    hitRateLimit(`adm_lock:${getClientIp(req)}`, 5, 15 * 60_000);
    res.status(401).json({ success: false, error: 'Invalid admin password' });
    return null;
  }
  rateStore.delete(`adm_lock:${getClientIp(req)}`);
  return cfg;
}

// App Configuration (Local Managed Config — never cached stale on client)
app.get('/api/config', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  let cfg = getCached('remote_config');
  if (!cfg) {
    cfg = publicSafeConfig(readAppConfig());
    setCached('remote_config', cfg, 15_000);
  }
  res.json(cfg);
});

// Admin Login & Full Config Read
app.post('/api/admin/login', (req, res) => {
  if (checkAdminLockout(req, res)) return;
  const cfg = readAppConfig();
  const expected = String(process.env.ADMIN_PASSWORD || cfg.adminPassword || 'admin123');
  const provided = String(req.body?.password || req.get('x-admin-password') || '');
  if (!safePwdMatch(provided, expected)) {
    hitRateLimit(`adm_lock:${getClientIp(req)}`, 5, 15 * 60_000);
    return res.status(401).json({ success: false, error: 'Wrong admin password' });
  }
  rateStore.delete(`adm_lock:${getClientIp(req)}`);
  fs.mkdirSync(DOWNLOADS_DIR, { recursive: true });
  const files = fs.readdirSync(DOWNLOADS_DIR).map(name => {
    const st = fs.statSync(path.join(DOWNLOADS_DIR, name));
    return { name, sizeBytes: st.size, sizeMb: (st.size / (1024 * 1024)).toFixed(2) + ' MB', updatedAt: st.mtime.toISOString(), url: `/downloads/${encodeURIComponent(name)}` };
  });
  res.json({ success: true, config: publicSafeConfig(cfg), files });
});

// Admin Save Config (Maintenance, Version Update, Notice, Password)
app.post('/api/admin/config', (req, res) => {
  const cfg = verifyAdmin(req, res);
  if (!cfg) return;
  const b = req.body || {};
  if (b.maintenance && typeof b.maintenance === 'object') {
    cfg.maintenance = {
      enabled: Boolean(b.maintenance.enabled),
      title: String(b.maintenance.title || 'Under Maintenance').slice(0, 120),
      message: String(b.maintenance.message || '').slice(0, 500)
    };
  }
  if (b.appUpdate && typeof b.appUpdate === 'object') {
    cfg.appUpdate = {
      latestVersion: String(b.appUpdate.latestVersion || '1.0.0').slice(0, 32),
      latestVersionCode: Math.max(1, parseInt(b.appUpdate.latestVersionCode || '1', 10)),
      forceUpdate: Boolean(b.appUpdate.forceUpdate),
      title: String(b.appUpdate.title || 'New Version Available!').slice(0, 120),
      changelog: String(b.appUpdate.changelog || '').slice(0, 2000),
      apkUrl: String(b.appUpdate.apkUrl || '').trim().slice(0, 600),
      iosUrl: String(b.appUpdate.iosUrl || '').trim().slice(0, 600),
      fileSize: String(b.appUpdate.fileSize || '').trim().slice(0, 32),
      updatedAt: new Date().toISOString()
    };
  }
  if (b.announcement && typeof b.announcement === 'object') {
    cfg.announcement = {
      ...(cfg.announcement || {}),
      enabled: Boolean(b.announcement.enabled),
      id: `notice-${Date.now()}`,
      title: String(b.announcement.title || 'Notice').slice(0, 120),
      message: String(b.announcement.message || '').slice(0, 500),
      buttonText: String(b.announcement.buttonText || 'OK').slice(0, 40),
      buttonUrl: String(b.announcement.buttonUrl || '').trim().slice(0, 400)
    };
  }
  if (b.community && typeof b.community === 'object') {
    cfg.community = {
      ...(cfg.community || {}),
      enabled: Boolean(b.community.enabled),
      id: `community-${Date.now()}`,
      title: String(b.community.title || 'Join Cyntria on Telegram').slice(0, 120),
      message: String(b.community.message || 'Get instant movie alerts, updates and requests first.').slice(0, 500),
      buttonText: String(b.community.buttonText || 'Join Telegram').slice(0, 48),
      buttonUrl: String(b.community.buttonUrl || '').trim().slice(0, 400),
      secondaryText: String(b.community.secondaryText || '').slice(0, 48),
      secondaryUrl: String(b.community.secondaryUrl || '').trim().slice(0, 400),
      showEveryHours: Math.max(1, parseInt(b.community.showEveryHours || '24', 10))
    };
  }
  if (b.landing && typeof b.landing === 'object') {
    cfg.landing = {
      ...(cfg.landing || {}),
      appName: String(b.landing.appName || 'Cyntria').slice(0, 60),
      tagline: String(b.landing.tagline || '').slice(0, 240),
      telegramUrl: String(b.landing.telegramUrl || '').trim().slice(0, 300)
    };
  }
  if (typeof b.newPassword === 'string' && b.newPassword.trim().length >= 4) {
    cfg.adminPassword = b.newPassword.trim();
  }
  writeAppConfig(cfg);
  res.json({ success: true, config: publicSafeConfig(cfg) });
});

// Admin Direct Binary APK / IPA Upload (Zero Extra Dependencies)
app.post('/api/admin/upload-apk', (req, res) => {
  const cfg = verifyAdmin(req, res);
  if (!cfg) return;

  fs.mkdirSync(DOWNLOADS_DIR, { recursive: true });
  const rawName = String(req.get('x-file-name') || 'Cyntria-Latest.apk').replace(/[^a-zA-Z0-9._-]/g, '_');
  const safeName = /\.(apk|ipa|zip)$/i.test(rawName) ? rawName : `${rawName}.apk`;
  const destPath = path.join(DOWNLOADS_DIR, safeName);
  const ws = fs.createWriteStream(destPath);
  let totalBytes = 0;

  req.on('data', (chunk) => {
    totalBytes += chunk.length;
    if (totalBytes > 200 * 1024 * 1024) {
      ws.destroy();
      req.destroy();
    } else if (!ws.write(chunk)) {
      req.pause();
      ws.once('drain', () => req.resume());
    }
  });
  req.on('end', () => {
    ws.end(() => {
      if (totalBytes < 100) {
        try { fs.unlinkSync(destPath); } catch {}
        return res.status(400).json({ success: false, error: 'Empty file uploaded' });
      }
      // Verify APK/ZIP magic header (PK\x03\x04) so spoofed scripts cannot be uploaded
      try {
        const fd = fs.openSync(destPath, 'r');
        const sig = Buffer.alloc(4);
        fs.readSync(fd, sig, 0, 4, 0);
        fs.closeSync(fd);
        if (sig[0] !== 0x50 || sig[1] !== 0x4b) {
          fs.unlinkSync(destPath);
          return res.status(400).json({ success: false, error: 'Invalid APK/IPA package file' });
        }
      } catch {}
      const sizeMb = (totalBytes / (1024 * 1024)).toFixed(2) + ' MB';
      if (safeName.toLowerCase().endsWith('.apk')) {
        try { fs.copyFileSync(destPath, path.join(DOWNLOADS_DIR, 'Cyntria-Latest.apk')); } catch {}
        cfg.appUpdate = {
          ...(cfg.appUpdate || {}),
          apkUrl: `/downloads/${encodeURIComponent(safeName)}`,
          fileSize: sizeMb,
          updatedAt: new Date().toISOString()
        };
        writeAppConfig(cfg);
      }
      res.json({ success: true, filename: safeName, url: `/downloads/${encodeURIComponent(safeName)}`, fileSize: sizeMb });
    });
  });
  req.on('error', (err) => {
    ws.destroy();
    if (!res.headersSent) res.status(500).json({ success: false, error: err.message });
  });
});

// Direct APK / IPA Downloads & Counter
app.get('/downloads/:file', (req, res) => {
  const safeFile = path.basename(String(req.params.file || ''));
  const filePath = path.join(DOWNLOADS_DIR, safeFile);
  if (!safeFile || !fs.existsSync(filePath)) {
    return res.status(404).send('App build not uploaded yet. Upload APK from /admin.');
  }
  try {
    const cfg = readAppConfig();
    cfg.landing = cfg.landing || {};
    cfg.landing.downloadsCount = (Number(cfg.landing.downloadsCount) || 0) + 1;
    writeAppConfig(cfg);
  } catch {}
  if (safeFile.toLowerCase().endsWith('.apk')) {
    res.setHeader('Content-Type', 'application/vnd.android.package-archive');
  }
  res.download(filePath, safeFile);
});

// Home Feed (Cyntria Stream Engine)
app.get('/api/home', async (req, res) => {
  const lang = req.query.lang || 'en';
  const safeMode = req.query.safe !== '0';
  const force = req.query.force === '1';

  const cacheKey = `home:cyntria:${lang}:${safeMode}`;
  if (!force) {
    const cached = getCached(cacheKey);
    if (cached) return res.json(cached);
  }

  try {
    const [mbHomeRes, mbTrendingRes] = await Promise.allSettled([
      mbRequest('/wefeed-h5api-bff/home', { host: 'movie-box.co' }, { lang }),
      mbRequest('/wefeed-h5api-bff/subject/trending', { page: 1, perPage: 28 }, { lang })
    ]);

    const feed = mbHomeRes.status === 'fulfilled' && mbHomeRes.value
      ? parseHomeFeed(mbHomeRes.value, safeMode)
      : { banners: [], sections: [] };

    const trendingItems = mbTrendingRes.status === 'fulfilled' && mbTrendingRes.value
      ? filterAndGroupMovieBox(parseMediaList(mbTrendingRes.value, safeMode, 'moviebox'))
      : [];

    if (!feed.banners.length && trendingItems.length) {
      feed.banners = trendingItems.slice(0, 6);
    }

    const payload = {
      success: true,
      banners: feed.banners,
      sections: feed.sections,
      trendingItems
    };
    setCached(cacheKey, payload, 180_000);
    res.json(payload);
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Category Catalog (Infinite auto-scroll for Movies, TV Series, Anime, Hindi Dubbed, Bangla Dubbed with genre filters)
app.get('/api/catalog', async (req, res) => {
  const tab = req.query.tab || 'Movies';
  const genre = (req.query.genre || 'All').trim();
  const page = Math.max(1, parseInt(req.query.page || '1', 10));
  const lang = req.query.lang || 'en';
  const safeMode = req.query.safe !== '0';

  const cacheKey = `catalog:${tab}:${genre}:${page}:${lang}:${safeMode}`;
  const cached = getCached(cacheKey);
  if (cached) return res.json(cached);

  const KIDS_CARTOON_RE = /cocomelon|peppa\s*pig|paw\s*patrol|masha\s*and\s*the\s*bear|nursery|baby\s*shark|toddler|little\s*angel|super\s*jojo|chhota\s*bheem|motu\s*patlu|doraemon\s*kids|blippi|pocoyo/i;

  try {
    let items = [];
    const hasGenre = genre && genre !== 'All';

    if (tab === 'Trending') {
      const json = await mbRequest('/wefeed-h5api-bff/subject/trending', { page, perPage: 28 }, { lang });
      items = parseMediaList(json, safeMode, 'moviebox');
    } else if (tab === 'Anime') {
      // Real Teen/Adult Shounen/Seinen Anime (No baby/kids cartoons, no hentai)
      const animeBodies = [
        { page, perPage: 24, channelId: 2, country: 'Japan', ...(hasGenre ? { genre } : {}) }
      ];
      const filterRes = await mbRequest('/wefeed-h5api-bff/subject/filter', {}, { method: 'POST', jsonBody: animeBodies[0], lang }).catch(() => null);
      let list = filterRes ? parseMediaList(filterRes, safeMode, 'moviebox') : [];

      if (page === 1 && !hasGenre) {
        const animeSeeds = ['Naruto', 'Solo Leveling', 'Attack on Titan', 'Jujutsu Kaisen', 'Demon Slayer'];
        const seedRes = await Promise.allSettled(animeSeeds.map(kw => mbRequest('/wefeed-h5api-bff/subject/search', {}, {
          method: 'POST', jsonBody: { keyword: kw, page: 1, perPage: 10, subjectType: 2 }, lang, requireBearer: true
        })));
        const seeded = [];
        for (const r of seedRes) {
          if (r.status === 'fulfilled') seeded.push(...parseMediaList(r.value, safeMode, 'moviebox'));
        }
        list = [...seeded, ...list];
      } else if (hasGenre) {
        const gRes = await mbRequest('/wefeed-h5api-bff/subject/search', {}, {
          method: 'POST', jsonBody: { keyword: `Anime ${genre}`, page, perPage: 20, subjectType: 2 }, lang, requireBearer: true
        }).catch(() => null);
        if (gRes) {
          const gParsed = parseMediaList(gRes, safeMode, 'moviebox');
          const byGenre = list.filter(it => (it.genres || []).some(g => g.toLowerCase().includes(genre.toLowerCase())));
          list = [...byGenre, ...gParsed, ...list];
        }
      }

      items = list.filter(it => {
        if (!it || it.mediaType === 'SHORT') return false;
        if (KIDS_CARTOON_RE.test(it.title || '')) return false;
        if (/soundtrack|\bost\b|remix/i.test(it.title || '')) return false;
        return true;
      });
    } else if (tab === 'Hindi Dubbed') {
      const kw = hasGenre ? `[Hindi] ${genre}` : '[Hindi]';
      const json = await mbRequest('/wefeed-h5api-bff/subject/search', {}, {
        method: 'POST', jsonBody: { keyword: kw, page, perPage: 28, subjectType: 0 }, lang, requireBearer: true
      });
      items = parseMediaList(json, safeMode, 'moviebox').filter(it => {
        if (!/hindi/i.test(it.title || it.languageBadge || '')) return false;
        if (hasGenre && (it.genres || []).length) {
          return it.genres.some(g => g.toLowerCase().includes(genre.toLowerCase())) || it.title.toLowerCase().includes(genre.toLowerCase());
        }
        return true;
      });
      if (!items.length && hasGenre) {
        const fb = await mbRequest('/wefeed-h5api-bff/subject/filter', {}, {
          method: 'POST', jsonBody: { page, perPage: 24, country: 'India', genre }, lang
        }).catch(() => null);
        if (fb) items = parseMediaList(fb, safeMode, 'moviebox');
      }
    } else if (tab === 'Bangla Dubbed') {
      const kw1 = hasGenre ? `Bangla ${genre}` : 'Bangla';
      const [r1, r2] = await Promise.allSettled([
        mbRequest('/wefeed-h5api-bff/subject/search', {}, {
          method: 'POST', jsonBody: { keyword: kw1, page, perPage: 24, subjectType: 0 }, lang, requireBearer: true
        }),
        mbRequest('/wefeed-h5api-bff/subject/search', {}, {
          method: 'POST', jsonBody: { keyword: hasGenre ? `Bengali ${genre}` : '[Bengali]', page, perPage: 24, subjectType: 0 }, lang, requireBearer: true
        })
      ]);
      items = [
        ...(r1.status === 'fulfilled' ? parseMediaList(r1.value, safeMode, 'moviebox') : []),
        ...(r2.status === 'fulfilled' ? parseMediaList(r2.value, safeMode, 'moviebox') : [])
      ];
    } else {
      const body = { page, perPage: 24 };
      if (tab === 'Movies') body.channelId = 1;
      else if (tab === 'TV Series') body.channelId = 2;
      else if (tab === 'Dramas') { body.channelId = 2; body.genre = hasGenre ? genre : 'Drama'; }
      if (hasGenre && tab !== 'Dramas') body.genre = genre;

      const json = await mbRequest('/wefeed-h5api-bff/subject/filter', {}, { method: 'POST', jsonBody: body, lang });
      items = parseMediaList(json, safeMode, 'moviebox');

      if (!items.length && hasGenre) {
        const qFb = await mbRequest('/wefeed-h5api-bff/subject/search', {}, {
          method: 'POST', jsonBody: { keyword: genre, page, perPage: 24, subjectType: tab === 'Movies' ? 1 : 2 }, lang, requireBearer: true
        }).catch(() => null);
        if (qFb) items = parseMediaList(qFb, safeMode, 'moviebox');
      }
      if (!items.length && !hasGenre) {
        const fallback = await mbRequest('/wefeed-h5api-bff/subject/trending', { page, perPage: 28 }, { lang });
        items = parseMediaList(fallback, safeMode, 'moviebox');
      }
    }

    const seenCat = new Set();
    const cleanCat = items.filter(it => it && it.id && !seenCat.has(it.id) && seenCat.add(it.id));
    const payload = { success: true, items: cleanCat, page };
    setCached(cacheKey, payload, 180_000);
    res.json(payload);
  } catch (err) {
    res.json({ success: false, items: [], error: err.message });
  }
});

// Live Search Suggest (Original MovieBox Autocomplete)
app.get('/api/search-suggest', async (req, res) => {
  const q = (req.query.q || '').trim();
  const lang = req.query.lang || 'en';
  if (!q) return res.json({ success: true, suggestions: [] });

  const cacheKey = `suggest:${q.toLowerCase()}:${lang}`;
  const cached = getCached(cacheKey);
  if (cached) return res.json(cached);

  try {
    const json = await mbRequest('/wefeed-h5api-bff/subject/search-suggest', {}, {
      method: 'POST',
      jsonBody: { keyword: q, page: 1, perPage: 12, subjectType: 0 },
      lang,
      requireBearer: true
    });
    const rawItems = json?.data?.items || json?.data?.list || [];
    const suggestions = [];
    const seenW = new Set();
    for (const s of rawItems) {
      const word = (s?.word || s?.title || s?.keyword || '').trim();
      if (!word || seenW.has(word.toLowerCase())) continue;
      seenW.add(word.toLowerCase());
      suggestions.push({
        word,
        subject: s?.subject ? parseMediaItem(s.subject, 'moviebox') : null
      });
    }
    const payload = { success: true, suggestions: suggestions.slice(0, 10) };
    setCached(cacheKey, payload, 120_000);
    res.json(payload);
  } catch (err) {
    res.json({ success: false, suggestions: [], error: err.message });
  }
});

// Explore: Search + Hot Queries + Platform + Country/Language Filter
app.get('/api/explore', async (req, res) => {
  const q = (req.query.q || '').trim();
  const platform = (req.query.platform || '').trim();
  const country = (req.query.country || '').trim();
  const genre = (req.query.genre || '').trim();
  const year = (req.query.year || '').trim();
  const mediaFilter = (req.query.type || 'all').toLowerCase();
  const page = Math.max(1, parseInt(req.query.page || '1', 10));
  const lang = req.query.lang || 'en';
  const safeMode = req.query.safe !== '0';

  const cacheKey = `explore:${q}:${platform}:${country}:${genre}:${year}:${mediaFilter}:${page}:${safeMode}`;
  const cached = getCached(cacheKey);
  if (cached) return res.json(cached);

  try {
    if (q) {
      const subjectType = mediaFilter === 'movie' ? 1 : ((mediaFilter === 'series' || mediaFilter === 'anime') ? 2 : 0);
      const mbRes = await mbRequest('/wefeed-h5api-bff/subject/search', {}, {
        method: 'POST',
        jsonBody: { keyword: q, page, perPage: 28, subjectType },
        lang,
        requireBearer: true
      });

      const rawParsed = parseMediaList(mbRes, safeMode, 'moviebox').filter(it => {
        if (!it || it.mediaType === 'SHORT') return false;
        if (/soundtrack|\bost\b|remix|extended ver\.?|lofi/i.test(it.title)) return false;
        return true;
      });

      // Strip unrelated MovieBox padding (e.g. Naruto showing up in "Pushpa 2" results)
      const qTokens = q.toLowerCase().replace(/[^a-z0-9\u0980-\u09ff\s]/g, ' ').split(/\s+/).filter(w => w.length >= 2);
      const relevant = qTokens.length
        ? rawParsed.filter(it => {
            const hay = `${it.title} ${it.genres?.join(' ') || ''} ${it.country || ''}`.toLowerCase();
            return qTokens.some(t => hay.includes(t));
          })
        : rawParsed;

      let finalList = relevant.length ? relevant : rawParsed;
      if (mediaFilter === 'movie') finalList = finalList.filter(it => it.mediaType === 'MOVIE');
      else if (mediaFilter === 'series') finalList = finalList.filter(it => it.mediaType !== 'MOVIE');
      else if (mediaFilter === 'anime') finalList = finalList.filter(it => it.mediaType === 'ANIME' || /anime|animation/i.test((it.genres || []).join(' ')));

      const seenIds = new Set();
      const deduped = finalList.filter(it => it.id && !seenIds.has(it.id) && seenIds.add(it.id));
      const payload = { success: true, items: deduped, page };
      setCached(cacheKey, payload, 120_000);
      return res.json(payload);
    }

    if (platform) {
      const mapName = {
        netflix: 'Netflix', prime: 'PrimeVideo', primevideo: 'PrimeVideo',
        disney: 'Disney', appletv: 'AppleTV', viu: 'Viu', hulu: 'Hulu',
        zee5: 'Zee5', hoichoi: 'Hoichoi', showmax: 'Showmax'
      }[platform.toLowerCase().replace(/[^a-z0-9]/g, '')] || platform;

      const json = await mbRequest('/wefeed-h5api-bff/platform/play-list', {
        page, perPage: 24, platform: mapName
      }, { lang });
      const items = parseMediaList(json, safeMode, 'moviebox');
      const payload = { success: true, items, page };
      setCached(cacheKey, payload, 180_000);
      return res.json(payload);
    }

    if (country || genre || year) {
      const body = { page, perPage: 24 };
      if (country) body.country = country;
      if (genre && genre !== 'All') body.genre = genre;
      if (year && year !== 'All') body.year = year;
      const json = await mbRequest('/wefeed-h5api-bff/subject/filter', {}, { method: 'POST', jsonBody: body, lang });
      let items = parseMediaList(json, safeMode, 'moviebox');

      // Fallback search if filter returned empty for Bangla/country
      if (!items.length && country) {
        const fallbackKw = country === 'Bangladesh' ? 'Bangla' : country;
        const sRes = await mbRequest('/wefeed-h5api-bff/subject/search', {}, {
          method: 'POST',
          jsonBody: { keyword: fallbackKw, page, perPage: 24, subjectType: 0 },
          lang,
          requireBearer: true
        });
        items = parseMediaList(sRes, safeMode, 'moviebox');
      }
      const payload = { success: true, items, page };
      setCached(cacheKey, payload, 180_000);
      return res.json(payload);
    }

    // Default Explore landing: Hot keywords + Filter options + Trending
    const [hotRes, trendRes] = await Promise.allSettled([
      mbRequest('/wefeed-h5api-bff/subject/everyone-search', {}, { lang }),
      mbRequest('/wefeed-h5api-bff/subject/trending', { page: 1, perPage: 24 }, { lang })
    ]);

    const hotWords = [];
    if (hotRes.status === 'fulfilled') {
      const arr = hotRes.value?.data?.everyoneSearch || hotRes.value?.data?.list || [];
      for (const h of arr) {
        const w = typeof h === 'string' ? h : (h?.title || h?.keyword || h?.word || '');
        if (w && (!safeMode || isSafeText(w))) hotWords.push(w);
      }
    }
    const trending = trendRes.status === 'fulfilled' ? parseMediaList(trendRes.value, safeMode, 'moviebox') : [];
    const payload = {
      success: true,
      hotKeywords: hotWords.length ? hotWords.slice(0, 14) : ['Dune', 'Solo Leveling', 'Avengers', 'Squid Game', 'Pushpa 2', 'Oppenheimer', 'Anime', 'K-Drama'],
      items: trending
    };
    setCached(cacheKey, payload, 180_000);
    res.json(payload);
  } catch (err) {
    res.status(500).json({ success: false, items: [], error: err.message });
  }
});

// Media Detail (Synopsis, Seasons/Episodes, Cast, Related, Comments)
app.get('/api/detail', async (req, res) => {
  const id = (req.query.id || '').trim();
  let detailPath = (req.query.detailPath || 'movie').replace(/^\/+/, '');
  const source = req.query.source || (id.startsWith('/') ? 'movielinkbd' : 'moviebox');
  const lang = req.query.lang || 'en';
  if (!id) return res.status(400).json({ success: false, error: 'Missing id' });

  const cacheKey = `detail:${source}:${id}`;
  const cached = getCached(cacheKey);
  if (cached) return res.json(cached);

  try {
    if (source === 'movielinkbd' || id.startsWith('/')) {
      const j = await server2Fetch('/detail?path=' + encodeURIComponent(id));
      if (!j) return res.status(404).json({ success: false, error: 'Server 2 detail not found' });

      const epMap = new Map();
      for (const e of (j.episodes || [])) {
        const se = Math.max(1, parseInt(e.season || 1, 10));
        const ep = parseInt(e.episode || 0, 10);
        if (ep <= 0) continue;
        if (!epMap.has(se)) epMap.set(se, []);
        epMap.get(se).push({
          season: se,
          episode: ep,
          title: e.title || `Episode ${ep}`,
          path: e.path || ''
        });
      }
      const seasons = [...epMap.entries()].sort((a, b) => a[0] - b[0]).map(([se, eps]) => ({
        seasonNumber: se,
        title: `Season ${se}`,
        episodes: eps
      }));

      const detail = {
        success: true,
        item: {
          id,
          title: j.title || 'Title',
          posterUrl: j.poster || '',
          backdropUrl: j.poster || '',
          source: 'movielinkbd',
          detailPath: id,
          mediaType: seasons.length ? 'SERIES' : 'MOVIE'
        },
        synopsis: j.synopsis || '',
        seasons,
        cast: [],
        related: [],
        comments: [],
        referer: j.referer || ''
      };
      setCached(cacheKey, detail, 180_000);
      return res.json(detail);
    }

    const referer = `https://movie-box.co/movies/${detailPath}?id=${id}`;
    const [detRes, recRes, cmtRes] = await Promise.allSettled([
      mbRequest('/wefeed-h5api-bff/detail', { detailPath, subjectId: id }, { lang, referer }),
      mbRequest('/wefeed-h5api-bff/subject/detail-rec', { subjectId: id, page: 1, perPage: 16 }, { lang }),
      mbRequest('/wefeed-h5api-bff/post/list/subject', { id, page: 0, perPage: 20 }, { lang })
    ]);

    const data = detRes.status === 'fulfilled' ? (detRes.value?.data || detRes.value || {}) : {};
    const subject = data.subject || data.movie || data.details || data;
    let item = parseMediaItem(subject, 'moviebox') || { id, title: 'Title', detailPath, source: 'moviebox' };
    let synopsis = firstNonBlank(subject, 'description', 'overview', 'synopsis', 'plot', 'intro') || firstNonBlank(data, 'description', 'overview', 'synopsis');

    const durSec = parseInt(subject.duration || 0, 10);
    let durationText = durSec > 0 ? `${Math.floor(durSec / 60)} min` : '';

    // Parse Seasons from H5 Detail
    const seasons = [];
    const resourceObj = data.resource || subject.resource || {};
    const seasonsArr = resourceObj.seasons || data.seasons || subject.seasons || [];
    if (Array.isArray(seasonsArr)) {
      for (let i = 0; i < seasonsArr.length; i++) {
        const sObj = seasonsArr[i];
        const rawSe = parseInt(sObj.se ?? sObj.season ?? sObj.seasonNumber ?? (i + 1), 10);
        const maxEp = parseInt(sObj.maxEp ?? sObj.episodeCount ?? sObj.totalEpisodes ?? 0, 10);
        if (rawSe === 0 && maxEp <= 0) continue;
        const seNum = Math.max(1, rawSe);
        const epArr = sObj.episodes || sObj.list || [];
        const episodes = [];
        if (Array.isArray(epArr) && epArr.length > 0) {
          for (let j = 0; j < epArr.length; j++) {
            const eObj = epArr[j];
            const epNum = typeof eObj === 'object' ? parseInt(eObj.ep ?? eObj.episode ?? eObj.number ?? (j + 1), 10) : parseInt(eObj || (j + 1), 10);
            episodes.push({
              season: seNum,
              episode: epNum,
              title: typeof eObj === 'object' ? (firstNonBlank(eObj, 'title', 'name') || `Episode ${epNum}`) : `Episode ${epNum}`,
              thumbnailUrl: typeof eObj === 'object' ? extractImageUrl(eObj, 'thumbnail', 'still', 'image', 'cover') : ''
            });
          }
        } else if (maxEp > 0) {
          for (let epNum = 1; epNum <= Math.min(maxEp, 200); epNum++) {
            episodes.push({ season: seNum, episode: epNum, title: `Episode ${epNum}` });
          }
        }
        if (episodes.length) {
          seasons.push({
            seasonNumber: seNum,
            title: firstNonBlank(sObj, 'title', 'name') || `Season ${seNum}`,
            episodes
          });
        }
      }
    }

    // Parse Cast
    const castArr = data.stars || data.cast || subject.stars || subject.cast || [];
    let cast = Array.isArray(castArr) ? castArr.slice(0, 16).map((c, idx) => ({
      id: firstNonBlank(c, 'staffId', 'id') || `cast_${idx}`,
      name: firstNonBlank(c, 'name', 'title'),
      role: firstNonBlank(c, 'character', 'role', 'job'),
      avatarUrl: extractImageUrl(c, 'avatarUrl', 'avatar', 'photo', 'image')
    })).filter(c => c.name) : [];

    // Parse Dubs / Languages
    const dubs = [];
    const dubArr = subject.dubs || data.dubs || [];
    if (Array.isArray(dubArr)) {
      for (const d of dubArr) {
        if (d?.subjectId && d?.lanName) {
          dubs.push({
            subjectId: String(d.subjectId),
            detailPath: d.detailPath || detailPath,
            label: d.lanName
          });
        }
      }
    }

    // CRITICAL FALLBACK: If H5 /detail returned 404 or missed seasons/dubs (common on Anime & Hindi/Bangla dubs),
    // query Native Mobile API (api3.aoneroom.com/wefeed-mobile-bff/subject-api/get)!
    if (!seasons.length || !dubs.length || item.title === 'Title') {
      try {
        const native = await getCyntriaSubjectDetail(id);
        if (native && native.title) {
          const parsedNat = parseMediaItem(native, 'moviebox');
          if (parsedNat) {
            item = {
              ...item,
              ...parsedNat,
              detailPath: parsedNat.detailPath || detailPath
            };
          }
          if (!synopsis) synopsis = firstNonBlank(native, 'description', 'overview', 'synopsis');
          if (!durationText && native.durationSeconds) {
            durationText = `${Math.floor(Number(native.durationSeconds) / 60)} min`;
          }
          if (!cast.length && Array.isArray(native.staffList)) {
            cast = native.staffList.slice(0, 16).map((c, idx) => ({
              id: firstNonBlank(c, 'staffId', 'id') || `cast_${idx}`,
              name: firstNonBlank(c, 'name', 'title'),
              role: firstNonBlank(c, 'character', 'role', 'job'),
              avatarUrl: extractImageUrl(c, 'avatarUrl', 'avatar', 'photo', 'image')
            })).filter(c => c.name);
          }
          if (!dubs.length && Array.isArray(native.dubs)) {
            for (const d of native.dubs) {
              if (d?.subjectId && d?.lanName) {
                dubs.push({
                  subjectId: String(d.subjectId),
                  detailPath: d.detailPath || '',
                  label: d.lanName
                });
              }
            }
          }
          if (!seasons.length && (native.subjectType === 2 || item.mediaType === 'SERIES' || item.mediaType === 'ANIME' || item.mediaType === 'DRAMA' || Number(native.seNum || 0) > 0)) {
            const numSeasons = Math.max(1, parseInt(native.seNum || 1, 10));
            const totalEp = parseInt(native.resourceDetectors?.[0]?.totalEpisode || 0, 10);
            const perSeason = numSeasons === 1
              ? Math.max(totalEp, 12)
              : (totalEp > 0 ? Math.max(8, Math.ceil(totalEp / numSeasons)) : 24);
            for (let se = 1; se <= numSeasons; se++) {
              const eps = [];
              for (let epNum = 1; epNum <= perSeason; epNum++) {
                eps.push({ season: se, episode: epNum, title: `Episode ${epNum}` });
              }
              seasons.push({ seasonNumber: se, title: `Season ${se}`, episodes: eps });
            }
          }
        }
      } catch {}
    }

    const related = recRes.status === 'fulfilled' ? parseMediaList(recRes.value, true, 'moviebox') : [];

    const payload = {
      success: true,
      item,
      synopsis,
      durationText,
      seasons,
      cast,
      dubs,
      related,
      comments: []
    };
    setCached(cacheKey, payload, 180_000);
    res.json(payload);
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Cast / Staff Works
app.get('/api/staff', async (req, res) => {
  const staffId = req.query.id;
  if (!staffId) return res.json({ success: false, items: [] });
  try {
    const json = await mbRequest('/wefeed-h5api-bff/staff/subject-list', { perPage: 24, page: 1, staffId });
    res.json({ success: true, items: parseMediaList(json, true, 'moviebox') });
  } catch (err) {
    res.json({ success: false, items: [], error: err.message });
  }
});

// Streams & Captions Resolver
app.get('/api/streams', async (req, res) => {
  const id = (req.query.id || '').trim();
  let detailPath = (req.query.detailPath || 'movie').replace(/^\/+/, '');
  const reqType = (req.query.type || '').toUpperCase();
  const se = parseInt(req.query.se ?? (reqType === 'MOVIE' ? '0' : '1'), 10);
  const ep = parseInt(req.query.ep ?? (reqType === 'MOVIE' ? '0' : '1'), 10);
  const source = req.query.source || 'moviebox';
  const isNativeApp = req.get('x-cyntria-app') === 'cyntria-native-v1';
  if (!id) return res.status(400).json({ success: false, streams: [], captions: [] });

  const cacheKey = `streams:${source}:${id}:${se}:${ep}:${reqType}:${isNativeApp ? 'app' : 'web'}`;
  const cached = getCached(cacheKey);
  if (cached) return res.json(cached);

  try {
    const detailReferer = `https://movie-box.co/movies/${detailPath}?id=${id}`;
    const streams = [];
    const captions = [];
    const seenUrls = new Set();
    const seenCaps = new Set();
    const DUMMY_FILLER_HASHES = ['d738c22b30955ecebf7b371aff7b50a1', '79651cd0c0809d169ad5b24396931872', '5b192874044ea4f456be56de70c86da0', '92b15c7eee3f1b8c85d5ebb4955041ef'];

    const collectFrom = (json, tag) => {
      const data = json?.data || json || {};
      const list = [
        ...(Array.isArray(data.streams) ? data.streams : []),
        ...(Array.isArray(data.downloads) ? data.downloads : []),
        ...(Array.isArray(data.list) ? data.list : []),
        ...(Array.isArray(data.hls) ? data.hls : []),
        ...(Array.isArray(data.dash) ? data.dash : [])
      ];
      for (const s of list) {
        const rawUrl = s?.url || s?.playUrl || s?.downloadUrl || s?.src || s?.resourceLink;
        if (!rawUrl || !rawUrl.startsWith('http') || seenUrls.has(rawUrl)) continue;
        if (DUMMY_FILLER_HASHES.some(h => rawUrl.includes(h))) continue;
        const sizeBytes = Number(s.size || s.size_bytes || 0);
        if (sizeBytes > 0 && sizeBytes < 2_000_000) continue;
        seenUrls.add(rawUrl);

        const q = String(s.resolutions || s.resolution || s.quality || 'HD').replace(/p$/i, '') + 'p';
        const isHls = rawUrl.includes('.m3u8') || /hls/i.test(s.format || '');
        const isHevc = /hevc|h265|265/i.test(`${s.codec || ''} ${s.videoCodec || ''} ${rawUrl}`);
        const proxyPath = isHls ? '/api/hls-proxy' : '/api/stream-proxy';
        streams.push({
          id: `${tag}_${s.id || streams.length}`,
          streamId: String(s.id || ''),
          label: `${q} • ${tag}`,
          quality: q,
          sizeText: sizeBytes ? `${(sizeBytes / (1024 * 1024)).toFixed(0)} MB` : '',
          format: isHls ? 'HLS' : 'MP4',
          isHevc,
          url: makeProxyUrl(proxyPath, rawUrl, { ref: DEFAULT_REFERER }, isNativeApp)
        });
      }

      const capArr = data.captions || data.subtitles || data.tracks || [];
      for (const c of capArr) {
        const cUrl = c?.url || c?.src || c?.file;
        if (!cUrl || !cUrl.startsWith('http') || seenCaps.has(cUrl)) continue;
        seenCaps.add(cUrl);
        captions.push({
          id: String(c.id || captions.length),
          lang: c.lan || c.lang || 'en',
          label: c.lanName || c.label || c.lan || 'English',
          url: makeProxyUrl('/api/subtitle', cUrl)
        });
      }
    };

    const probeCombo = async (pSe, pEp) => {
      const ref = `https://movie-box.co/movies/${detailPath}?id=${id}`;
      const qParams = { subjectId: id, se: pSe, ep: pEp, detailPath, streamSignType: '1' };
      const [playRes, dlRes] = await Promise.allSettled([
        mbRequest('/wefeed-h5api-bff/subject/play', qParams, { referer: ref, requireBearer: true }),
        mbRequest('/wefeed-h5api-bff/subject/download', qParams, { referer: ref, requireBearer: true })
      ]);
      if (playRes.status === 'fulfilled' && playRes.value) collectFrom(playRes.value, 'Cyntria HD');
      if (dlRes.status === 'fulfilled' && dlRes.value) collectFrom(dlRes.value, 'Mirror');
    };

    const reqAbsEp = parseInt(req.query.absEp || '0', 10);
    // Movies use se=0&ep=0 on upstream! Try exact combo first, then fallback to continuous S1 absEp / opposite combo if empty.
    const primarySe = reqType === 'MOVIE' ? 0 : se;
    const primaryEp = reqType === 'MOVIE' ? 0 : ep;
    await probeCombo(primarySe, primaryEp);

    if (!streams.length && reqAbsEp > 0 && reqAbsEp !== primaryEp) {
      await probeCombo(1, reqAbsEp);
    }

    if (!streams.length) {
      if (primarySe !== 0 || primaryEp !== 0) {
        await probeCombo(0, 0);
      } else {
        await probeCombo(1, 1);
      }
    }

    // Native detailUrl slug + resourceDetectors fallback (fixes dub switches & H5 slug mismatches like Naruto)
    if (!streams.length) {
      try {
        const native = await getCyntriaSubjectDetail(id);
        const natSlug = (String(native?.detailUrl || '').match(/\/detail\/([^/?#]+)/)?.[1]) || native?.detailPath || '';
        if (natSlug && natSlug !== detailPath) {
          detailPath = natSlug;
          await probeCombo(primarySe, primaryEp);
          if (!streams.length) {
            await probeCombo(primarySe !== 0 || primaryEp !== 0 ? 0 : 1, primarySe !== 0 || primaryEp !== 0 ? 0 : 1);
          }
        }
        if (!streams.length) {
          for (const det of (native?.resourceDetectors || [])) {
            if (Array.isArray(det.resolutionList) && det.resolutionList.length) {
              collectFrom({ data: { streams: det.resolutionList } }, 'Cyntria Cloud');
            }
          }
        }
      } catch {}
    }

    // Fetch separate caption endpoint if empty
    if (!captions.length && streams[0]?.streamId) {
      try {
        const capRes = await mbRequest('/wefeed-h5api-bff/subject/caption', {
          format: 'MP4',
          id: streams[0].streamId,
          subjectId: id,
          detailPath
        }, { referer: detailReferer });
        collectFrom(capRes, 'Cap');
      } catch {}
    }

    // Deep Cyntria title-resolve fallback if all direct ID probes returned empty
    const reqTitle = (req.query.title || '').trim();
    if (!streams.length && reqTitle) {
      try {
        const cyRes = await getCyntriaStream(reqTitle, reqType === 'MOVIE' ? 'movie' : 'tv', primarySe || 1, primaryEp || 1);
        if (cyRes?.qualities) {
          for (const [qKey, qObj] of Object.entries(cyRes.qualities)) {
            if (qObj?.url) collectFrom({ data: { streams: [{ url: qObj.url, resolutions: qKey, format: qObj.format || 'MP4' }] } }, 'Cyntria Direct');
          }
        }
      } catch {}
    }

    // Sort highest quality first, preferring H.264/AVC over HEVC at same resolution for browser compatibility
    streams.sort((a, b) => {
      const qDiff = (parseInt(b.quality, 10) || 0) - (parseInt(a.quality, 10) || 0);
      if (qDiff !== 0) return qDiff;
      return (a.isHevc ? 1 : 0) - (b.isHevc ? 1 : 0);
    });
    for (const s of streams) delete s.isHevc;

    const payload = { success: true, streams, captions };
    setCached(cacheKey, payload, 180_000);
    res.json(payload);
  } catch (err) {
    res.status(500).json({ success: false, streams: [], captions: [], error: err.message });
  }
});

// Reels / Vertical Shorts
app.get('/api/reels', async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page || '1', 10));
  const isNativeApp = req.get('x-cyntria-app') === 'cyntria-native-v1';
  const cacheKey = `reels:${page}:${isNativeApp ? 'app' : 'web'}`;
  const cached = getCached(cacheKey);
  if (cached) return res.json(cached);

  try {
    const [trendRes1, trendRes2] = await Promise.allSettled([
      mbRequest('/wefeed-h5api-bff/subject/trending', { page, perPage: 24 }),
      mbRequest('/wefeed-h5api-bff/subject/trending', { page: page + 1, perPage: 20 })
    ]);

    const reels = [];
    const seen = new Set();
    const extractReels = (json) => {
      const data = json?.data || json || {};
      const arr = data.items || data.subjectList || data.list || [];
      for (const raw of arr) {
        const obj = raw?.subject || raw;
        const title = firstNonBlank(obj, 'title', 'name');
        if (!title || !isSafeText(title)) continue;
        const trailer = obj.trailer || {};
        const vAddr = trailer.videoAddress || {};
        const videoUrl = firstNonBlank(vAddr, 'url', 'playUrl', 'mp4') || firstNonBlank(trailer, 'url', 'videoUrl', 'playUrl');
        if (!videoUrl || !videoUrl.startsWith('http') || seen.has(videoUrl)) continue;
        seen.add(videoUrl);

        reels.push({
          id: String(obj.subjectId || obj.id || reels.length),
          title,
          posterUrl: extractImageUrl(obj, 'cover', 'poster', 'posterUrl', 'verticalCover'),
          genre: (firstNonBlank(obj, 'genre') || 'Clip').split(',')[0].trim(),
          year: firstNonBlank(obj, 'year') || (obj.releaseDate || '').slice(0, 4),
          rating: firstNonBlank(obj, 'imdbRatingValue', 'rating'),
          videoUrl: makeProxyUrl('/api/stream-proxy', videoUrl, { ref: DEFAULT_REFERER }, isNativeApp),
          detailPath: firstNonBlank(obj, 'detailPath'),
          subjectId: String(obj.subjectId || obj.id || '')
        });
      }
    };

    if (trendRes1.status === 'fulfilled') extractReels(trendRes1.value);
    if (trendRes2.status === 'fulfilled') extractReels(trendRes2.value);

    const payload = { success: true, items: reels, page };
    setCached(cacheKey, payload, 180_000);
    res.json(payload);
  } catch (err) {
    res.json({ success: false, items: [], error: err.message });
  }
});

// 18+ PIN-Locked Adult Catalog
app.get('/api/adult', async (req, res) => {
  const q = (req.query.q || '').trim();
  const page = Math.max(1, parseInt(req.query.page || '1', 10));
  const cacheKey = `adult:${q}:${page}`;
  const cached = getCached(cacheKey);
  if (cached) return res.json(cached);

  try {
    const queries = q ? [q] : ['hentai', 'overflow', 'redo of healer', 'high school dxd', 'ecchi', 'ullu', 'kooku', 'primeflix', 'uncut', 'hot web series', '18+', 'erotic'];
    const results = await Promise.allSettled(
      queries.map(kw => mbRequest('/wefeed-h5api-bff/subject/search', {}, {
        method: 'POST',
        jsonBody: { keyword: kw, page, perPage: 16, subjectType: 0 },
        requireBearer: true
      }))
    );

    const out = [];
    const seen = new Set();
    for (const r of results) {
      if (r.status !== 'fulfilled') continue;
      for (const item of parseMediaList(r.value, false, 'moviebox')) {
        if (!seen.has(item.id)) {
          seen.add(item.id);
          out.push(item);
        }
      }
    }

    const payload = { success: true, items: out, page };
    setCached(cacheKey, payload, 180_000);
    res.json(payload);
  } catch (err) {
    res.json({ success: false, items: [], error: err.message });
  }
});

// =========================================================================
// 5. LIVE TV M3U PARSER (Matching TvChannels.kt)
// =========================================================================
function parseM3uText(text, defaultTag) {
  const lines = text.split(/\r?\n/);
  const map = new Map();
  let curInfo = null;
  let curUa = '';
  let curRef = '';

  for (let line of lines) {
    line = line.trim();
    if (!line) continue;
    if (line.startsWith('#EXTINF')) {
      const tvgId = (line.match(/tvg-id="([^"]*)"/i) || [])[1] || '';
      const group = (line.match(/group-title="([^"]*)"/i) || [])[1] || defaultTag;
      const logo = (line.match(/tvg-logo="([^"]*)"/i) || [])[1] || '';
      const namePart = line.includes(',') ? line.slice(line.lastIndexOf(',') + 1).trim() : 'TV Channel';
      const cleanName = namePart.replace(/\s*\(\d+p\)\s*/i, '').trim();
      const qMatch = namePart.match(/\((\d+p|HD|SD)\)/i);
      curInfo = {
        id: (tvgId || cleanName).toLowerCase().replace(/[^a-z0-9]+/g, '_'),
        tvgId: tvgId.split('@')[0],
        name: cleanName || 'Channel',
        quality: qMatch ? qMatch[1] : 'HD',
        group: group || defaultTag,
        logo
      };
      curUa = '';
      curRef = '';
    } else if (line.startsWith('#EXTVLCOPT:http-user-agent=')) {
      curUa = line.split('=')[1] || '';
    } else if (line.startsWith('#EXTVLCOPT:http-referrer=')) {
      curRef = line.split('=')[1] || '';
    } else if (/^https?:\/\//i.test(line) && curInfo) {
      const key = curInfo.name.toLowerCase();
      if (!map.has(key)) {
        const tags = new Set([defaultTag]);
        const n = curInfo.name.toLowerCase();
        const g = curInfo.group.toLowerCase();
        if (curInfo.tvgId.endsWith('.bd') || /bangla|bd|atn|ekattor|somoy|dbc|gazi|jamuna|channel i|ntv|btv|maasranga|deshi|duronto|ekushey|boishakhi/i.test(n)) {
          tags.add('Bangladesh');
          tags.add('Bangla');
        }
        if (/sport|cricket|football|ten|sony|star sport|t sport|gtv/i.test(n + ' ' + g)) tags.add('Sports');
        if (/news|somoy|dbc|ekattor|jamuna|bbc|cnn|24/i.test(n + ' ' + g)) tags.add('News');
        if (/movie|cinema|flix|hbo|action/i.test(n + ' ' + g)) tags.add('Movies');
        if (/kid|cartoon|duronto|nick|pogo|disney/i.test(n + ' ' + g)) tags.add('Kids');
        if (/music|mtv|gaan|sangeet|9xm/i.test(n + ' ' + g)) tags.add('Music');
        if (/islam|deen|iqra|quran|makkah|madina/i.test(n + ' ' + g)) tags.add('Devotional');
        if (defaultTag === 'India') tags.add('India');
        if (defaultTag === 'International') tags.add('International');
        if (tags.size === 1) tags.add('Entertainment');

        map.set(key, {
          id: curInfo.id,
          tvgId: curInfo.tvgId,
          name: curInfo.name,
          group: curInfo.group,
          logo: curInfo.logo,
          tags: [...tags],
          sources: []
        });
      }
      map.get(key).sources.push({
        proxyUrl: makeProxyUrl('/api/hls-proxy', line, { ref: curRef, ua: curUa }),
        quality: curInfo.quality
      });
      curInfo = null;
    }
  }
  return [...map.values()];
}

app.get('/api/tv', async (req, res) => {
  const cached = getCached('tv_channels');
  if (cached) return res.json(cached);

  try {
    const bdText = fs.readFileSync(path.join(__dirname, 'data', 'tv_channels.m3u'), 'utf8');
    const moreText = fs.readFileSync(path.join(__dirname, 'data', 'tv_more.m3u'), 'utf8');

    const bdChannels = parseM3uText(bdText, 'Bangladesh');
    const intlChannels = parseM3uText(moreText, 'International');

    // Optionally fetch iptv-org India M3U and logos with short timeout
    let indiaChannels = [];
    try {
      const inRes = await fetch('https://iptv-org.github.io/iptv/countries/in.m3u', { signal: AbortSignal.timeout(4500) });
      if (inRes.ok) {
        const inText = await inRes.text();
        if (inText.includes('#EXTINF')) indiaChannels = parseM3uText(inText, 'India').slice(0, 80);
      }
    } catch {}

    // Merge deduplicated by name
    const mergedMap = new Map();
    for (const ch of [...bdChannels, ...intlChannels, ...indiaChannels]) {
      const k = ch.name.toLowerCase();
      if (!mergedMap.has(k)) mergedMap.set(k, ch);
      else {
        const existing = mergedMap.get(k);
        existing.sources.push(...ch.sources);
        existing.tags = [...new Set([...existing.tags, ...ch.tags])];
      }
    }

    // Attach official logos if missing
    try {
      const logosRes = await fetch('https://iptv-org.github.io/api/logos.json', { signal: AbortSignal.timeout(4000) });
      if (logosRes.ok) {
        const logos = await logosRes.json();
        const logoMap = new Map();
        for (const l of logos) {
          if (l.channel && l.url && !logoMap.has(l.channel)) logoMap.set(l.channel, l.url);
        }
        for (const ch of mergedMap.values()) {
          if (!ch.logo && ch.tvgId && logoMap.has(ch.tvgId)) {
            ch.logo = logoMap.get(ch.tvgId);
          }
        }
      }
    } catch {}

    const channels = [...mergedMap.values()];
    const payload = {
      success: true,
      groups: ['All', 'Bangladesh', 'Bangla', 'Sports', 'News', 'Entertainment', 'Movies', 'Kids', 'Music', 'Devotional', 'India', 'International'],
      channels
    };
    setCached('tv_channels', payload, 1_800_000);
    res.json(payload);
  } catch (err) {
    res.status(500).json({ success: false, channels: [], error: err.message });
  }
});

// (AI assistant removed per user configuration)

// =========================================================================
// 7. SUBTITLE PROXY & ON-DEMAND TRANSLATOR (Replaces Android ML Kit)
// =========================================================================
function srtToVtt(text) {
  if (text.trim().startsWith('WEBVTT')) return text;
  const converted = text
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/(\d{2}:\d{2}:\d{2}),(\d{3})/g, '$1.$2');
  return 'WEBVTT\n\n' + converted;
}

function resolveProxyTarget(req, defaultRef = DEFAULT_REFERER) {
  if (req.query.t) {
    const data = unsealProxyPayload(req.query.t);
    if (data?.u && String(data.u).startsWith('http')) {
      return { url: data.u, ref: data.r ?? defaultRef, ua: data.a || '' };
    }
    return null;
  }
  const url = req.query.url;
  if (url && String(url).startsWith('http')) {
    return { url, ref: req.query.ref ?? defaultRef, ua: req.query.ua || '' };
  }
  return null;
}

app.get('/api/subtitle', async (req, res) => {
  const resolved = resolveProxyTarget(req);
  const targetUrl = resolved?.url;
  const targetLang = (req.query.translate || '').trim();
  if (!targetUrl) return res.status(400).send('Invalid subtitle token');

  try {
    const r = await fetch(targetUrl, {
      headers: { 'User-Agent': CHROME_UA, 'Referer': DEFAULT_REFERER },
      signal: AbortSignal.timeout(8000)
    });
    if (!r.ok) return res.status(r.status).send('Subtitle fetch failed');
    let vtt = srtToVtt(await r.text());

    if (targetLang && targetLang !== 'original') {
      // Translate subtitle text lines cleanly in batches
      const lines = vtt.split('\n');
      const textIndices = [];
      const texts = [];
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i].trim();
        if (!l || l === 'WEBVTT' || /^\d+$/.test(l) || l.includes('-->')) continue;
        textIndices.push(i);
        texts.push(l.replace(/<[^>]+>/g, ''));
      }

      const chunkSize = 40;
      for (let start = 0; start < Math.min(texts.length, 400); start += chunkSize) {
        const slice = texts.slice(start, start + chunkSize);
        const joined = slice.join('\n|||\n');
        try {
          const gUrl = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=${encodeURIComponent(targetLang)}&dt=t&q=${encodeURIComponent(joined)}`;
          const trRes = await fetch(gUrl, { signal: AbortSignal.timeout(5000) });
          if (trRes.ok) {
            const trJson = await trRes.json();
            const translatedBlock = (trJson[0] || []).map(part => part[0]).join('');
            const parts = translatedBlock.split(/\s*\|\|\|\s*/);
            for (let k = 0; k < slice.length; k++) {
              if (parts[k]) lines[textIndices[start + k]] = parts[k].trim();
            }
          }
        } catch {}
      }
      vtt = lines.join('\n');
    }

    res.setHeader('Content-Type', 'text/vtt; charset=utf-8');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.send(vtt);
  } catch (err) {
    res.status(500).send(err.message);
  }
});

// =========================================================================
// 8. HIGH-SPEED VIDEO & HLS STREAMING PROXIES (CORS + Referer + Range 206)
// =========================================================================
app.get('/api/stream-proxy', async (req, res) => {
  const resolved = resolveProxyTarget(req, DEFAULT_REFERER);
  const targetUrl = resolved?.url;
  const referer = resolved?.ref ?? DEFAULT_REFERER;
  const download = req.query.download === '1';
  const filename = (req.query.filename || 'Cyntria_Video.mp4').replace(/[^a-zA-Z0-9._ -]/g, '_');

  if (!targetUrl) {
    return res.status(400).send('Invalid stream token');
  }

  try {
    const isMobileOssCdn = targetUrl.includes('bcdn.hakunaymatata.com') && !targetUrl.includes('bcdnxw.');
    const primaryHeaders = {
      'User-Agent': resolved.ua || (isMobileOssCdn ? MOBILE_APP_UA : CHROME_UA),
      'Accept': '*/*',
      'Accept-Language': 'en-US,en;q=0.9'
    };
    if (!isMobileOssCdn && referer) primaryHeaders['Referer'] = referer;
    if (req.headers.range) primaryHeaders['Range'] = req.headers.range;

    let upstream = await fetch(targetUrl, {
      headers: primaryHeaders,
      redirect: 'follow',
      signal: AbortSignal.timeout(25000)
    });

    // Retry with alternate mobile/browser headers if CDN rejects the initial signature
    if (upstream.status === 401 || upstream.status === 403) {
      const retryHeaders = {
        'User-Agent': isMobileOssCdn ? CHROME_UA : MOBILE_APP_UA,
        'Accept': '*/*'
      };
      if (isMobileOssCdn && referer) retryHeaders['Referer'] = referer;
      if (req.headers.range) retryHeaders['Range'] = req.headers.range;
      upstream = await fetch(targetUrl, {
        headers: retryHeaders,
        redirect: 'follow',
        signal: AbortSignal.timeout(25000)
      });
    }

    if (!upstream.ok && upstream.status !== 206) {
      return res.status(upstream.status).send(`Upstream HTTP ${upstream.status}`);
    }

    res.status(upstream.status);
    const passHeaders = ['content-type', 'content-length', 'content-range', 'accept-ranges'];
    for (const h of passHeaders) {
      const val = upstream.headers.get(h);
      if (val) res.setHeader(h, val);
    }
    if (!upstream.headers.get('accept-ranges')) res.setHeader('Accept-Ranges', 'bytes');
    if (download) {
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    }

    if (upstream.body) {
      const reader = upstream.body.getReader();
      req.on('close', () => reader.cancel().catch(() => {}));
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        res.write(value);
      }
      res.end();
    } else {
      res.end();
    }
  } catch (err) {
    if (!res.headersSent) res.status(502).send('Stream proxy error: ' + err.message);
    else res.end();
  }
});

app.get('/api/hls-proxy', async (req, res) => {
  const resolved = resolveProxyTarget(req, '');
  const targetUrl = resolved?.url;
  const referer = resolved?.ref || '';
  const ua = resolved?.ua || CHROME_UA;
  if (!targetUrl) return res.status(400).send('Invalid HLS token');

  try {
    const headers = { 'User-Agent': ua, 'Accept': '*/*' };
    if (referer) headers['Referer'] = referer;

    const upstream = await fetch(targetUrl, { headers, redirect: 'follow', signal: AbortSignal.timeout(12000) });
    if (!upstream.ok) return res.status(upstream.status).send(`HLS HTTP ${upstream.status}`);

    const ct = upstream.headers.get('content-type') || '';
    const isManifest = targetUrl.includes('.m3u8') || ct.includes('mpegurl') || ct.includes('text/plain');

    if (isManifest) {
      const finalUrl = upstream.url || targetUrl;
      const body = await upstream.text();
      if (body.trim().startsWith('#EXTM3U')) {
        const rewritten = body.split(/\r?\n/).map(line => {
          const trimmed = line.trim();
          if (!trimmed) return line;
          if (trimmed.startsWith('#')) {
            return trimmed.replace(/URI="([^"]+)"/gi, (_, uri) => {
              const abs = new URL(uri, finalUrl).toString();
              return `URI="${makeProxyUrl('/api/hls-proxy', abs, { ref: referer, ua })}"`;
            });
          }
          const abs = new URL(trimmed, finalUrl).toString();
          return makeProxyUrl('/api/hls-proxy', abs, { ref: referer, ua });
        }).join('\n');

        res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
        res.setHeader('Access-Control-Allow-Origin', '*');
        return res.send(rewritten);
      }
    }

    res.status(upstream.status);
    if (ct) res.setHeader('Content-Type', ct);
    res.setHeader('Access-Control-Allow-Origin', '*');
    if (upstream.body) {
      const reader = upstream.body.getReader();
      req.on('close', () => reader.cancel().catch(() => {}));
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        res.write(value);
      }
      res.end();
    } else res.end();
  } catch (err) {
    if (!res.headersSent) res.status(502).send(err.message);
    else res.end();
  }
});

// Landing Website (/), Admin Console (/admin), & Fallback (Web player disabled)
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'landing.html'));
});

app.get('/watch', (req, res) => {
  res.redirect('/');
});

app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'landing.html'));
});

app.listen(PORT, () => {
  console.log('====================================================');
  console.log(' CYNTRIA WORLD STREAM                               ');
  console.log(` URL: http://localhost:${PORT}`);
  console.log(' 7 Themes • Liquid Glass • Multi-Node Stream Engine ');
  console.log('====================================================');
  bootstrapSessionToken('en').catch(() => {});
});
