'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Transform, pipeline } = require('stream');

const TRANSFER_HTML_PATH = path.join(__dirname, 'www', 'transfer.html');
const MB = 1024 * 1024;
const UINT32_MAX = 0xFFFFFFFFn;
const MAX_TTL_SEC = 30 * 86400; // Max retention: 30 days
const ONE_TIME_MAX_TTL_SEC = 7 * 86400; // Max retention for un-downloaded one-time files: 7 days
const UPLOADING_STALE_MS = 6 * 3600 * 1000; // Keep incomplete uploads for 6 hours
const PREVIEW_LIMIT = 512 * 1024; // Text preview limit: 512 KB
const MAX_FILES_PER_SESSION = 20;
const MAX_AUTH_ENTRIES = 5000;

const RETENTIONS = [
  { key: 'one-time', label: 'One-time download (deleted after 1 download, max 7 days)' },
  { key: '3600', label: '1 Hour' },
  { key: '21600', label: '6 Hours' },
  { key: '86400', label: '1 Day' },
  { key: '259200', label: '3 Days' },
  { key: '604800', label: '7 Days' },
  { key: '1209600', label: '14 Days' },
  { key: '2592000', label: '30 Days' },
];
const VALID_RETENTION_KEYS = new Set(RETENTIONS.map((r) => r.key));

function getConfig() {
  const dataDir = process.env.FS_DATA_DIR || path.join(__dirname, 'data');
  const uploadPass = process.env.FS_UPLOAD_PASS || '';
  const adminPass = process.env.FS_ADMIN_PASS || uploadPass;
  const maxFileMB = Math.max(1, Number(process.env.FS_MAX_FILE_MB) || 2048);
  const maxTotalMB = Math.max(maxFileMB, Number(process.env.FS_MAX_TOTAL_MB) || 10240);
  const chunkMB = Math.min(50, Math.max(1, Number(process.env.FS_CHUNK_MB) || 8));
  const defaultTtl = String(process.env.FS_DEFAULT_TTL || '86400');

  const maxFails = Math.max(1, Math.floor(Number(process.env.FS_MAX_FAILS) || 5));
  const failWindowSec = Math.max(30, Math.floor(Number(process.env.FS_FAIL_WINDOW_SEC) || 600));
  const lockoutSec = Math.max(10, Math.floor(Number(process.env.FS_LOCKOUT_SEC) || 300));
  const maxLockoutSec = Math.max(lockoutSec, Math.floor(Number(process.env.FS_MAX_LOCKOUT_SEC) || 3600));
  const trustProxy = process.env.FS_TRUST_PROXY === '1';

  return {
    dataDir,
    filesDir: path.join(dataDir, 'files'),
    tmpDir: path.join(dataDir, 'tmp'),
    metaFile: path.join(dataDir, 'meta.json'),
    metaTmp: path.join(dataDir, 'meta.json.tmp'),
    uploadPass,
    adminPass,
    maxFileBytes: maxFileMB * MB,
    maxTotalBytes: maxTotalMB * MB,
    chunkBytes: chunkMB * MB,
    maxFileMB,
    maxTotalMB,
    chunkMB,
    defaultRetention: VALID_RETENTION_KEYS.has(defaultTtl) ? defaultTtl : '86400',
    maxFails,
    failWindowMs: failWindowSec * 1000,
    lockoutSec,
    maxLockoutSec,
    trustProxy,
  };
}

const initCfg = getConfig();
fs.mkdirSync(initCfg.filesDir, { recursive: true });
fs.mkdirSync(initCfg.tmpDir, { recursive: true });

if (!initCfg.uploadPass) {
  console.warn('[fileShare] Warning: FS_UPLOAD_PASS is not set in .env; upload and admin endpoints are disabled.');
}

let cachedHtml = null;
function getTransferHtml() {
  if (!cachedHtml || process.env.NODE_ENV !== 'production') {
    cachedHtml = fs.readFileSync(TRANSFER_HTML_PATH);
  }
  return cachedHtml;
}

let meta = Object.create(null);
const pendingUploads = new Map(); // uploadId -> { sid, fid, name, expectedSize, offset, busy, partPath, createdAt }
const authFailures = new Map(); // scopeKey -> { count, firstFailAt, strikes, lockedUntil, lastSeen }
let activeStreamingBytes = 0;

function loadMeta() {
  const cfg = getConfig();
  try {
    if (fs.existsSync(cfg.metaFile)) {
      const parsed = JSON.parse(fs.readFileSync(cfg.metaFile, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        meta = Object.assign(Object.create(null), parsed);
      }
    }
  } catch (err) {
    console.error('[fileShare] Failed to read meta.json, resetting to empty index:', err.message);
    meta = Object.create(null);
  }
}

function saveMeta() {
  const cfg = getConfig();
  fs.writeFileSync(cfg.metaTmp, JSON.stringify(meta, null, 2), 'utf8');
  fs.renameSync(cfg.metaTmp, cfg.metaFile);
}

loadMeta();

// --- Brute-force protection helpers ---

function getClientIp(req) {
  const cfg = getConfig();
  if (cfg.trustProxy) {
    const cfIp = req.headers['cf-connecting-ip'];
    if (cfIp) return String(cfIp).trim().slice(0, 64);
    const xff = req.headers['x-forwarded-for'];
    if (xff) return String(xff).split(',')[0].trim().slice(0, 64);
  }
  return String((req.socket && req.socket.remoteAddress) || 'unknown');
}

function pruneAuthFailures(now = Date.now()) {
  const cfg = getConfig();
  const maxIdleMs = Math.max(cfg.failWindowMs * 2, cfg.maxLockoutSec * 1000);
  for (const [key, entry] of authFailures.entries()) {
    if (entry.lockedUntil <= now && now - entry.lastSeen > maxIdleMs) {
      authFailures.delete(key);
    }
  }
}

function getLockStatus(key) {
  const entry = authFailures.get(key);
  if (!entry) return { locked: false, retryAfter: 0 };
  const now = Date.now();
  if (entry.lockedUntil > now) {
    return { locked: true, retryAfter: Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000)) };
  }
  return { locked: false, retryAfter: 0 };
}

function recordAuthFailure(key) {
  const cfg = getConfig();
  const now = Date.now();
  if (authFailures.size >= MAX_AUTH_ENTRIES) {
    pruneAuthFailures(now);
    if (authFailures.size >= MAX_AUTH_ENTRIES) {
      const oldestKey = authFailures.keys().next().value;
      if (oldestKey !== undefined) authFailures.delete(oldestKey);
    }
  }

  let entry = authFailures.get(key);
  if (entry && entry.lockedUntil > now) {
    return {
      locked: true,
      retryAfter: Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000)),
      attemptsRemaining: 0,
    };
  }

  const maxStrikeIdleMs = Math.max(cfg.failWindowMs * 2, cfg.maxLockoutSec * 1000);
  if (!entry || now - entry.firstFailAt > cfg.failWindowMs) {
    const keepStrikes = entry && (now - entry.lastSeen <= maxStrikeIdleMs) ? entry.strikes : 0;
    entry = { count: 0, firstFailAt: now, strikes: keepStrikes, lockedUntil: 0, lastSeen: now };
  }

  entry.count += 1;
  entry.lastSeen = now;

  if (entry.count >= cfg.maxFails) {
    entry.strikes += 1;
    entry.count = 0;
    const multiplier = Math.pow(2, Math.min(entry.strikes - 1, 10));
    const cooldownSec = Math.min(cfg.maxLockoutSec, cfg.lockoutSec * multiplier);
    entry.lockedUntil = now + cooldownSec * 1000;
    authFailures.set(key, entry);
    return { locked: true, retryAfter: cooldownSec, attemptsRemaining: 0 };
  }

  authFailures.set(key, entry);
  return {
    locked: false,
    retryAfter: 0,
    attemptsRemaining: cfg.maxFails - entry.count,
  };
}

function recordAuthSuccess(key) {
  authFailures.delete(key);
}

function formatDuration(seconds) {
  const s = Math.max(1, Math.ceil(seconds));
  if (s >= 60) {
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return rem > 0 ? `${m}m ${rem}s` : `${m}m`;
  }
  return `${s}s`;
}

function sendTooManyRequests(res, retryAfter, extra = {}) {
  if (res.headersSent) return;
  const body = Buffer.from(JSON.stringify({
    error: `Too many failed attempts. Please wait ${formatDuration(retryAfter)} before trying again.`,
    locked: true,
    retryAfter,
    ...extra,
  }), 'utf8');
  res.writeHead(429, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'retry-after': String(retryAfter),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

// --- Crypto & request helpers ---

function sha256Buf(str) {
  return crypto.createHash('sha256').update(String(str)).digest();
}

function safeEqual(a, b) {
  if (!a || !b) return false;
  return crypto.timingSafeEqual(sha256Buf(a), sha256Buf(b));
}

function safeDecode(val) {
  if (!val) return '';
  try {
    return decodeURIComponent(String(val));
  } catch {
    return String(val);
  }
}

function extractToken(req, parsedUrl) {
  const auth = req.headers['authorization'] || '';
  if (auth.startsWith('Bearer ')) return safeDecode(auth.slice(7).trim());
  if (req.headers['x-auth-token']) return safeDecode(req.headers['x-auth-token']);
  if (parsedUrl.searchParams.get('key')) return parsedUrl.searchParams.get('key');
  return '';
}

function extractDownloadPassword(req, parsedUrl) {
  const hasHeader = Object.hasOwn(req.headers, 'x-download-pass') && req.headers['x-download-pass'] !== '';
  const hasParam = parsedUrl.searchParams.has('p') && parsedUrl.searchParams.get('p') !== '';
  if (hasHeader) return { provided: true, value: safeDecode(req.headers['x-download-pass']) };
  if (hasParam) return { provided: true, value: parsedUrl.searchParams.get('p') || '' };
  return { provided: false, value: '' };
}

function requireSecretAuth(req, res, parsedUrl, scope, expectedSecret, label) {
  if (!expectedSecret) {
    sendJson(res, 403, { error: `FS_UPLOAD_PASS is not configured in .env; ${label} endpoints are disabled` });
    return false;
  }
  const key = `${scope}:${getClientIp(req)}`;
  const lock = getLockStatus(key);
  if (lock.locked) {
    sendTooManyRequests(res, lock.retryAfter);
    return false;
  }

  const token = extractToken(req, parsedUrl);
  if (safeEqual(token, expectedSecret)) {
    recordAuthSuccess(key);
    return true;
  }

  const fail = recordAuthFailure(key);
  if (fail.locked) {
    sendTooManyRequests(res, fail.retryAfter);
    return false;
  }
  const attemptWord = fail.attemptsRemaining === 1 ? 'attempt' : 'attempts';
  sendJson(res, 401, {
    error: `Invalid ${label} password (${fail.attemptsRemaining} ${attemptWord} remaining before cooldown)`,
    attemptsRemaining: fail.attemptsRemaining,
  });
  return false;
}

function requireUploadAuth(req, res, parsedUrl) {
  return requireSecretAuth(req, res, parsedUrl, 'upload', getConfig().uploadPass, 'upload');
}

function requireAdminAuth(req, res, parsedUrl) {
  return requireSecretAuth(req, res, parsedUrl, 'admin', getConfig().adminPass, 'admin');
}

function requireDownloadAuth(req, res, parsedUrl, session, { htmlRedirect = false } = {}) {
  if (!session.passHash) return true;

  const { provided, value } = extractDownloadPassword(req, parsedUrl);
  const acceptHtml = (req.headers['accept'] || '').includes('text/html');
  const key = `dl:${session.sid}:${getClientIp(req)}`;

  // Redirect plain browser navigation without a password query directly to the share gate
  if (htmlRedirect && req.method === 'GET' && acceptHtml && !provided) {
    res.writeHead(302, { location: `/s/${session.sid}`, 'cache-control': 'no-store' });
    res.end();
    return false;
  }

  const lock = getLockStatus(key);
  if (lock.locked) {
    sendTooManyRequests(res, lock.retryAfter, {
      hasPass: true,
      sid: session.sid,
      expiresAt: session.expiresAt,
      oneTime: Boolean(session.oneTime),
    });
    return false;
  }

  if (!provided) {
    sendJson(res, 401, {
      error: 'This share is password-protected',
      hasPass: true,
      sid: session.sid,
      expiresAt: session.expiresAt,
      oneTime: Boolean(session.oneTime),
    });
    return false;
  }

  const gotHash = sha256Buf(value).toString('hex');
  const matched = crypto.timingSafeEqual(Buffer.from(gotHash, 'hex'), Buffer.from(session.passHash, 'hex'));
  if (matched) {
    recordAuthSuccess(key);
    return true;
  }

  const fail = recordAuthFailure(key);
  if (fail.locked) {
    sendTooManyRequests(res, fail.retryAfter, {
      hasPass: true,
      sid: session.sid,
      expiresAt: session.expiresAt,
      oneTime: Boolean(session.oneTime),
    });
    return false;
  }
  const attemptWord = fail.attemptsRemaining === 1 ? 'attempt' : 'attempts';
  sendJson(res, 401, {
    error: `Invalid download password (${fail.attemptsRemaining} ${attemptWord} remaining before cooldown)`,
    hasPass: true,
    attemptsRemaining: fail.attemptsRemaining,
    sid: session.sid,
    expiresAt: session.expiresAt,
    oneTime: Boolean(session.oneTime),
  });
  return false;
}

// --- Storage & metadata helpers ---

function getDiskUsedBytes() {
  let total = 0;
  for (const sid of Object.keys(meta)) {
    const files = meta[sid].files || {};
    for (const fid of Object.keys(files)) {
      total += files[fid].size || 0;
    }
  }
  for (const up of pendingUploads.values()) {
    total += up.offset || 0;
  }
  return total;
}

function isValidId(id) {
  return /^[a-f0-9]{16,32}$/.test(id || '');
}

function sanitizeName(raw) {
  const decoded = safeDecode(raw || 'unnamed.bin');
  const winNormalized = decoded.replace(/\\/g, '/');
  const base = path.basename(winNormalized);
  const cleaned = base.replace(/[\x00-\x1f\x7f]/g, '_').slice(0, 180);
  if (!cleaned || cleaned === '.' || cleaned === '..') return 'unnamed.bin';
  return cleaned;
}

function sanitizeComment(raw) {
  return String(raw || '').replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim().slice(0, 500);
}

function contentDisposition(filename) {
  const clean = String(filename || 'file').replace(/[\r\n"]/g, '_');
  const ascii = clean.replace(/[^\x20-\x7E]/g, '_') || 'file';
  const encoded = encodeURIComponent(clean).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`;
}

function sendJson(res, status, obj) {
  if (res.headersSent) return;
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

function readJsonBody(req, limit = 65536) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        req.destroy();
        reject(new Error('BODY_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function unlinkSafe(filePath) {
  fs.unlink(filePath, () => {});
}

function removeSession(sid) {
  const cfg = getConfig();
  const session = meta[sid];
  if (session && session.files) {
    for (const fid of Object.keys(session.files)) {
      unlinkSafe(path.join(cfg.filesDir, fid));
    }
  }
  for (const [uid, up] of pendingUploads.entries()) {
    if (up.sid === sid) {
      unlinkSafe(up.partPath);
      pendingUploads.delete(uid);
    }
  }
  delete meta[sid];
}

function removeFile(sid, fid) {
  const cfg = getConfig();
  const session = meta[sid];
  if (!session || !session.files || !Object.hasOwn(session.files, fid)) return false;
  delete session.files[fid];
  unlinkSafe(path.join(cfg.filesDir, fid));
  if (Object.keys(session.files).length === 0 && session.status === 'ready') {
    delete meta[sid];
  }
  return true;
}

function cleanup() {
  const cfg = getConfig();
  const now = Date.now();
  let changed = false;

  const liveFids = new Set();
  for (const sid of Object.keys(meta)) {
    const s = meta[sid];
    const expiredReady = s.status === 'ready' && now >= s.expiresAt;
    const staleUploading = s.status === 'uploading' && now - s.createdAt > UPLOADING_STALE_MS;
    const emptyReady = s.status === 'ready' && (!s.files || Object.keys(s.files).length === 0);

    if (expiredReady || staleUploading || emptyReady) {
      removeSession(sid);
      changed = true;
      continue;
    }

    if (s.files) {
      for (const fid of Object.keys(s.files)) {
        const fPath = path.join(cfg.filesDir, fid);
        if (!fs.existsSync(fPath)) {
          delete s.files[fid];
          changed = true;
        } else {
          liveFids.add(fid);
        }
      }
      if (s.status === 'ready' && Object.keys(s.files).length === 0) {
        delete meta[sid];
        changed = true;
      }
    }
  }

  for (const [uid, up] of pendingUploads.entries()) {
    if (!Object.hasOwn(meta, up.sid) || now - up.createdAt > UPLOADING_STALE_MS) {
      unlinkSafe(up.partPath);
      pendingUploads.delete(uid);
    }
  }

  if (changed) saveMeta();
  pruneAuthFailures(now);

  // Clean up orphaned data files (older than 1 hour)
  fs.readdir(cfg.filesDir, (err, names) => {
    if (err) return;
    const t = Date.now();
    for (const name of names) {
      if (liveFids.has(name)) continue;
      const full = path.join(cfg.filesDir, name);
      fs.stat(full, (e, st) => {
        if (!e && st.isFile() && t - st.mtimeMs > 3600 * 1000) unlinkSafe(full);
      });
    }
  });

  // Clean up orphaned temporary chunks (older than 6 hours)
  const liveParts = new Set(Array.from(pendingUploads.values()).map((u) => path.basename(u.partPath)));
  fs.readdir(cfg.tmpDir, (err, names) => {
    if (err) return;
    const t = Date.now();
    for (const name of names) {
      if (liveParts.has(name)) continue;
      const full = path.join(cfg.tmpDir, name);
      fs.stat(full, (e, st) => {
        if (!e && st.isFile() && t - st.mtimeMs > UPLOADING_STALE_MS) unlinkSafe(full);
      });
    }
  });
}

cleanup();
const cleanupTimer = setInterval(cleanup, 10 * 60 * 1000);
cleanupTimer.unref();

function stopCleanup() {
  clearInterval(cleanupTimer);
}

// --- Zero-dependency streaming ZIP (STORE + Data Descriptor + ZIP64) ---

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32Update(crc, buf) {
  let c = (crc ^ 0xFFFFFFFF) >>> 0;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  }
  return (c ^ 0xFFFFFFFF) >>> 0;
}

function toDosDateTime(ms) {
  const d = new Date(ms || Date.now());
  const year = Math.min(2107, Math.max(1980, d.getUTCFullYear()));
  const dosTime = (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | Math.floor(d.getUTCSeconds() / 2);
  const dosDate = ((year - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate();
  return { dosTime: dosTime & 0xFFFF, dosDate: dosDate & 0xFFFF };
}

function deduplicateZipNames(rawEntries) {
  const used = new Set();
  return rawEntries.map((item) => {
    const clean = sanitizeName(item.name).replace(/[/\\]/g, '_') || 'file.bin';
    const ext = path.extname(clean);
    const stem = ext ? clean.slice(0, -ext.length) : clean;
    let candidate = clean;
    let counter = 1;
    while (used.has(candidate.toLowerCase())) {
      candidate = `${stem} (${counter})${ext}`;
      counter += 1;
    }
    used.add(candidate.toLowerCase());
    return { ...item, zipName: candidate };
  });
}

function buildZipLayout(rawEntries) {
  const namedEntries = deduplicateZipNames(rawEntries);
  let offset = 0n;
  let cdSize = 0n;
  const entries = [];

  for (const item of namedEntries) {
    const nameBuf = Buffer.from(item.zipName, 'utf8');
    const size = BigInt(item.actualSize);
    const hasDd = size > 0n;
    const entryUseZip64 = size >= UINT32_MAX;
    const flags = hasDd ? 0x0808 : 0x0800; // Bit 3 = Data Descriptor, Bit 11 = UTF-8
    const { dosTime, dosDate } = toDosDateTime(item.createdAt);

    let lfhExtra = Buffer.alloc(0);
    if (entryUseZip64) {
      lfhExtra = Buffer.alloc(20);
      lfhExtra.writeUInt16LE(0x0001, 0);
      lfhExtra.writeUInt16LE(16, 2);
      lfhExtra.writeBigUInt64LE(size, 4);
      lfhExtra.writeBigUInt64LE(size, 12);
    }

    const localHeaderOffset = offset;
    const needSize64 = size >= UINT32_MAX;
    const needOffset64 = localHeaderOffset >= UINT32_MAX;
    const extraParts = [];
    if (needSize64) {
      const b = Buffer.alloc(16);
      b.writeBigUInt64LE(size, 0);
      b.writeBigUInt64LE(size, 8);
      extraParts.push(b);
    }
    if (needOffset64) {
      const b = Buffer.alloc(8);
      b.writeBigUInt64LE(localHeaderOffset, 0);
      extraParts.push(b);
    }
    let cdExtra = Buffer.alloc(0);
    if (extraParts.length > 0) {
      const payload = Buffer.concat(extraParts);
      cdExtra = Buffer.alloc(4 + payload.length);
      cdExtra.writeUInt16LE(0x0001, 0);
      cdExtra.writeUInt16LE(payload.length, 2);
      payload.copy(cdExtra, 4);
    }

    const localHeaderLen = BigInt(30 + nameBuf.length + lfhExtra.length);
    const ddLen = hasDd ? (entryUseZip64 ? 24n : 16n) : 0n;
    const cdEntryLen = BigInt(46 + nameBuf.length + cdExtra.length);

    entries.push({
      fid: item.fid,
      diskPath: item.diskPath,
      nameBuf,
      size,
      hasDd,
      entryUseZip64,
      needSize64,
      needOffset64,
      needZip64: entryUseZip64 || needSize64 || needOffset64,
      flags,
      dosTime,
      dosDate,
      lfhExtra,
      cdExtra,
      localHeaderOffset,
    });

    offset += localHeaderLen + size + ddLen;
    cdSize += cdEntryLen;
  }

  const cdOffset = offset;
  const needZip64Eocd = entries.length >= 0xFFFF || cdSize >= UINT32_MAX || cdOffset >= UINT32_MAX;
  const endLen = needZip64Eocd ? 98n : 22n; // 56 (ZIP64 EOCD) + 20 (Locator) + 22 (EOCD)
  return {
    entries,
    cdOffset,
    cdSize,
    needZip64Eocd,
    totalBytes: cdOffset + cdSize + endLen,
  };
}

function makeLocalHeader(entry) {
  const buf = Buffer.alloc(30 + entry.nameBuf.length + entry.lfhExtra.length);
  buf.writeUInt32LE(0x04034b50, 0);
  buf.writeUInt16LE(entry.entryUseZip64 ? 45 : 20, 4);
  buf.writeUInt16LE(entry.flags, 6);
  buf.writeUInt16LE(0, 8); // STORE
  buf.writeUInt16LE(entry.dosTime, 10);
  buf.writeUInt16LE(entry.dosDate, 12);
  buf.writeUInt32LE(0, 14); // CRC32 written in data descriptor
  buf.writeUInt32LE(entry.entryUseZip64 ? 0xFFFFFFFF : 0, 18);
  buf.writeUInt32LE(entry.entryUseZip64 ? 0xFFFFFFFF : 0, 22);
  buf.writeUInt16LE(entry.nameBuf.length, 26);
  buf.writeUInt16LE(entry.lfhExtra.length, 28);
  entry.nameBuf.copy(buf, 30);
  if (entry.lfhExtra.length > 0) entry.lfhExtra.copy(buf, 30 + entry.nameBuf.length);
  return buf;
}

function makeDataDescriptor(entry, crc) {
  if (!entry.hasDd) return null;
  if (entry.entryUseZip64) {
    const buf = Buffer.alloc(24);
    buf.writeUInt32LE(0x08074b50, 0);
    buf.writeUInt32LE(crc >>> 0, 4);
    buf.writeBigUInt64LE(entry.size, 8);
    buf.writeBigUInt64LE(entry.size, 16);
    return buf;
  }
  const buf = Buffer.alloc(16);
  buf.writeUInt32LE(0x08074b50, 0);
  buf.writeUInt32LE(crc >>> 0, 4);
  buf.writeUInt32LE(Number(entry.size), 8);
  buf.writeUInt32LE(Number(entry.size), 12);
  return buf;
}

function makeCentralDirHeader(entry, crc) {
  const buf = Buffer.alloc(46 + entry.nameBuf.length + entry.cdExtra.length);
  buf.writeUInt32LE(0x02014b50, 0);
  buf.writeUInt16LE(entry.needZip64 ? 45 : 20, 4);
  buf.writeUInt16LE(entry.needZip64 ? 45 : 20, 6);
  buf.writeUInt16LE(entry.flags, 8);
  buf.writeUInt16LE(0, 10); // STORE
  buf.writeUInt16LE(entry.dosTime, 12);
  buf.writeUInt16LE(entry.dosDate, 14);
  buf.writeUInt32LE(crc >>> 0, 16);
  buf.writeUInt32LE(entry.needSize64 ? 0xFFFFFFFF : Number(entry.size), 20);
  buf.writeUInt32LE(entry.needSize64 ? 0xFFFFFFFF : Number(entry.size), 24);
  buf.writeUInt16LE(entry.nameBuf.length, 28);
  buf.writeUInt16LE(entry.cdExtra.length, 30);
  buf.writeUInt16LE(0, 32); // File comment length
  buf.writeUInt16LE(0, 34); // Disk number start
  buf.writeUInt16LE(0, 36); // Internal file attributes
  buf.writeUInt32LE(0, 38); // External file attributes
  buf.writeUInt32LE(entry.needOffset64 ? 0xFFFFFFFF : Number(entry.localHeaderOffset), 42);
  entry.nameBuf.copy(buf, 46);
  if (entry.cdExtra.length > 0) entry.cdExtra.copy(buf, 46 + entry.nameBuf.length);
  return buf;
}

function makeEndRecords(layout) {
  const count = layout.entries.length;
  const parts = [];
  if (layout.needZip64Eocd) {
    const z64 = Buffer.alloc(56);
    z64.writeUInt32LE(0x06064b50, 0);
    z64.writeBigUInt64LE(44n, 4);
    z64.writeUInt16LE(45, 12);
    z64.writeUInt16LE(45, 14);
    z64.writeUInt32LE(0, 16);
    z64.writeUInt32LE(0, 20);
    z64.writeBigUInt64LE(BigInt(count), 24);
    z64.writeBigUInt64LE(BigInt(count), 32);
    z64.writeBigUInt64LE(layout.cdSize, 40);
    z64.writeBigUInt64LE(layout.cdOffset, 48);

    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0);
    loc.writeUInt32LE(0, 4);
    loc.writeBigUInt64LE(layout.cdOffset + layout.cdSize, 8);
    loc.writeUInt32LE(1, 16);

    parts.push(z64, loc);
  }

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(count >= 0xFFFF ? 0xFFFF : count, 8);
  eocd.writeUInt16LE(count >= 0xFFFF ? 0xFFFF : count, 10);
  eocd.writeUInt32LE(layout.cdSize >= UINT32_MAX ? 0xFFFFFFFF : Number(layout.cdSize), 12);
  eocd.writeUInt32LE(layout.cdOffset >= UINT32_MAX ? 0xFFFFFFFF : Number(layout.cdOffset), 16);
  eocd.writeUInt16LE(0, 20);
  parts.push(eocd);

  return Buffer.concat(parts);
}

function writeChunk(res, buf, state) {
  if (state.aborted || res.destroyed || res.writableEnded) return Promise.resolve(false);
  return new Promise((resolve) => {
    const ok = res.write(buf);
    if (ok) return resolve(true);
    const onDrain = () => {
      res.removeListener('close', onClose);
      resolve(!state.aborted);
    };
    const onClose = () => {
      res.removeListener('drain', onDrain);
      resolve(false);
    };
    res.once('drain', onDrain);
    res.once('close', onClose);
  });
}

async function pipeFileWithCrc(diskPath, expectedSize, res, state) {
  let crc = 0;
  let bytesRead = 0n;
  const rs = fs.createReadStream(diskPath);
  state.currentStream = rs;
  try {
    for await (const chunk of rs) {
      if (state.aborted || res.destroyed) return null;
      bytesRead += BigInt(chunk.length);
      if (bytesRead > expectedSize) throw new Error('FILE_SIZE_CHANGED');
      crc = crc32Update(crc, chunk);
      const ok = await writeChunk(res, chunk, state);
      if (!ok) return null;
    }
    if (bytesRead !== expectedSize) throw new Error('FILE_SIZE_CHANGED');
    return crc >>> 0;
  } finally {
    state.currentStream = null;
    if (!rs.destroyed) rs.destroy();
  }
}

async function streamZipArchive(layout, res, state) {
  const cdChunks = [];
  for (const entry of layout.entries) {
    if (state.aborted || res.destroyed) return;
    if (!(await writeChunk(res, makeLocalHeader(entry), state))) return;

    let crc = 0;
    if (entry.size > 0n) {
      crc = await pipeFileWithCrc(entry.diskPath, entry.size, res, state);
      if (crc === null) return;
    }

    const dd = makeDataDescriptor(entry, crc);
    if (dd && !(await writeChunk(res, dd, state))) return;
    cdChunks.push(makeCentralDirHeader(entry, crc));
  }

  for (const cd of cdChunks) {
    if (!(await writeChunk(res, cd, state))) return;
  }

  if (!(await writeChunk(res, makeEndRecords(layout), state))) return;
  if (!state.aborted && !res.destroyed && !res.writableEnded) {
    res.end();
  }
}

// --- Serializers & handlers ---

function serializeSession(session, includeFiles = true) {
  const files = [];
  let totalSize = 0;
  const fMap = session.files || {};
  for (const fid of Object.keys(fMap)) {
    const f = fMap[fid];
    totalSize += f.size || 0;
    if (includeFiles) {
      files.push({
        id: fid,
        name: f.name,
        size: f.size,
        downloads: f.downloads || 0,
        oneTime: Boolean(f.oneTime),
        downloadUrl: `/d/${session.sid}/${fid}`,
        previewUrl: `/v/${session.sid}/${fid}`,
      });
    }
  }
  return {
    sid: session.sid,
    status: session.status,
    comment: session.comment || '',
    createdAt: session.createdAt,
    expiresAt: session.expiresAt,
    oneTime: Boolean(session.oneTime),
    hasPass: Boolean(session.passHash),
    fileCount: Object.keys(fMap).length,
    totalSize,
    shareUrl: `/s/${session.sid}`,
    zipUrl: `/z/${session.sid}`,
    files: includeFiles ? files : undefined,
  };
}

function parseRetention(raw, fallback) {
  const key = String(raw || fallback || '86400');
  if (key === 'one-time') {
    return { oneTime: true, ttlSec: ONE_TIME_MAX_TTL_SEC };
  }
  const num = Number(key);
  if (Number.isFinite(num) && num >= 60) {
    return { oneTime: false, ttlSec: Math.min(Math.floor(num), MAX_TTL_SEC) };
  }
  return { oneTime: false, ttlSec: 86400 };
}

async function handleCreateSession(req, res, parsedUrl) {
  const cfg = getConfig();
  if (!requireUploadAuth(req, res, parsedUrl)) {
    req.resume();
    return;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    return sendJson(res, err.message === 'BODY_TOO_LARGE' ? 413 : 400, { error: 'Invalid or oversized request body' });
  }

  const rawFiles = Array.isArray(body.files) ? body.files : [];
  if (rawFiles.length === 0) return sendJson(res, 400, { error: 'No files selected' });
  if (rawFiles.length > MAX_FILES_PER_SESSION) {
    return sendJson(res, 400, { error: `Maximum ${MAX_FILES_PER_SESSION} files per session` });
  }

  let batchBytes = 0;
  const prepared = [];
  for (const rf of rawFiles) {
    const size = Number(rf && rf.size);
    if (!Number.isInteger(size) || size < 0) {
      return sendJson(res, 400, { error: 'Invalid file size' });
    }
    if (size > cfg.maxFileBytes) {
      return sendJson(res, 413, { error: `File "${sanitizeName(rf.name)}" exceeds the per-file limit of ${cfg.maxFileMB} MB` });
    }
    batchBytes += size;
    prepared.push({ name: sanitizeName(rf.name), size });
  }

  if (getDiskUsedBytes() + activeStreamingBytes + batchBytes > cfg.maxTotalBytes) {
    return sendJson(res, 507, { error: `Insufficient storage quota (total limit: ${cfg.maxTotalMB} MB)` });
  }

  const { oneTime, ttlSec } = parseRetention(body.retention, cfg.defaultRetention);
  const comment = sanitizeComment(body.comment);
  const dlPass = typeof body.password === 'string' && body.password.length > 0 ? body.password : '';

  const sid = crypto.randomBytes(8).toString('hex');
  const now = Date.now();
  const session = {
    sid,
    status: 'uploading',
    comment,
    createdAt: now,
    expiresAt: now + UPLOADING_STALE_MS,
    ttlSec,
    oneTime,
    passHash: dlPass ? sha256Buf(dlPass).toString('hex') : null,
    files: Object.create(null),
  };

  const uploads = [];
  for (const pf of prepared) {
    const fid = crypto.randomBytes(8).toString('hex');
    if (pf.size === 0) {
      fs.writeFileSync(path.join(cfg.filesDir, fid), Buffer.alloc(0));
      session.files[fid] = {
        name: pf.name,
        size: 0,
        downloads: 0,
        oneTime,
        createdAt: now,
      };
      uploads.push({ name: pf.name, size: 0, fid, uploadId: null, done: true });
    } else {
      const uploadId = crypto.randomBytes(12).toString('hex');
      const partPath = path.join(cfg.tmpDir, `${uploadId}.part`);
      pendingUploads.set(uploadId, {
        sid,
        fid,
        name: pf.name,
        expectedSize: pf.size,
        offset: 0,
        busy: false,
        partPath,
        createdAt: now,
      });
      uploads.push({ name: pf.name, size: pf.size, fid, uploadId, done: false });
    }
  }

  meta[sid] = session;
  saveMeta();

  sendJson(res, 201, {
    sid,
    chunkBytes: cfg.chunkBytes,
    uploads,
  });
}

function handleChunkUpload(req, res, parsedUrl, uploadId) {
  const cfg = getConfig();
  if (!requireUploadAuth(req, res, parsedUrl)) {
    req.resume();
    return;
  }

  const up = pendingUploads.get(uploadId);
  if (!up || !Object.hasOwn(meta, up.sid)) {
    req.resume();
    return sendJson(res, 404, { error: 'Upload task not found or expired' });
  }
  if (up.busy) {
    req.resume();
    return sendJson(res, 409, { error: 'Chunk is currently being written; please retry shortly', offset: up.offset });
  }

  const offsetRaw = req.headers['x-upload-offset'] ?? parsedUrl.searchParams.get('offset') ?? '0';
  const clientOffset = Number(offsetRaw);
  if (!Number.isInteger(clientOffset) || clientOffset !== up.offset) {
    req.resume();
    return sendJson(res, 409, { error: 'Upload offset mismatch', offset: up.offset });
  }

  const contentLength = Number(req.headers['content-length'] || 0);
  if (contentLength > 0 && up.offset + contentLength > up.expectedSize) {
    req.resume();
    return sendJson(res, 400, { error: 'Chunk exceeds declared file size' });
  }

  // Truncate to expected offset if previous interrupted write left extra bytes
  try {
    if (fs.existsSync(up.partPath)) {
      const st = fs.statSync(up.partPath);
      if (st.size !== up.offset) fs.truncateSync(up.partPath, up.offset);
    }
  } catch {}

  up.busy = true;
  let received = 0;
  let added = 0;
  let limitErr = null;

  const limiter = new Transform({
    transform(chunk, _enc, cb) {
      received += chunk.length;
      if (up.offset + received > up.expectedSize) {
        limitErr = { status: 400, msg: 'Chunk exceeds declared file size' };
        return cb(new Error('SIZE_EXCEEDED'));
      }
      if (getDiskUsedBytes() + activeStreamingBytes + chunk.length > cfg.maxTotalBytes) {
        limitErr = { status: 507, msg: 'Total storage quota exceeded' };
        return cb(new Error('QUOTA_EXCEEDED'));
      }
      activeStreamingBytes += chunk.length;
      added += chunk.length;
      cb(null, chunk);
    },
  });

  const ws = fs.createWriteStream(up.partPath, { flags: 'a' });

  pipeline(req, limiter, ws, (err) => {
    activeStreamingBytes -= added;
    up.busy = false;

    if (err) {
      try {
        if (fs.existsSync(up.partPath)) fs.truncateSync(up.partPath, up.offset);
      } catch {}
      if (limitErr) return sendJson(res, limitErr.status, { error: limitErr.msg });
      return sendJson(res, 400, { error: 'Chunk upload interrupted; retry from the current offset', offset: up.offset });
    }

    up.offset += received;

    if (up.offset === up.expectedSize) {
      const session = meta[up.sid];
      if (!session) {
        unlinkSafe(up.partPath);
        pendingUploads.delete(uploadId);
        return sendJson(res, 404, { error: 'Session was deleted' });
      }
      try {
        fs.renameSync(up.partPath, path.join(cfg.filesDir, up.fid));
      } catch (mvErr) {
        return sendJson(res, 500, { error: 'Failed to save file: ' + mvErr.message });
      }
      session.files[up.fid] = {
        name: up.name,
        size: up.expectedSize,
        downloads: 0,
        oneTime: Boolean(session.oneTime),
        createdAt: Date.now(),
      };
      pendingUploads.delete(uploadId);
      saveMeta();
      return sendJson(res, 200, { ok: true, offset: up.offset, done: true, fid: up.fid });
    }

    return sendJson(res, 200, { ok: true, offset: up.offset, done: false });
  });
}

function handleFinalizeSession(req, res, parsedUrl, sid) {
  if (!requireUploadAuth(req, res, parsedUrl)) return;
  const session = meta[sid];
  if (!session) return sendJson(res, 404, { error: 'Session not found' });
  if (session.status === 'ready') {
    return sendJson(res, 200, serializeSession(session, true));
  }

  for (const [uid, up] of pendingUploads.entries()) {
    if (up.sid === sid) {
      unlinkSafe(up.partPath);
      pendingUploads.delete(uid);
    }
  }

  if (!session.files || Object.keys(session.files).length === 0) {
    removeSession(sid);
    saveMeta();
    return sendJson(res, 400, { error: 'No files finished uploading' });
  }

  const now = Date.now();
  session.status = 'ready';
  session.createdAt = now;
  session.expiresAt = now + (session.oneTime ? ONE_TIME_MAX_TTL_SEC : session.ttlSec) * 1000;
  saveMeta();

  sendJson(res, 200, serializeSession(session, true));
}

function handleSingleUpload(req, res, parsedUrl) {
  const cfg = getConfig();
  if (!requireUploadAuth(req, res, parsedUrl)) {
    req.resume();
    return;
  }

  const origName = sanitizeName(req.headers['x-file-name'] || parsedUrl.searchParams.get('name'));
  const oneTimeHeader = req.headers['x-one-time'] || parsedUrl.searchParams.get('onetime') || '';
  const ttlParam = oneTimeHeader === '1'
    ? 'one-time'
    : (req.headers['x-ttl'] || parsedUrl.searchParams.get('ttl') || cfg.defaultRetention);
  const { oneTime, ttlSec } = parseRetention(ttlParam, cfg.defaultRetention);
  const dlPass = req.headers['x-download-pass']
    ? safeDecode(req.headers['x-download-pass'])
    : (parsedUrl.searchParams.get('p') || '');
  const comment = sanitizeComment(safeDecode(req.headers['x-comment'] || parsedUrl.searchParams.get('comment') || ''));

  const contentLength = Number(req.headers['content-length'] || 0);
  if (contentLength > cfg.maxFileBytes) {
    req.resume();
    return sendJson(res, 413, { error: `File exceeds the per-file limit of ${cfg.maxFileMB} MB` });
  }
  if (contentLength > 0 && getDiskUsedBytes() + activeStreamingBytes + contentLength > cfg.maxTotalBytes) {
    req.resume();
    return sendJson(res, 507, { error: `Total storage quota exceeded (${cfg.maxTotalMB} MB)` });
  }

  const sid = crypto.randomBytes(8).toString('hex');
  const fid = crypto.randomBytes(8).toString('hex');
  const diskPath = path.join(cfg.filesDir, fid);
  const ws = fs.createWriteStream(diskPath, { flags: 'wx' });

  let received = 0;
  let added = 0;
  let limitErr = null;

  const limiter = new Transform({
    transform(chunk, _enc, cb) {
      received += chunk.length;
      if (received > cfg.maxFileBytes) {
        limitErr = { status: 413, msg: `File exceeds the per-file limit of ${cfg.maxFileMB} MB` };
        return cb(new Error('MAX_FILE_BYTES'));
      }
      if (getDiskUsedBytes() + activeStreamingBytes + chunk.length > cfg.maxTotalBytes) {
        limitErr = { status: 507, msg: 'Total storage quota exceeded' };
        return cb(new Error('QUOTA_EXCEEDED'));
      }
      activeStreamingBytes += chunk.length;
      added += chunk.length;
      cb(null, chunk);
    },
  });

  pipeline(req, limiter, ws, (err) => {
    activeStreamingBytes -= added;
    if (err) {
      unlinkSafe(diskPath);
      if (limitErr) return sendJson(res, limitErr.status, { error: limitErr.msg });
      return sendJson(res, 400, { error: 'Upload interrupted or write failed' });
    }

    const now = Date.now();
    meta[sid] = {
      sid,
      status: 'ready',
      comment,
      createdAt: now,
      expiresAt: now + (oneTime ? ONE_TIME_MAX_TTL_SEC : ttlSec) * 1000,
      ttlSec,
      oneTime,
      passHash: dlPass ? sha256Buf(dlPass).toString('hex') : null,
      files: {
        [fid]: {
          name: origName,
          size: received,
          downloads: 0,
          oneTime,
          createdAt: now,
        },
      },
    };
    saveMeta();

    sendJson(res, 201, {
      sid,
      fid,
      name: origName,
      size: received,
      oneTime,
      expiresAt: meta[sid].expiresAt,
      hasPass: Boolean(dlPass),
      shareUrl: `/s/${sid}`,
      downloadUrl: `/d/${sid}/${fid}`,
      previewUrl: `/v/${sid}/${fid}`,
    });
  });
}

function handleGetSession(req, res, parsedUrl, sid) {
  const session = meta[sid];
  if (!session || session.status !== 'ready') {
    return sendJson(res, 404, { error: 'Share link not found or expired' });
  }
  if (Date.now() >= session.expiresAt) {
    removeSession(sid);
    saveMeta();
    return sendJson(res, 404, { error: 'Share link has expired' });
  }
  if (!requireDownloadAuth(req, res, parsedUrl, session, { htmlRedirect: false })) return;
  sendJson(res, 200, serializeSession(session, true));
}

function handleDownload(req, res, parsedUrl, sid, fid) {
  const cfg = getConfig();
  const session = meta[sid];
  if (!session || session.status !== 'ready' || !session.files || !Object.hasOwn(session.files, fid)) {
    return sendJson(res, 404, { error: 'File not found or expired' });
  }
  if (Date.now() >= session.expiresAt) {
    removeSession(sid);
    saveMeta();
    return sendJson(res, 404, { error: 'Share has expired' });
  }
  if (!requireDownloadAuth(req, res, parsedUrl, session, { htmlRedirect: true })) return;

  const file = session.files[fid];
  const filePath = path.join(cfg.filesDir, fid);
  if (!fs.existsSync(filePath)) {
    removeFile(sid, fid);
    saveMeta();
    return sendJson(res, 404, { error: 'File is missing or has been deleted' });
  }
  if (file.oneTime && file.downloads >= 1) {
    return sendJson(res, 404, { error: 'This one-time file has already been downloaded or is currently downloading' });
  }

  res.writeHead(200, {
    'content-type': 'application/octet-stream',
    'content-length': file.size,
    'content-disposition': contentDisposition(file.name),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });

  if (req.method === 'HEAD') return res.end();

  file.downloads = (file.downloads || 0) + 1;
  saveMeta();

  let completed = false;
  const rs = fs.createReadStream(filePath);
  rs.on('error', () => {
    if (!res.headersSent) res.writeHead(500);
    res.end();
  });
  const onFinish = () => {
    completed = true;
    if (file.oneTime && meta[sid] && meta[sid].files && meta[sid].files[fid]) {
      removeFile(sid, fid);
      saveMeta();
    }
  };
  res.once('finish', onFinish);
  res.once('close', () => {
    res.removeListener('finish', onFinish);
    if (!rs.destroyed) rs.destroy();
    if (!completed && meta[sid] && meta[sid].files && meta[sid].files[fid] && meta[sid].files[fid].downloads > 0) {
      meta[sid].files[fid].downloads -= 1;
      saveMeta();
    }
  });
  rs.pipe(res);
}

function handleZipDownload(req, res, parsedUrl, sid) {
  const cfg = getConfig();
  const session = meta[sid];
  if (!session || session.status !== 'ready') {
    return sendJson(res, 404, { error: 'Share link not found or expired' });
  }
  if (Date.now() >= session.expiresAt) {
    removeSession(sid);
    saveMeta();
    return sendJson(res, 404, { error: 'Share has expired' });
  }
  if (!requireDownloadAuth(req, res, parsedUrl, session, { htmlRedirect: true })) return;

  const rawEntries = [];
  let removedMissing = false;
  for (const [fid, file] of Object.entries(session.files || {})) {
    const diskPath = path.join(cfg.filesDir, fid);
    let st;
    try {
      st = fs.statSync(diskPath);
    } catch {
      removeFile(sid, fid);
      removedMissing = true;
      continue;
    }
    if (!st.isFile()) continue;
    if (file.oneTime && file.downloads >= 1) continue;
    rawEntries.push({
      fid,
      name: file.name,
      diskPath,
      actualSize: st.size,
      createdAt: file.createdAt || session.createdAt,
    });
  }
  if (removedMissing) saveMeta();

  if (rawEntries.length === 0) {
    return sendJson(res, 404, { error: 'No available files left to package as ZIP' });
  }

  const layout = buildZipLayout(rawEntries);
  res.writeHead(200, {
    'content-type': 'application/zip',
    'content-length': layout.totalBytes.toString(),
    'content-disposition': contentDisposition(`transfer-${sid}.zip`),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });

  if (req.method === 'HEAD') return res.end();

  for (const entry of layout.entries) {
    const f = session.files[entry.fid];
    if (f) f.downloads = (f.downloads || 0) + 1;
  }
  saveMeta();

  const state = { aborted: false, currentStream: null };
  let completed = false;

  const onFinish = () => {
    completed = true;
    if (session.oneTime && meta[sid] && meta[sid].files) {
      let changed = false;
      for (const entry of layout.entries) {
        if (meta[sid] && meta[sid].files && meta[sid].files[entry.fid]) {
          removeFile(sid, entry.fid);
          changed = true;
        }
      }
      if (changed) saveMeta();
    }
  };

  res.once('finish', onFinish);
  res.once('close', () => {
    state.aborted = true;
    if (state.currentStream && !state.currentStream.destroyed) {
      state.currentStream.destroy();
    }
    res.removeListener('finish', onFinish);
    if (!completed) {
      let changed = false;
      for (const entry of layout.entries) {
        const f = meta[sid] && meta[sid].files && meta[sid].files[entry.fid];
        if (f && f.downloads > 0) {
          f.downloads -= 1;
          changed = true;
        }
      }
      if (changed) saveMeta();
    }
  });

  streamZipArchive(layout, res, state).catch((err) => {
    console.error(`[fileShare] ZIP stream error for session ${sid}:`, err.message);
    state.aborted = true;
    if (!res.destroyed) res.destroy();
  });
}

function handlePreview(req, res, parsedUrl, sid, fid) {
  const cfg = getConfig();
  const session = meta[sid];
  if (!session || session.status !== 'ready' || !session.files || !Object.hasOwn(session.files, fid)) {
    return sendJson(res, 404, { error: 'File not found or expired' });
  }
  if (Date.now() >= session.expiresAt) {
    removeSession(sid);
    saveMeta();
    return sendJson(res, 404, { error: 'Share has expired' });
  }
  if (!requireDownloadAuth(req, res, parsedUrl, session, { htmlRedirect: false })) return;

  const file = session.files[fid];
  const filePath = path.join(cfg.filesDir, fid);
  if (!fs.existsSync(filePath)) {
    return sendJson(res, 404, { error: 'File no longer exists' });
  }

  const readLen = Math.min(file.size, PREVIEW_LIMIT);
  res.writeHead(200, {
    'content-type': 'text/plain; charset=utf-8',
    'content-length': readLen,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-security-policy': "default-src 'none'",
    'x-truncated': file.size > PREVIEW_LIMIT ? '1' : '0',
  });
  if (readLen === 0) return res.end();
  fs.createReadStream(filePath, { start: 0, end: readLen - 1 }).pipe(res);
}

function handleFileShare(req, res) {
  let parsedUrl;
  try {
    parsedUrl = new URL(req.url || '/', 'http://localhost');
  } catch {
    sendJson(res, 400, { error: 'Invalid URL' });
    return true;
  }

  const p = parsedUrl.pathname;
  const method = req.method || 'GET';

  // Page routes: upload home / and share download page /s/:sid
  const isHome = p === '/' || p === '/index.html';
  const sharePageMatch = p.match(/^\/s\/([a-f0-9]{16,32})\/?$/);
  if ((isHome || sharePageMatch) && (method === 'GET' || method === 'HEAD')) {
    const html = getTransferHtml();
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'content-length': html.length,
      'cache-control': 'no-cache',
      'x-content-type-options': 'nosniff',
    });
    res.end(method === 'HEAD' ? undefined : html);
    return true;
  }

  // Public configuration info
  if (p === '/api/info' && method === 'GET') {
    const cfg = getConfig();
    sendJson(res, 200, {
      uploadEnabled: Boolean(cfg.uploadPass),
      maxFileMB: cfg.maxFileMB,
      maxTotalMB: cfg.maxTotalMB,
      chunkMB: cfg.chunkMB,
      chunkBytes: cfg.chunkBytes,
      defaultRetention: cfg.defaultRetention,
      retentions: RETENTIONS,
      maxFilesPerSession: MAX_FILES_PER_SESSION,
      maxFails: cfg.maxFails,
      lockoutSec: cfg.lockoutSec,
    });
    return true;
  }

  // Multi-file chunked upload API
  if (p === '/api/sessions' && method === 'POST') {
    handleCreateSession(req, res, parsedUrl);
    return true;
  }

  const upStatusMatch = p.match(/^\/api\/uploads\/([a-f0-9]{16,32})$/);
  if (upStatusMatch) {
    if (method === 'GET') {
      if (!requireUploadAuth(req, res, parsedUrl)) return true;
      const up = pendingUploads.get(upStatusMatch[1]);
      if (!up) {
        sendJson(res, 404, { error: 'Upload task not found' });
        return true;
      }
      sendJson(res, 200, { offset: up.offset, expectedSize: up.expectedSize });
      return true;
    }
    if (method === 'POST' || method === 'PATCH') {
      handleChunkUpload(req, res, parsedUrl, upStatusMatch[1]);
      return true;
    }
  }

  const finMatch = p.match(/^\/api\/sessions\/([a-f0-9]{16,32})\/finalize$/);
  if (finMatch && method === 'POST') {
    handleFinalizeSession(req, res, parsedUrl, finMatch[1]);
    return true;
  }

  const getSessMatch = p.match(/^\/api\/sessions\/([a-f0-9]{16,32})$/);
  if (getSessMatch && method === 'GET') {
    handleGetSession(req, res, parsedUrl, getSessMatch[1]);
    return true;
  }

  // Single-file direct upload API (compatible with curl -T)
  if (p === '/api/upload' && (method === 'POST' || method === 'PUT')) {
    handleSingleUpload(req, res, parsedUrl);
    return true;
  }

  // Download, ZIP archive, and preview
  const dlMatch = p.match(/^\/d\/([a-f0-9]{16,32})\/([a-f0-9]{16,32})$/);
  if (dlMatch && (method === 'GET' || method === 'HEAD')) {
    handleDownload(req, res, parsedUrl, dlMatch[1], dlMatch[2]);
    return true;
  }

  const zipMatch = p.match(/^\/z\/([a-f0-9]{16,32})$/);
  if (zipMatch && (method === 'GET' || method === 'HEAD')) {
    handleZipDownload(req, res, parsedUrl, zipMatch[1]);
    return true;
  }

  const pvMatch = p.match(/^\/v\/([a-f0-9]{16,32})\/([a-f0-9]{16,32})$/);
  if (pvMatch && method === 'GET') {
    handlePreview(req, res, parsedUrl, pvMatch[1], pvMatch[2]);
    return true;
  }

  // Admin API
  if (p === '/api/admin/sessions' && method === 'GET') {
    if (!requireAdminAuth(req, res, parsedUrl)) return true;
    cleanup();
    const cfg = getConfig();
    const sessions = Object.values(meta)
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((s) => serializeSession(s, true));
    sendJson(res, 200, {
      usedBytes: getDiskUsedBytes(),
      maxTotalBytes: cfg.maxTotalBytes,
      sessions,
    });
    return true;
  }

  const admDelSess = p.match(/^\/api\/admin\/sessions\/([a-f0-9]{16,32})$/);
  if (admDelSess && method === 'DELETE') {
    if (!requireAdminAuth(req, res, parsedUrl)) return true;
    if (!isValidId(admDelSess[1]) || !Object.hasOwn(meta, admDelSess[1])) {
      sendJson(res, 404, { error: 'Session not found' });
      return true;
    }
    removeSession(admDelSess[1]);
    saveMeta();
    sendJson(res, 200, { ok: true });
    return true;
  }

  const admDelFile = p.match(/^\/api\/admin\/sessions\/([a-f0-9]{16,32})\/files\/([a-f0-9]{16,32})$/);
  if (admDelFile && method === 'DELETE') {
    if (!requireAdminAuth(req, res, parsedUrl)) return true;
    if (!removeFile(admDelFile[1], admDelFile[2])) {
      sendJson(res, 404, { error: 'File not found' });
      return true;
    }
    saveMeta();
    sendJson(res, 200, { ok: true });
    return true;
  }

  return false;
}

module.exports = { handleFileShare, stopCleanup };
