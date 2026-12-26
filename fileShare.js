'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Transform, pipeline } = require('stream');

const TRANSFER_HTML_PATH = path.join(__dirname, 'www', 'transfer.html');
const MB = 1024 * 1024;
const MAX_TTL_SEC = 30 * 86400; // Max retention: 30 days
const ONE_TIME_MAX_TTL_SEC = 7 * 86400; // Max retention for un-downloaded one-time files: 7 days
const UPLOADING_STALE_MS = 6 * 3600 * 1000; // Keep incomplete uploads for 6 hours
const PREVIEW_LIMIT = 512 * 1024; // Text preview limit: 512 KB
const MAX_FILES_PER_SESSION = 20;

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

function checkUploadAuth(req, parsedUrl) {
  const cfg = getConfig();
  if (!cfg.uploadPass) return false;
  return safeEqual(extractToken(req, parsedUrl), cfg.uploadPass);
}

function checkAdminAuth(req, parsedUrl) {
  const cfg = getConfig();
  if (!cfg.adminPass) return false;
  return safeEqual(extractToken(req, parsedUrl), cfg.adminPass);
}

function checkDownloadPass(req, parsedUrl, session) {
  if (!session.passHash) return true;
  const raw = req.headers['x-download-pass']
    ? safeDecode(req.headers['x-download-pass'])
    : (parsedUrl.searchParams.get('p') || '');
  if (!raw) return false;
  const gotHash = sha256Buf(raw).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(gotHash, 'hex'), Buffer.from(session.passHash, 'hex'));
}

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
  return base.replace(/[\x00-\x1f\x7f]/g, '_').slice(0, 180) || 'unnamed.bin';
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
  if (!cfg.uploadPass) {
    return sendJson(res, 403, { error: 'FS_UPLOAD_PASS is not configured in .env; uploads are disabled' });
  }
  if (!checkUploadAuth(req, parsedUrl)) {
    return sendJson(res, 401, { error: 'Invalid or missing upload password' });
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
  if (!cfg.uploadPass) {
    req.resume();
    return sendJson(res, 403, { error: 'Uploads are disabled' });
  }
  if (!checkUploadAuth(req, parsedUrl)) {
    req.resume();
    return sendJson(res, 401, { error: 'Invalid or missing upload password' });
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
  if (!checkUploadAuth(req, parsedUrl)) {
    return sendJson(res, 401, { error: 'Invalid or missing upload password' });
  }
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
  if (!cfg.uploadPass) {
    req.resume();
    return sendJson(res, 403, { error: 'FS_UPLOAD_PASS is not configured in .env; uploads are disabled' });
  }
  if (!checkUploadAuth(req, parsedUrl)) {
    req.resume();
    return sendJson(res, 401, { error: 'Invalid or missing upload password' });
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
  if (!checkDownloadPass(req, parsedUrl, session)) {
    return sendJson(res, 401, {
      error: 'This share is password-protected',
      hasPass: true,
      sid: session.sid,
      expiresAt: session.expiresAt,
      oneTime: Boolean(session.oneTime),
    });
  }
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

  if (!checkDownloadPass(req, parsedUrl, session)) {
    if (req.method === 'GET' && (req.headers['accept'] || '').includes('text/html')) {
      res.writeHead(302, { location: `/s/${sid}`, 'cache-control': 'no-store' });
      return res.end();
    }
    return sendJson(res, 401, { error: 'Invalid download password' });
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
  res.on('finish', () => {
    completed = true;
    if (file.oneTime && meta[sid] && meta[sid].files && meta[sid].files[fid]) {
      removeFile(sid, fid);
      saveMeta();
    }
  });
  res.on('close', () => {
    if (!rs.destroyed) rs.destroy();
    if (!completed && meta[sid] && meta[sid].files && meta[sid].files[fid] && meta[sid].files[fid].downloads > 0) {
      meta[sid].files[fid].downloads -= 1;
      saveMeta();
    }
  });
  rs.pipe(res);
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
  if (!checkDownloadPass(req, parsedUrl, session)) {
    return sendJson(res, 401, { error: 'Invalid download password' });
  }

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
      if (!checkUploadAuth(req, parsedUrl)) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return true;
      }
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

  // Download and preview
  const dlMatch = p.match(/^\/d\/([a-f0-9]{16,32})\/([a-f0-9]{16,32})$/);
  if (dlMatch && (method === 'GET' || method === 'HEAD')) {
    handleDownload(req, res, parsedUrl, dlMatch[1], dlMatch[2]);
    return true;
  }

  const pvMatch = p.match(/^\/v\/([a-f0-9]{16,32})\/([a-f0-9]{16,32})$/);
  if (pvMatch && method === 'GET') {
    handlePreview(req, res, parsedUrl, pvMatch[1], pvMatch[2]);
    return true;
  }

  // Admin API
  if (p === '/api/admin/sessions' && method === 'GET') {
    if (!checkAdminAuth(req, parsedUrl)) {
      sendJson(res, 401, { error: 'Invalid or unconfigured admin password' });
      return true;
    }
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
    if (!checkAdminAuth(req, parsedUrl)) {
      sendJson(res, 401, { error: 'Invalid admin password' });
      return true;
    }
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
    if (!checkAdminAuth(req, parsedUrl)) {
      sendJson(res, 401, { error: 'Invalid admin password' });
      return true;
    }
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
