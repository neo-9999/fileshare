require('dotenv').config({ quiet: true });

//const http2 = require('http2');
const http = require('http');
const { handleSyncRequest } = require('./syncMiddleware');
const { handleFileShare, stopCleanup } = require('./fileShare');
const { spawn } = require('child_process');
const path = require('path');
const { WebSocketServer } = require('ws');
const fs = require('fs');

let pty = null;
try {
  pty = require('node-pty');
} catch (err) {
  console.log('node-pty unavailable in this environment, /term disabled.');
}

const PORT = process.env.PORT || 14484;
const PASSWORD = process.env.PASSWORD || 'mysecret.#';
const cfToken = process.env.CF_TOKEN || '';
const ENABLE_LEGACY_INDEX = process.env.ENABLE_LEGACY_INDEX === '1';

const ZERO_CHUNK = Buffer.alloc(64 * 1024); // Buffer.alloc 默认全填充为 0

// 可选保留原有 www/index.html（仅 ENABLE_LEGACY_INDEX=1 且文件存在时通过 /legacy 访问）
const legacyHtmlPath = path.join(__dirname, 'www/index.html');
const legacyTemplate = ENABLE_LEGACY_INDEX && fs.existsSync(legacyHtmlPath)
  ? fs.readFileSync(legacyHtmlPath, 'utf8')
  : null;

function renderLegacyHtml() {
  const now = new Date();
  const formattedTime = now.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  return legacyTemplate
    .replace('{{now.Format "2006-01-02 15:04:05 UTC"}}', formattedTime)
    .replace('{{now.UnixMilli}}', String(now.getTime()));
}

//const options = {
//  key: fs.readFileSync(path.join(__dirname, 'cert/key.pem' ) ),
//  cert: fs.readFileSync(path.join(__dirname, 'cert/cert.pem' ) ),
//  allowHTTP1: true,
//};

//const server = http2.createSecureServer( options , (req, res) => {
const server = http.createServer((req, res) => {
  // 1. 最优先：原有 xhttp + vless 同步/代理中间件
  if (handleSyncRequest(req, res)) return;

  let pathname;
  try {
    pathname = new URL(req.url || '/', 'http://localhost').pathname;
  } catch {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Bad Request');
    return;
  }

  // 2. 专门给 UptimeRobot 用的防缓存监控接口
  if (pathname === '/ping') {
    res.writeHead(200, {
      'Content-Type': 'text/plain',
      'Cache-Control': 'no-store, no-cache, must-revalidate, proxy-revalidate',
      'Pragma': 'no-cache',
      'Expires': '0',
    });
    res.end('active:' + Date.now());
    return;
  }

  // 3. 测速下载端点
  if (pathname === '/100mb.bin') {
    const totalBytes = 100 * 1024 * 1024; // 100MB
    let sentBytes = 0;
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': totalBytes,
      'Content-Disposition': 'attachment; filename="100mb.bin"',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Pragma': 'no-cache',
    });

    if (req.method === 'HEAD') {
      res.end();
      return;
    }

    function writeChunk() {
      let ok = true;
      while (sentBytes < totalBytes && ok) {
        const remaining = totalBytes - sentBytes;
        const chunk = remaining >= ZERO_CHUNK.length
          ? ZERO_CHUNK
          : ZERO_CHUNK.subarray(0, remaining);
        sentBytes += chunk.length;
        ok = res.write(chunk);
      }
      if (sentBytes < totalBytes) {
        res.once('drain', writeChunk);
      } else {
        res.end();
      }
    }

    res.on('close', () => {
      sentBytes = totalBytes;
    });

    writeChunk();
    return;
  }

  // 4. 原有 /api/v1/login 模拟拦截
  if (pathname.startsWith('/api/v1/login')) {
    res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({
      status: 'error',
      message: 'Security alert: Error username or password, or access denied from unauthorized IP location.',
    }));
    return;
  }

  // 5. 网页终端入口（WebSocket /term 由下方 wss 接管）
  if (pathname === '/term' || pathname === '/term/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`
            <!DOCTYPE html>
            <html>
            <head>
                <title>Container Terminal</title>
                <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.css" />
                <script src="https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.js"></script>
                <script src="https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.js"></script>
                <style>
                    body, html { margin: 0; padding: 0; width: 100%; height: 100%; background: #000; overflow: hidden; }
                    #terminal { width: 100vw; height: 100vh; }
                </style>
            </head>
            <body>
                <div id="terminal"></div>
                <script>
                    const term = new Terminal({ cursorBlink: true, fontSize: 14 });
                    const fitAddon = new FitAddon.FitAddon();
                    term.loadAddon(fitAddon);
                    term.open(document.getElementById('terminal'));
                    fitAddon.fit();

                    // 自动适配 HTTPS 对应的 wss:// 协议
                    const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
                    const ws = new WebSocket(\`\${protocol}//\${location.host}/term\`);

                    // 同步窗口尺寸到后端
                    function sendResize() {
                        fitAddon.fit();
                        if (ws.readyState === 1 && term.cols > 0 && term.rows > 0) {
                            ws.send('\\x01' + JSON.stringify({ cols: term.cols, rows: term.rows }));
                        }
                    }

                    ws.onopen = () => {
                        sendResize();
                        setInterval(() => {
                            if (ws.readyState === 1) {
                                ws.send('\\x00');
                            }
                        }, 20000);
                    };

                    ws.onmessage = (event) => {
                        term.write(event.data);
                    };

                    term.onData((data) => {
                        if (ws.readyState === 1) {
                            ws.send(data);
                        }
                    });

                    let resizeTimer;
                    window.addEventListener('resize', () => {
                        clearTimeout(resizeTimer);
                        resizeTimer = setTimeout(sendResize, 100);
                    });
                </script>
            </body>
            </html>
        `);
    return;
  }

  // 6. 可选：原首页挂载到 /legacy
  if (legacyTemplate && (pathname === '/legacy' || pathname === '/legacy/')) {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
    });
    res.end(renderLegacyHtml());
    return;
  }

  // 7. PsiTransfer 风格文件共享：接管 /、/index.html、/s/*、/d/*、/v/*、/api/*
  if (handleFileShare(req, res)) return;

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not Found');
});

const wss = new WebSocketServer({ server, path: '/term' });

wss.on('error', (err) => {
  if (err.code !== 'EADDRINUSE') {
    console.error('WSS error:', err);
  }
});

wss.on('connection', (ws) => {
  let authenticated = false;
  let passBuffer = '';
  let shell = null;
  let termCols = 80;
  let termRows = 30;

  let cmdBuffer = '';
  let currentCwd = __dirname;
  const cmdHistory = [];
  let historyIndex = 0;

  function replaceLine(newCmd) {
    if (cmdBuffer.length > 0) {
      ws.send('\b \b'.repeat(cmdBuffer.length));
    }
    cmdBuffer = newCmd;
    if (newCmd) ws.send(newCmd);
  }

  const heartbeatInterval = setInterval(() => {
    if (ws.readyState === ws.OPEN) {
      ws.ping();
      ws.send('\x00');
    } else {
      clearInterval(heartbeatInterval);
    }
  }, 20000);

  ws.send('Password:');

  function handleTabComplete() {
    const lastSpace = cmdBuffer.lastIndexOf(' ');
    const token = lastSpace === -1 ? cmdBuffer : cmdBuffer.slice(lastSpace + 1);
    const lastSlash = token.lastIndexOf('/');
    const dirPart = lastSlash === -1 ? '' : token.slice(0, lastSlash + 1);
    const basePart = lastSlash === -1 ? token : token.slice(lastSlash + 1);

    const searchDir = path.resolve(currentCwd, dirPart || '.');
    let entries = [];
    try {
      entries = fs.readdirSync(searchDir).filter((name) => name.startsWith(basePart));
    } catch {
      return;
    }
    if (entries.length === 0) return;

    if (entries.length === 1) {
      let match = entries[0];
      try {
        if (fs.statSync(path.join(searchDir, match)).isDirectory()) match += '/';
      } catch {}
      const append = match.slice(basePart.length);
      cmdBuffer += append;
      ws.send(append);
    } else {
      let prefix = entries[0];
      for (const item of entries.slice(1)) {
        while (!item.startsWith(prefix)) prefix = prefix.slice(0, -1);
      }
      const append = prefix.slice(basePart.length);
      if (append) {
        cmdBuffer += append;
        ws.send(append);
      } else {
        ws.send('\r\n' + entries.join('  ') + '\r\n$ ' + cmdBuffer);
      }
    }
  }

  ws.on('message', (message) => {
    const input = message.toString();
    if (input === '\x00') return;

    if (input.startsWith('\x01{')) {
      try {
        const { cols, rows } = JSON.parse(input.slice(1));
        if (cols > 0 && rows > 0) {
          termCols = cols;
          termRows = rows;
          if (pty && shell) {
            shell.resize(termCols, termRows);
          }
        }
      } catch (e) {}
      return;
    }

    if (!authenticated) {
      if (input.includes('\r') || input.includes('\n')) {
        if (passBuffer === PASSWORD) {
          authenticated = true;
          ws.send('\r\nAccess Granted. Welcome to the container shell!\r\n\r\n');

          const shellBin = fs.existsSync('/bin/bash') ? '/bin/bash' : '/bin/sh';

          if (pty) {
            shell = pty.spawn(shellBin, ['-l'], {
              name: 'xterm-256color',
              cols: termCols,
              rows: termRows,
              cwd: __dirname,
              env: { ...process.env, TERM: 'xterm-256color', SHELL: shellBin },
            });

            shell.onData((data) => {
              if (ws.readyState === ws.OPEN) ws.send(data);
            });
            shell.on('exit', () => ws.close());
          } else {
            try {
              shell = spawn(shellBin, ['-i'], {
                cwd: __dirname,
                env: process.env,
                stdio: ['pipe', 'pipe', 'pipe'],
                detached: true,
              });

              const sendOut = (data) => {
                if (ws.readyState === ws.OPEN) {
                  ws.send(data.toString().replace(/\r?\n/g, '\r\n'));
                }
              };

              shell.stdout.on('data', sendOut);
              shell.stderr.on('data', sendOut);
              shell.on('error', (err) => {
                if (ws.readyState === ws.OPEN) {
                  ws.send(`\r\n[Spawn failed: ${err.message}]\r\n`);
                  ws.close();
                }
              });
              shell.on('exit', () => ws.close());
            } catch (err) {
              ws.send(`\r\n[Terminal unavailable: ${err.message}]\r\n`);
              ws.close();
            }
          }
        } else {
          ws.send('\r\nAccess denied.\r\nPassword:');
          passBuffer = '';
        }
      } else if (input === '\b' || input === '\x7f') {
        if (passBuffer.length > 0) {
          passBuffer = passBuffer.slice(0, -1);
          ws.send('\b \b');
        }
      } else {
        passBuffer += input;
        ws.send('*');
      }
    } else if (shell) {
      if (pty) {
        shell.write(input === '\b' ? '\x7f' : input);
      } else if (shell.stdin && !shell.stdin.destroyed) {
        if (input === '\r') {
          ws.send('\r\n');
          const trimmed = cmdBuffer.trim();

          if (trimmed === 'clear') {
            ws.send('\x1b[2J\x1b[H');
            cmdBuffer = '';
            shell.stdin.write('\n');
            return;
          }
          if (trimmed && cmdHistory[cmdHistory.length - 1] !== trimmed) {
            cmdHistory.push(trimmed);
            if (cmdHistory.length > 50) cmdHistory.shift();
          }
          historyIndex = cmdHistory.length;

          if (trimmed === 'cd') {
            currentCwd = process.env.HOME || __dirname;
          } else if (trimmed.startsWith('cd ')) {
            const target = trimmed.slice(3).trim().replace(/^['"]|['"]$/g, '');
            const nextDir = path.resolve(currentCwd, target);
            try {
              if (fs.statSync(nextDir).isDirectory()) currentCwd = nextDir;
            } catch {}
          }

          shell.stdin.write(cmdBuffer + '\n');
          cmdBuffer = '';
        } else if (input === '\x7f' || input === '\b') {
          if (cmdBuffer.length > 0) {
            cmdBuffer = cmdBuffer.slice(0, -1);
            ws.send('\b \b');
          }
        } else if (input === '\t') {
          handleTabComplete();
        } else if (input === '\x03') {
          cmdBuffer = '';
          ws.send('^C\r\n');
          historyIndex = cmdHistory.length;
          try {
            process.kill(-shell.pid, 'SIGINT');
          } catch {
            try { shell.kill('SIGINT'); } catch {}
          }
        } else if (input === '\x1b[A') {
          if (historyIndex > 0) {
            historyIndex--;
            replaceLine(cmdHistory[historyIndex]);
          }
        } else if (input === '\x1b[B') {
          if (historyIndex < cmdHistory.length - 1) {
            historyIndex++;
            replaceLine(cmdHistory[historyIndex]);
          } else if (historyIndex === cmdHistory.length - 1) {
            historyIndex = cmdHistory.length;
            replaceLine('');
          }
        } else if (!input.startsWith('\x1b')) {
          cmdBuffer += input;
          ws.send(input);
        }
      }
    }
  });

  ws.on('close', () => {
    if (heartbeatInterval) {
      clearInterval(heartbeatInterval);
    }
    if (shell) {
      try {
        if (!pty) process.kill(-shell.pid, 'SIGKILL');
        else shell.kill();
      } catch {
        try { shell.kill(); } catch {}
      }
    }
  });
});

function shutdown() {
  stopCleanup();
  wss.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1000);
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.log(`Port ${PORT} in use, retrying in 1s...`);
    setTimeout(() => {
      server.close();
      server.listen(PORT, '0.0.0.0');
    }, 1000);
  } else {
    throw err;
  }
});

server.requestTimeout = 0;     // 取消整个请求的总时长限制
server.headersTimeout = 60000; // 仅保留请求头超时（60 秒）

server.listen(PORT, '0.0.0.0', () => {
  console.log(`HTTP/WS Terminal & FileTransfer server running on port ${PORT}`);
});
