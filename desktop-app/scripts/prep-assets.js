const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const rootDir   = path.resolve(__dirname, '..');           // desktop-app/
const editFiles = path.resolve(rootDir, '..', 'edit-files'); // Dhurandhar/edit-files/
const outputDir = editFiles;                                 // alias kept for compat
const distDir = path.join(rootDir, 'dist');
const resourcesDir = path.join(rootDir, 'src-tauri', 'resources');
const toolSourceDir = path.join(distDir, 'tools');
const sourceSecurityV5Html = path.join(outputDir, 'tools', 'security-tool-v5', 'index.html');
const sourceServerDir = path.join(outputDir, 'dhurandhar-backend');
const sharedCssPath = path.join(outputDir, 'shared', 'dhurandhar-shared.css');
const logoPath = path.join(rootDir, 'Dhurandhar.png');
const iconMasterPath = path.join(rootDir, 'Dhurandhar-mac-icon.png');
const targetSecurityV5Html = path.join(toolSourceDir, 'security_testing_tool_v5.html');
const shellHtml = path.join(distDir, 'index.html');
const targetServerDir = path.join(resourcesDir, 'dhurandhar-backend');
const distAssetsDir = path.join(distDir, 'assets');
const distBackgroundAsset = path.join(distAssetsDir, 'dhurandhar-background.jpg');
const distIconAsset = path.join(distAssetsDir, 'dhurandhar-icon.png');

// ── Shared CSS (loaded once, injected into every tool at build time) ─────────
const SHARED_CSS = fs.existsSync(sharedCssPath)
  ? fs.readFileSync(sharedCssPath, 'utf8')
  : '';

function buildBrandWatermarkCss(logoHref) {
  return `
:root {
  --dh-logo-url: url("${logoHref}");
}

body::before {
  content: "";
  position: fixed;
  inset: 0;
  pointer-events: none;
  z-index: 0;
  background-image:
    linear-gradient(rgba(8, 16, 29, 0.42), rgba(8, 16, 29, 0.52)),
    var(--dh-logo-url);
  background-repeat: no-repeat, no-repeat;
  background-position: center, center;
  background-size: cover, cover;
  opacity: 0.48;
  filter: saturate(1.1) contrast(1.04) brightness(1.02);
}

body > * {
  position: relative;
  z-index: 1;
}
`;
}

/**
 * Injects the shared Dhurandhar design-system CSS as the FIRST <style> block
 * inside <head>. Tool-specific CSS that follows will naturally override it.
 */
function injectSharedCSS(html, logoHref) {
  const cssBlocks = [];
  if (SHARED_CSS) cssBlocks.push(`<style id="dhurandhar-shared">\n${SHARED_CSS}\n</style>`);
  cssBlocks.push(`<style id="dhurandhar-brand-watermark">\n${buildBrandWatermarkCss(logoHref)}\n</style>`);
  return html.replace(
    /(<head[^>]*>)/i,
    `$1\n${cssBlocks.join('\n')}`
  );
}

function injectFinalOverrides(html) {
  const overrides = `
<style id="dhurandhar-final-overrides">
body {
  background: transparent !important;
}

.header,
.dh-header,
.main-tabs,
.dh-tabs,
.tool-strip,
.hero,
.left,
.right,
.sidebar,
.main,
.main-content,
.content,
.container,
.card,
.stat-card,
.stat-box,
.table-container,
.log-box,
.modal,
.modal-header,
.modal-footer,
.results-panel,
.input-panel,
.panel,
.output,
.metrics,
.lat-box {
  background-color: rgba(8, 16, 28, 0.42) !important;
  backdrop-filter: blur(6px) !important;
}

input,
textarea,
select,
.code-block,
pre {
  background-color: rgba(5, 12, 20, 0.52) !important;
}

table thead tr,
thead tr,
th {
  background-color: rgba(9, 18, 31, 0.62) !important;
}
</style>`;

  return html.replace(/<\/head>/i, `${overrides}\n</head>`);
}

// ── Dhurandhar branding (injected after copy, source files stay clean) ──────
const FAVICON_B64 = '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';
const LOGO_B64 = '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';
function faviconTag(iconHref) {
  return `  <link rel="icon" type="image/png" href="${iconHref}">`;
}

function logoImgSm(iconHref) {
  return `<img src="${iconHref}" alt="Dhurandhar" style="width:32px;height:32px;border-radius:8px;object-fit:cover;box-sizing:border-box;vertical-align:middle;margin-right:10px;box-shadow:0 2px 8px rgba(0,0,0,0.5);">`;
}

const METHOD_CSS = `
        /* Method Selection Buttons */
        .method-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; margin-bottom: 0; }
        .method-btn {
            padding: 8px 4px;
            background: linear-gradient(180deg, rgba(31, 45, 65, 0.95) 0%, rgba(18, 29, 45, 0.95) 100%);
            border: 1px solid var(--border);
            border-radius: 10px;
            cursor: pointer;
            text-align: center;
            transition: all 0.2s;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.04em;
            color: var(--muted);
        }
        .method-btn:hover { border-color: var(--accent); transform: translateY(-1px); color: var(--text); }
        .method-btn.active { border-color: var(--accent); color: var(--accent); background: linear-gradient(180deg, rgba(90,209,196,0.15) 0%, rgba(47,183,170,0.08) 100%); box-shadow: 0 4px 14px rgba(90,209,196,0.2); }
        .method-btn.method-get.active    { border-color:#3dd68c; color:#3dd68c; background:linear-gradient(180deg,rgba(61,214,140,0.15) 0%,rgba(61,214,140,0.05) 100%); }
        .method-btn.method-post.active   { border-color:#5aacff; color:#5aacff; background:linear-gradient(180deg,rgba(90,172,255,0.15) 0%,rgba(90,172,255,0.05) 100%); }
        .method-btn.method-put.active    { border-color:#ff9d5c; color:#ff9d5c; background:linear-gradient(180deg,rgba(255,157,92,0.15) 0%,rgba(255,157,92,0.05) 100%); }
        .method-btn.method-delete.active { border-color:#ff6b6b; color:#ff6b6b; background:linear-gradient(180deg,rgba(255,107,107,0.15) 0%,rgba(255,107,107,0.05) 100%); }
        .method-btn.method-patch.active  { border-color:#c084fc; color:#c084fc; background:linear-gradient(180deg,rgba(192,132,252,0.15) 0%,rgba(192,132,252,0.05) 100%); }
        .method-btn.method-head.active   { border-color:#fbbf24; color:#fbbf24; background:linear-gradient(180deg,rgba(251,191,36,0.15) 0%,rgba(251,191,36,0.05) 100%); }
`;

const METHOD_HTML = `                    <div class="input-group">
                        <label>Method</label>
                        <div class="method-grid">
                            <div class="method-btn method-get active" onclick="selectMethod('GET')">GET</div>
                            <div class="method-btn method-post" onclick="selectMethod('POST')">POST</div>
                            <div class="method-btn method-put" onclick="selectMethod('PUT')">PUT</div>
                            <div class="method-btn method-delete" onclick="selectMethod('DELETE')">DELETE</div>
                            <div class="method-btn method-patch" onclick="selectMethod('PATCH')">PATCH</div>
                            <div class="method-btn method-head" onclick="selectMethod('HEAD')">HEAD</div>
                        </div>
                        <input type="hidden" id="httpMethod" value="GET">
                    </div>`;

const METHOD_SELECT_OLD = `                    <div class="input-group">
                        <label>Method</label>
                        <select id="httpMethod">
                            <option value="GET">GET</option>
                            <option value="POST">POST</option>
                            <option value="PUT">PUT</option>
                            <option value="DELETE">DELETE</option>
                        </select>
                    </div>`;

const METHOD_JS = `        function selectMethod(method) {
            document.querySelectorAll('.method-btn').forEach(btn => btn.classList.remove('active'));
            document.querySelector(\`.method-btn.method-\${method.toLowerCase()}\`).classList.add('active');
            document.getElementById('httpMethod').value = method;
        }

        function selectEngine(engine) {`;

function injectDhurandharBranding(html, opts = {}) {
  const favicon = faviconTag(opts.iconHref);
  const logoSm = logoImgSm(opts.iconHref);
  // 1. Favicon
  html = html.replace(/<title>([^<]+)<\/title>/, (m, t) =>
    `<title>${t}</title>\n${favicon}`
  );

  // 2. Logo next to h1
  if (opts.h1Pattern) {
    html = html.replace(opts.h1Pattern, (m) =>
      m.replace('<h1', `<h1 style="display:flex;align-items:center;"`).replace(
        /(<h1[^>]*>)/,
        `$1${logoSm}`
      )
    );
  }

  return html;
}

function injectRateLimitTool(html) {
  html = injectSharedCSS(html, '../assets/dhurandhar-background.png');
  html = injectDhurandharBranding(html, {
    iconHref: '../assets/dhurandhar-icon.png',
    h1Pattern: /<h1>⚡ ULTIMATE RATE LIMITING TOOL[^<]*<\/h1>/
  });
  html = injectFinalOverrides(html);

  // 3. Method select → buttons
  if (!html.includes('method-grid')) {
    html = html.replace('        /* Engine Selection */', METHOD_CSS + '\n        /* Engine Selection */');
    html = html.replace(METHOD_SELECT_OLD, METHOD_HTML);
    html = html.replace('        function selectEngine(engine) {', METHOD_JS);
  }

  return html;
}

function injectPiiTool(html) {
  html = injectSharedCSS(html, '../assets/dhurandhar-background.png');
  html = injectDhurandharBranding(html, {
    iconHref: '../assets/dhurandhar-icon.png',
    h1Pattern: /<h1>🔍 PII Leak Detector<\/h1>/
  });
  html = injectFinalOverrides(html);
  // Fix title
  html = html.replace('PII Leak Detector - Sociolla API Scanner', 'PII Leak Detector - Dhurandhar');
  // Center the h1
  html = html.replace(
    /<h1 style="display:flex;align-items:center;">(<img[^>]+>)🔍 PII Leak Detector<\/h1>/,
    `<h1 style="display:flex;align-items:center;justify-content:center;">$1🔍 PII Leak Detector</h1>`
  );
  return html;
}

function injectSecurityTool(html) {
  html = injectSharedCSS(html, '../assets/dhurandhar-background.png');
  html = injectDhurandharBranding(html, {
    iconHref: '../assets/dhurandhar-icon.png',
    h1Pattern: /<h1>🛡️ Security Testing Tool[^<]*<span[^>]*>[^<]*<\/span>[^<]*<span[^>]*>[^<]*<\/span><\/h1>/
  });
  html = injectFinalOverrides(html);
  html = html.replace('Security Testing Tool v3.0 - Fully Dynamic', 'Security Testing Tool v3.0 - Dhurandhar');
  return html;
}

function injectSecurityV5Tool(html) {
  html = injectSharedCSS(html, '../assets/dhurandhar-background.png');
  html = injectDhurandharBranding(html, {
    iconHref: '../assets/dhurandhar-icon.png',
    h1Pattern: /<h1>🛡️ Security Testing Tool[^<]*<span[^>]*>[^<]*<\/span>[^<]*<span[^>]*>[^<]*<\/span>[^<]*<span[^>]*>[^<]*<\/span><\/h1>/
  });
  html = injectFinalOverrides(html);
  html = html.replace('Security Testing Tool v5.0 - Node.js Engine', 'Security Testing Tool v5.0 - Dhurandhar');
  return html;
}

function injectGoogleMapsTool(html) {
  html = injectSharedCSS(html, '../assets/dhurandhar-background.png');
  html = injectDhurandharBranding(html, {
    iconHref: '../assets/dhurandhar-icon.png',
    h1Pattern: /<h1>Google Maps API Key Exploitation PoC<\/h1>/
  });
  html = injectFinalOverrides(html);
  html = html.replace('Google Maps API Key Exploitation PoC', 'Google Maps API Key PoC - Dhurandhar');
  return html;
}

// ── Helpers ──────────────────────────────────────────────────────────────────
function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function requirePath(filePath, label) {
  if (!fs.existsSync(filePath)) {
    console.error(`\nERROR: ${label} not found at:\n  ${filePath}\n`);
    console.error('Make sure you are running prep-assets from inside Dhurandhar/');
    process.exit(1);
  }
}

function copyDir(sourceDir, targetDir) {
  ensureDir(targetDir);
  for (const entry of fs.readdirSync(sourceDir, { withFileTypes: true })) {
    const sourcePath = path.join(sourceDir, entry.name);
    const targetPath = path.join(targetDir, entry.name);
    if (entry.isDirectory()) { copyDir(sourcePath, targetPath); continue; }
    fs.copyFileSync(sourcePath, targetPath);
  }
}

function buildOptimizedAssets() {
  try {
    execFileSync('sips', ['-s', 'format', 'jpeg', '--resampleWidth', '1600', logoPath, '--out', distBackgroundAsset], { stdio: 'ignore' });
  } catch {
    fs.copyFileSync(logoPath, distBackgroundAsset);
  }

  const iconSource = fs.existsSync(iconMasterPath) ? iconMasterPath : logoPath;
  try {
    execFileSync('sips', ['-s', 'format', 'png', '-z', '512', '512', iconSource, '--out', distIconAsset], { stdio: 'ignore' });
  } catch {
    fs.copyFileSync(iconSource, distIconAsset);
  }
}

// ── Validate sources ─────────────────────────────────────────────────────────
requirePath(sourceSecurityV5Html, 'security_testing_tool_v5.html');
requirePath(sourceServerDir,      'dhurandhar-backend/ backend directory');
requirePath(logoPath,             'Dhurandhar.png');

// ── Prepare dirs ─────────────────────────────────────────────────────────────
ensureDir(distDir);
ensureDir(resourcesDir);
ensureDir(distAssetsDir);

if (fs.existsSync(toolSourceDir)) {
  fs.rmSync(toolSourceDir, { recursive: true, force: true });
}
ensureDir(toolSourceDir);

// ── Copy brand assets ────────────────────────────────────────────────────────
buildOptimizedAssets();

// ── Copy + inject branding ───────────────────────────────────────────────────
let secV5Html = fs.readFileSync(sourceSecurityV5Html, 'utf8');
fs.writeFileSync(targetSecurityV5Html, injectSecurityV5Tool(secV5Html));

// ── Generate shell index.html ─────────────────────────────────────────────────
const FAVICON_TAG_FULL = `  <link rel="icon" type="image/png" href="./assets/dhurandhar-icon.png">`;
const LOGO_IMG_LG = `<img src="./assets/dhurandhar-icon.png" alt="Dhurandhar" style="width:44px;height:44px;border-radius:10px;margin-right:14px;object-fit:cover;box-shadow:0 2px 12px rgba(0,0,0,0.4);vertical-align:middle;">`;

fs.writeFileSync(shellHtml, `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Dhurandhar</title>
${FAVICON_TAG_FULL}
  <style>
    :root {
      --bg: #08111b;
      --panel: #0d1d2d;
      --panel-2: #11283c;
      --line: rgba(138, 181, 214, 0.16);
      --text: #edf6fc;
      --muted: #9fb0c2;
      --accent: #35d5b6;
      --accent-2: #ff9d5c;
    }
    html, * { box-sizing: border-box; }
    html { height: 100%; overflow: hidden; }
    body {
      margin: 0;
      height: 100%;
      font-family: "SF Pro Display", "Segoe UI", sans-serif;
      color: var(--text);
      background:
        radial-gradient(circle at top left, rgba(61, 214, 177, 0.12), transparent 28%),
        radial-gradient(circle at top right, rgba(255, 157, 92, 0.12), transparent 24%),
        linear-gradient(180deg, #071019 0%, #0a1622 100%);
      position: relative;
      overflow: hidden;
    }
    body::before {
      content: "";
      position: fixed;
      inset: 0;
      pointer-events: none;
      z-index: 0;
      background-image:
        radial-gradient(ellipse 55% 50% at 50% 50%, rgba(7,16,25,0.18) 0%, rgba(7,16,25,0.88) 70%, rgba(7,16,25,0.99) 100%),
        url("./assets/dhurandhar-background.png");
      background-repeat: no-repeat, no-repeat;
      background-position: center, 50% 50%;
      background-size: cover, auto 48%;
      opacity: 1;
      filter: saturate(1.04) contrast(0.98);
    }
    .shell { display: flex; flex-direction: column; height: 100%; position: relative; z-index: 1; overflow: hidden; }
    .hero {
      padding: 22px 28px 14px;
      border-bottom: 1px solid var(--line);
  background: rgba(8, 16, 27, 0.68);
  backdrop-filter: blur(12px);
    }
    .hero h1 { margin: 0; font-size: 28px; letter-spacing: -0.03em; display: flex; align-items: center; }
    .hero p { margin: 6px 0 0; color: var(--muted); font-size: 14px; }
    .tool-strip {
      display: flex;
      gap: 12px;
      padding: 14px 28px 18px;
      border-bottom: 1px solid var(--line);
      background: rgba(9, 19, 31, 0.76);
    }
    .tool-tab {
      min-width: 220px;
      padding: 14px 16px;
      border: 1px solid var(--line);
      border-radius: 16px;
      background: linear-gradient(180deg, rgba(16, 36, 54, 0.82), rgba(8, 18, 28, 0.92));
      color: var(--text);
      cursor: pointer;
      transition: transform 0.18s ease, border-color 0.18s ease, box-shadow 0.18s ease;
      text-align: left;
    }
    .tool-tab:hover { transform: translateY(-1px); border-color: rgba(61, 214, 177, 0.36); }
    .tool-tab.active { border-color: rgba(61, 214, 177, 0.62); box-shadow: 0 10px 28px rgba(8, 20, 31, 0.35); }
    .tool-tab strong { display: block; font-size: 15px; margin-bottom: 4px; }
    .tool-tab span { display: block; color: var(--muted); font-size: 12px; line-height: 1.45; }
    .viewer { flex: 1; min-height: 0; padding: 14px 20px 16px; display: flex; flex-direction: column; overflow: hidden; }
    iframe {
      width: 100%;
      flex: 1;
      min-height: 0;
      border: 1px solid var(--line);
      border-radius: 18px;
      background: #08111b;
      display: none;
    }
    iframe.active { display: block; }
  </style>
</head>
<body>
  <div class="shell">
    <header class="hero">
      <h1>${LOGO_IMG_LG}Dhurandhar</h1>
      <p>Security Tool v5 desktop workspace for API discovery, scan orchestration, and report export.</p>
    </header>
    <main class="viewer">
      <iframe id="securityV5Frame" class="active" src="./tools/security_testing_tool_v5.html" title="Security Testing Tool v5 - Node.js Engine" loading="eager"></iframe>
    </main>
  </div>
</body>
</html>
`);

// ── Copy backend server ───────────────────────────────────────────────────────
if (fs.existsSync(targetServerDir)) {
  fs.rmSync(targetServerDir, { recursive: true, force: true });
}
copyDir(sourceServerDir, targetServerDir);

console.log('✓ Prepared Dhurandhar assets in ' + distDir);
console.log('✓ Security Testing Tool v5 →', targetSecurityV5Html);
console.log('✓ Backend resources   →', targetServerDir);
