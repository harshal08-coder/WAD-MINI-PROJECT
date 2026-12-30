/* ==========================================================================
   MediStore — GitHub Pages static demo build
   --------------------------------------------------------------------------
   Generates the docs/ folder that GitHub Pages serves:
     • copies the pages and assets from public/
     • copies the protected workspace markup from views/index.html as index.html
     • copies scripts/pages/demo-shim.js, which emulates /api/auth/* in the
       browser because GitHub Pages cannot run the Node/Express server
   Run with:  npm run build:pages
   ========================================================================== */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const publicDir = path.join(root, 'public');
const viewsDir = path.join(root, 'views');
const docsDir = path.join(root, 'docs');
const shimSource = path.join(root, 'scripts', 'pages', 'demo-shim.js');

// Human-facing assets already kept in docs/ are preserved between builds.
const KEEP_IN_DOCS = new Set([
  'medistore-structure-overview.png',
  'medistore-simple-overview.png',
  'login-page-preview.png'
]);

function resetDocs() {
  fs.mkdirSync(docsDir, { recursive: true });
  for (const entry of fs.readdirSync(docsDir)) {
    if (KEEP_IN_DOCS.has(entry)) continue;
    fs.rmSync(path.join(docsDir, entry), { recursive: true, force: true });
  }
}

function injectDemoShim(html, file) {
  const pattern = /^([ \t]*)<script src="auth-client\.js"><\/script>[ \t]*$/m;
  const match = html.match(pattern);
  if (!match) throw new Error(`Could not find the auth-client.js script tag in ${file}`);
  return html.replace(
    pattern,
    `${match[1]}<script src="demo-shim.js"></script>\n${match[1]}<script src="auth-client.js"></script>`
  );
}

resetDocs();

// 1. Public pages and shared assets.
for (const entry of fs.readdirSync(publicDir, { withFileTypes: true })) {
  if (!entry.isFile()) continue;
  fs.copyFileSync(path.join(publicDir, entry.name), path.join(docsDir, entry.name));
}

// 2. Protected workspace becomes the static index.html.
fs.copyFileSync(path.join(viewsDir, 'index.html'), path.join(docsDir, 'index.html'));

// 3. Static demo auth layer (loaded before auth-client.js on every page).
fs.copyFileSync(shimSource, path.join(docsDir, 'demo-shim.js'));

// 4. Inject the demo shim script tag into every generated HTML page.
const htmlFiles = fs.readdirSync(docsDir).filter((name) => name.endsWith('.html'));
for (const name of htmlFiles) {
  const file = path.join(docsDir, name);
  const html = fs.readFileSync(file, 'utf8');
  fs.writeFileSync(file, injectDemoShim(html, name));
}

// 5. Tell GitHub Pages not to run Jekyll on the generated site.
fs.writeFileSync(path.join(docsDir, '.nojekyll'), '');

const generated = fs.readdirSync(docsDir).sort();
const totalBytes = generated.reduce((sum, name) => {
  const stat = fs.statSync(path.join(docsDir, name));
  return sum + (stat.isFile() ? stat.size : 0);
}, 0);

console.log(`Built GitHub Pages demo into docs/ (${generated.length} entries, ${(totalBytes / 1024).toFixed(1)} KB)`);
for (const name of generated) console.log(`  ${name}`);
