#!/usr/bin/env node
/**
 * Radar de empleo en la nube con los datos cifrados (mismo patrón que lead-ops/cifrado.mjs).
 *
 * El repo es público, pero los datos personales solo viajan dentro de privado.enc (AES-256-GCM).
 * La clave nunca va al repo: en la nube está en CAREER_OPS_CLAVE (o LEAD_OPS_CLAVE) y en el Mac
 * en ~/.config/career-ops/clave (o ~/.config/lead-ops/clave).
 *
 * En el Mac (este repo clonado en career-ops/local/nube-repo):
 *   node local/nube-repo/nube.mjs subir    cifra los datos de career-ops y los sube a main
 *   node local/nube-repo/nube.mjs bajar    trae lo que ha hecho la nube, lo fusiona archivo a archivo y lo sube
 * En la nube (la sesión trabaja en la raíz del repo):
 *   node nube.mjs preparar                 descifra, recoge ejecuciones anteriores y monta el código de career-ops
 *   node nube.mjs subir                    cifra y sube a la rama de la sesión
 *   node nube.mjs avisar <archivo>         manda el texto por Telegram (TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID)
 *
 * La nube no escribe en main: deja su trabajo en otra rama. Como privado.enc es binario, git no puede
 * fusionarlo: «bajar» descifra la versión de partida y la de la nube y aplica los cambios archivo a
 * archivo sobre los datos del Mac (git merge-file). Los historiales que solo crecen se suman.
 * Si un archivo cambió en los dos lados y choca, se queda el del Mac y el de la nube se guarda al
 * lado como <archivo>.nube para revisarlo.
 */

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO = path.dirname(fileURLToPath(import.meta.url));
const EN_MAC = path.basename(REPO) === 'nube-repo' && fs.existsSync(path.join(REPO, '..', '..', 'cv.md'));
const ROOT = EN_MAC ? path.resolve(REPO, '..', '..') : REPO;
const ENC = 'privado.enc';
const HUELLA = 'privado.huella';
const CABECERA = Buffer.from('COPS1');
const FICHERO_VERSION = 'local/radar-empleo/career-ops-version.txt';
const REPO_CODIGO = 'https://github.com/career-ops-hq/career-ops';

// Lo que viaja cifrado. Nunca .env ni node_modules.
const RUTAS = [
  'cv.md', 'article-digest.md', 'voice-dna.md',
  'config/profile.yml', 'config/cv-facts.json',
  'modes/_profile.md', 'modes/_custom.md', 'modes/_brief.md',
  'portals.yml', 'data', 'reports', 'batch/tracker-additions', 'interview-prep', 'jds', 'output', 'writing-samples',
  'local/radar-empleo/radar.mjs', 'local/radar-empleo/rutina.md',
  'local/radar-empleo/package.json', 'local/radar-empleo/package-lock.json', FICHERO_VERSION,
];
const IGNORAR = /(^|\/)(\.DS_Store|node_modules|\._[^/]*)(\/|$)|RESERVED|\.nube$/;
const SUMAR_LINEAS = new Set(['data/scan-history.tsv', 'data/scan-runs.tsv', 'data/status-log.tsv']);
const TEXTO = /\.(md|tsv|ya?ml|json|txt|html|mjs|csv)$/i;

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------
function run(cmd, args, { cwd = REPO, permitirFallo = false, input, inherit = false, binario = false, env } = {}) {
  const r = spawnSync(cmd, args, {
    cwd, input, encoding: binario || inherit ? undefined : 'utf-8', maxBuffer: 1024 * 1024 * 1024,
    stdio: inherit ? 'inherit' : undefined, env: { ...process.env, COPYFILE_DISABLE: '1', ...env },
  });
  if (r.status !== 0 && !permitirFallo) {
    throw new Error(`${cmd} ${args.join(' ')} falló:\n${String(r.stderr || r.stdout || '').trim()}`);
  }
  return { ok: r.status === 0, status: r.status, out: typeof r.stdout === 'string' ? r.stdout.trim() : r.stdout };
}
const git = (args, o = {}) => run('git', args, o);

function clave() {
  const ficheros = ['career-ops', 'lead-ops'].map(d => path.join(os.homedir(), '.config', d, 'clave'));
  const b64 = process.env.CAREER_OPS_CLAVE?.trim() || process.env.LEAD_OPS_CLAVE?.trim()
    || ficheros.filter(f => fs.existsSync(f)).map(f => fs.readFileSync(f, 'utf-8').trim())[0];
  if (!b64) throw new Error('Falta la clave: define CAREER_OPS_CLAVE (o LEAD_OPS_CLAVE) o crea ~/.config/career-ops/clave.');
  const k = Buffer.from(b64, 'base64');
  if (k.length !== 32) throw new Error('La clave tiene que ser de 32 bytes en base64.');
  return k;
}

function ficheros(dir) {
  // Mapa ruta relativa → sha256 de los archivos de RUTAS que hay en dir.
  const res = new Map();
  const visitar = rel => {
    const abs = path.join(dir, rel);
    if (IGNORAR.test(rel) || !fs.existsSync(abs)) return;
    const st = fs.lstatSync(abs);
    if (st.isDirectory()) for (const h of fs.readdirSync(abs)) visitar(`${rel}/${h}`);
    else if (st.isFile()) res.set(rel, crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex'));
  };
  RUTAS.forEach(visitar);
  return res;
}

function huella(mapa) {
  return crypto.createHash('sha256').update([...mapa].sort(([a], [b]) => a.localeCompare(b)).map(([p, h]) => `${p} ${h}`).join('\n')).digest('hex');
}

function cifrar(dir) {
  const lista = [...ficheros(dir).keys()];
  const tar = run('tar', ['-czf', '-', '-C', dir, ...lista], { binario: true }).out;
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', clave(), iv);
  const datos = Buffer.concat([c.update(tar), c.final()]);
  return { buf: Buffer.concat([CABECERA, iv, c.getAuthTag(), datos]), n: lista.length, kb: tar.length / 1024 };
}

function descifrar(buf, dir) {
  if (!buf.subarray(0, CABECERA.length).equals(CABECERA)) throw new Error('privado.enc no tiene el formato esperado.');
  const o = CABECERA.length;
  const d = crypto.createDecipheriv('aes-256-gcm', clave(), buf.subarray(o, o + 12));
  d.setAuthTag(buf.subarray(o + 12, o + 28));
  const tar = Buffer.concat([d.update(buf.subarray(o + 28)), d.final()]);
  fs.mkdirSync(dir, { recursive: true });
  run('tar', ['-xzf', '-', '-C', dir], { input: tar, binario: true });
}

function blob(rev) {
  const r = spawnSync('git', ['show', `${rev}:${ENC}`], { cwd: REPO, maxBuffer: 1024 * 1024 * 1024 });
  return r.status === 0 ? r.stdout : null;
}

function tmp(nombre) { return fs.mkdtempSync(path.join(os.tmpdir(), `nube-${nombre}-`)); }

// ---------------------------------------------------------------------------
// Fusión archivo a archivo: aplica a «nuestro» los cambios que van de «base» a «suyo»
// ---------------------------------------------------------------------------
function aplicarCambios(baseDir, suyoDir, nuestroDir) {
  const base = ficheros(baseDir), suyo = ficheros(suyoDir), nuestro = ficheros(nuestroDir);
  const cambiados = [], conflictos = [];
  const vacio = path.join(tmp('vacio'), 'vacio');
  fs.writeFileSync(vacio, '');
  for (const f of new Set([...base.keys(), ...suyo.keys()])) {
    const b = base.get(f) ?? null, s = suyo.get(f) ?? null, n = nuestro.get(f) ?? null;
    if (s === b || n === s) continue; // la nube no lo cambió, o ya está igual aquí
    const destino = path.join(nuestroDir, f);
    if (n === b) { // solo cambió en la nube
      if (s === null) fs.rmSync(destino, { force: true });
      else { fs.mkdirSync(path.dirname(destino), { recursive: true }); fs.copyFileSync(path.join(suyoDir, f), destino); }
      cambiados.push(f);
      continue;
    }
    // Cambió en los dos lados.
    if (f === 'data/pipeline.md' && s !== null && n !== null) {
      fs.writeFileSync(destino, fusionarPipeline(fs.readFileSync(destino, 'utf-8'), fs.readFileSync(path.join(suyoDir, f), 'utf-8')));
      cambiados.push(f);
      continue;
    }
    if (s !== null && n !== null && TEXTO.test(f)) {
      const args = ['merge-file', '-p', ...(SUMAR_LINEAS.has(f) ? ['--union'] : []), destino, b !== null ? path.join(baseDir, f) : vacio, path.join(suyoDir, f)];
      const r = spawnSync('git', args, { encoding: 'utf-8', maxBuffer: 256 * 1024 * 1024 });
      if (r.status === 0) { fs.writeFileSync(destino, r.stdout); cambiados.push(f); continue; }
    }
    if (s !== null) fs.copyFileSync(path.join(suyoDir, f), `${destino}.nube`);
    conflictos.push(f);
  }
  return { cambiados, conflictos };
}

// pipeline.md se fusiona oferta a oferta (por URL): lo marcado como hecho en cualquier lado queda
// hecho, y las ofertas nuevas de la nube se añaden al final de «## Pending». No se borra nada.
function fusionarPipeline(nuestro, suyo) {
  const clave = l => l.match(/^- \[[ xX!]\] (\S+)/)?.[1];
  const lineas = nuestro.split('\n');
  const indice = new Map(lineas.map((l, i) => [clave(l), i]).filter(([k]) => k));
  const nuevas = [];
  for (const l of suyo.split('\n')) {
    const k = clave(l);
    if (!k) continue;
    if (!indice.has(k)) { nuevas.push(l); indice.set(k, -1); continue; }
    const i = indice.get(k);
    if (i >= 0 && /^- \[[xX]\]/.test(l) && /^- \[ \]/.test(lineas[i])) lineas[i] = lineas[i].replace('- [ ]', '- [x]');
  }
  if (nuevas.length) {
    let fin = lineas.findIndex(l => /^## /.test(l) && !/^## Pending/i.test(l) && lineas.slice(0, lineas.indexOf(l)).some(x => /^## Pending/i.test(x)));
    if (fin === -1) fin = lineas.length;
    while (fin > 0 && lineas[fin - 1].trim() === '') fin--;
    lineas.splice(fin, 0, ...nuevas);
  }
  return lineas.join('\n');
}

function ramasPendientes() {
  // Ramas de la nube con trabajo que todavía no está en HEAD, de la más antigua a la más reciente.
  return git(['for-each-ref', '--sort=committerdate', '--format=%(refname:short)', 'refs/remotes/origin']).out
    // En el Mac también cuenta origin/main: la nube puede haber subido ahí directamente.
    .split('\n').filter(r => r && !['origin', 'origin/HEAD', ...(EN_MAC ? [] : ['origin/main'])].includes(r))
    .filter(r => !git(['merge-base', '--is-ancestor', r, 'HEAD'], { permitirFallo: true }).ok);
}

function recogerRamas() {
  const hechas = [], todosConflictos = [];
  for (const rama of ramasPendientes()) {
    const suyo = blob(rama);
    const mb = git(['merge-base', rama, 'HEAD'], { permitirFallo: true }).out;
    if (!mb) { // sin historia común no se puede fusionar: se avisa y se sigue, sin tumbar el radar del día
      console.log(`AVISO: ${rama} no comparte historia con ${EN_MAC ? 'main' : 'HEAD'}; no se recoge (revísala a mano).`);
      continue;
    }
    const base = mb ? blob(mb) : null;
    if (!suyo) continue;
    const dBase = tmp('base'), dSuyo = tmp('suyo');
    if (base) descifrar(base, dBase);
    descifrar(suyo, dSuyo);
    const { cambiados, conflictos } = aplicarCambios(dBase, dSuyo, ROOT);
    // Deja constancia en git de que esa rama ya está recogida (el contenido ya se aplicó a mano).
    // El commit de la fusión guarda el contenido ya fusionado: así sirve de base fiable la próxima vez.
    git(['merge', '-q', '--no-ff', '-s', 'ours', '--no-edit', '-m', `Recogida ${rama}`, rama]);
    escribirCifrado();
    git(['add', ENC, HUELLA]);
    git(['commit', '-q', '--amend', '--no-edit']);
    hechas.push({ rama, cambiados: cambiados.length });
    todosConflictos.push(...conflictos.map(f => `${f} (de ${rama})`));
    fs.rmSync(dBase, { recursive: true, force: true });
    fs.rmSync(dSuyo, { recursive: true, force: true });
  }
  return { hechas, conflictos: todosConflictos };
}

function escribirCifrado() {
  if (EN_MAC) {
    const r = spawnSync('git', ['describe', '--tags', '--abbrev=0'], { cwd: ROOT, encoding: 'utf-8' });
    if (r.stdout?.trim()) fs.writeFileSync(path.join(ROOT, FICHERO_VERSION), r.stdout.trim() + '\n');
  }
  const h = huella(ficheros(ROOT));
  const previa = fs.existsSync(path.join(REPO, HUELLA)) ? fs.readFileSync(path.join(REPO, HUELLA), 'utf-8').trim() : '';
  if (h !== previa) {
    const { buf, n, kb } = cifrar(ROOT);
    fs.writeFileSync(path.join(REPO, ENC), buf);
    fs.writeFileSync(path.join(REPO, HUELLA), h + '\n');
    console.log(`privado.enc: ${n} archivos, ${kb.toFixed(0)} KB comprimidos.`);
  }
}

function guardarCifrado(mensaje) {
  escribirCifrado();
  git(['add', ENC, HUELLA]);
  if (!git(['diff', '--cached', '--quiet'], { permitirFallo: true }).ok) git(['commit', '-q', '-m', mensaje]);
}

// ---------------------------------------------------------------------------
const [accion] = process.argv.slice(2);

// En el Mac, «subir» y «bajar» hacen lo mismo: primero recoger lo de la nube (para no pisarlo) y luego subir.
if ((accion === 'bajar' || accion === 'subir') && EN_MAC) {
  git(['checkout', '-q', 'main']);
  git(['fetch', '-q', '--prune', 'origin']);
  const { hechas, conflictos } = recogerRamas();
  guardarCifrado(hechas.length ? `Actualización automática (recogidas ${hechas.length} ejecuciones de la nube)` : 'Actualización automática');
  git(['push', '-q', 'origin', 'main']);
  for (const h of hechas.filter(h => h.rama !== 'origin/main')) git(['push', '-q', 'origin', '--delete', h.rama.replace(/^origin\//, '')], { permitirFallo: true });
  if (!hechas.length) console.log('Nada nuevo de la nube.');
  for (const h of hechas) console.log(`Recogida ${h.rama}: ${h.cambiados} archivos actualizados.`);
  console.log('Datos al día y subidos (cifrados) a main.');
  for (const c of conflictos) console.log(`CONFLICTO: ${c}. Se queda la versión del Mac; la de la nube está al lado con extensión .nube.`);
  const dir = path.join(ROOT, 'data', 'radar-empleo');
  const resumenes = fs.existsSync(dir) ? fs.readdirSync(dir).filter(f => f.endsWith('-resumen.md')).sort() : [];
  if (resumenes.length) console.log(`\nÚltimo resumen: data/radar-empleo/${resumenes.at(-1)}`);
}

else if (accion === 'bajar') {
  throw new Error('«bajar» es para el Mac.');
}

else if (accion === 'preparar') {
  if (EN_MAC) throw new Error('«preparar» es para la nube.');
  git(['fetch', '-q', '--prune', 'origin']);
  // La nube clona solo los últimos ~50 commits. Sin la historia completa, una rama vieja ya recogida
  // parece ajena a main y la fusión falla (2026-12-23, claude/radar-2026-12-15).
  if (git(['rev-parse', '--is-shallow-repository'], { permitirFallo: true }).out === 'true'
    && !git(['fetch', '-q', '--unshallow', 'origin'], { permitirFallo: true }).ok) console.log('AVISO: no he podido traer la historia completa de git.');
  const actual = blob('HEAD');
  if (!actual) throw new Error('No hay privado.enc en el repo.');
  descifrar(actual, ROOT);
  const { hechas, conflictos } = recogerRamas(); // días que el Mac aún no ha recogido
  for (const h of hechas) console.log(`Recogida ejecución anterior ${h.rama} (${h.cambiados} archivos).`);
  for (const c of conflictos) console.log(`AVISO: conflicto en ${c}; se sigue con la versión de main.`);
  for (const d of ['data', 'reports', 'output', 'jds', 'batch/tracker-additions']) fs.mkdirSync(path.join(ROOT, d), { recursive: true });
  if (process.argv.includes('--solo-datos')) process.exit(0);

  const vf = path.join(ROOT, FICHERO_VERSION);
  const version = fs.existsSync(vf) ? fs.readFileSync(vf, 'utf-8').trim() : '';
  const codigo = tmp('codigo');
  run('git', ['clone', '-q', '--depth', '1', ...(version ? ['--branch', version] : []), REPO_CODIGO, codigo], { cwd: os.tmpdir() });
  fs.rmSync(path.join(codigo, '.git'), { recursive: true, force: true });
  // Sin pisar nada que ya exista: los datos de Jose y el .gitignore de este repo mandan.
  fs.cpSync(codigo, ROOT, { recursive: true, force: false, errorOnExist: false });
  console.log(`Código de career-ops ${version || '(main)'} montado.`);

  const npm = d => run('npm', [fs.existsSync(path.join(d, 'package-lock.json')) ? 'ci' : 'install', '--no-audit', '--no-fund', '--loglevel=error'], { cwd: d, inherit: true });
  npm(ROOT);
  npm(path.join(ROOT, 'local', 'radar-empleo'));
  const chromium = run('npx', ['playwright', 'install', '--with-deps', 'chromium'], { cwd: ROOT, permitirFallo: true, inherit: true }).ok
    || run('npx', ['playwright', 'install', 'chromium'], { cwd: ROOT, permitirFallo: true, inherit: true }).ok;
  if (!chromium) console.log('AVISO: no se ha podido instalar Chromium; hoy no habrá PDF de CV.');
  console.log(`\nListo. RADAR_API_KEY ${process.env.RADAR_API_KEY ? 'presente' : 'NO DEFINIDA'}.`);
}

else if (accion === 'subir') { // en la nube
  guardarCifrado('Actualización automática');
  const rama = git(['rev-parse', '--abbrev-ref', 'HEAD']).out;
  const p = git(['push', '-q', '-u', 'origin', `HEAD:${rama}`], { permitirFallo: true });
  if (!p.ok) { console.error(`No he podido subir a la rama ${rama}.`); process.exit(1); }
  console.log(`Subido (cifrado) a la rama ${rama}.`);
}

else if (accion === 'avisar') { // manda un archivo de texto por Telegram (bot solo de envío)
  const fichero = process.argv[3];
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim(), chat = process.env.TELEGRAM_CHAT_ID?.trim();
  if (!token || !chat) { console.error('Faltan TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID en el entorno.'); process.exit(1); }
  if (!fichero || !fs.existsSync(fichero)) { console.error(`No existe el archivo ${fichero}.`); process.exit(1); }
  const texto = fs.readFileSync(fichero, 'utf-8').trim();
  // Telegram admite 4.096 caracteres por mensaje: se parte por párrafos.
  const trozos = [];
  let actual = '';
  for (const p of texto.split(/\n(?=\n)/)) {
    if ((actual + p).length > 3900 && actual) { trozos.push(actual.trim()); actual = ''; }
    actual += p;
    while (actual.length > 3900) { trozos.push(actual.slice(0, 3900)); actual = actual.slice(3900); }
  }
  if (actual.trim()) trozos.push(actual.trim());
  // curl en vez de fetch: respeta el proxy de la nube. El token va por stdin (-K -), nunca en la línea de órdenes.
  for (const [i, t] of trozos.entries()) {
    const texto = trozos.length > 1 ? `(${i + 1}/${trozos.length})\n${t}` : t;
    const r = spawnSync('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '-K', '-',
      '--data-urlencode', `chat_id=${chat}`, '--data-urlencode', `text=${texto}`, '--data-urlencode', 'disable_web_page_preview=true'],
      { input: `url = "https://api.telegram.org/bot${token}/sendMessage"\n`, encoding: 'utf-8' });
    const codigo = (r.stdout || '').trim();
    if (codigo !== '200') { console.error(`Telegram no ha aceptado el mensaje ${i + 1} (HTTP ${codigo || 'sin respuesta'}; ${(r.stderr || '').trim().slice(0, 200)}).`); process.exit(1); }
  }
  console.log(`Aviso enviado por Telegram (${trozos.length} mensaje${trozos.length > 1 ? 's' : ''}).`);
}

else if (accion === 'lista') { // qué viajaría cifrado
  const m = ficheros(ROOT);
  const grupos = {};
  for (const f of m.keys()) { const g = f.split('/').slice(0, 2).join('/'); grupos[g] = (grupos[g] || 0) + 1; }
  for (const [g, n] of Object.entries(grupos).sort()) console.log(`${String(n).padStart(4)}  ${g}`);
  console.log(`${m.size} archivos en total.`);
}

else {
  console.log('Uso: node nube.mjs subir | bajar (Mac) | preparar (nube) | avisar <archivo> | lista');
  process.exit(1);
}
