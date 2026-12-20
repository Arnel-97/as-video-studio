'use strict';
/**
 * El bloqueo por direccion y la sesion que se revisa en cada peticion (19-12-2026).
 *
 *     node app/pruebas/bloqueo.js
 *
 * Arranca el servidor de verdad en un puerto libre con una carpeta de datos
 * temporal, crea una cuenta con `bin/user.js poner` y comprueba, por HTTP:
 *   1. 8 contrasenas malas desde UNA direccion la bloquean a ella...
 *   2. ...y el dueno sigue entrando desde la suya (antes: «Acceso bloqueado» para todos).
 *   3. `/api/_auth` deja pasar la sesion y dice de quien es.
 *   4. Cambiar la contrasena cierra las sesiones abiertas con la de antes.
 *   5. Abrir /login ya dentro lleva a la raiz, no a `/studio` (404 detras de nginx).
 *   6. En IPv6 cuenta el /64: estrenar direcciones del mismo prefijo no da mas intentos.
 * Sin red: todo en 127.0.0.1. Las direcciones se fingen con X-Forwarded-For
 * (el servidor confia en un proxy, como detras de nginx).
 */
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
let fallos = 0;
function ok(que, cond, extra) {
  if (!cond) fallos += 1;
  console.log(`${cond ? '  ok  ' : ' FALLO'} ${que}${extra !== undefined ? `  (${JSON.stringify(extra)})` : ''}`);
}

function puertoLibre() {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

function cliente(base, ip) {
  let cookie = '';
  return async function pedir(ruta, opciones = {}) {
    const cabeceras = { 'X-Forwarded-For': ip, ...(opciones.headers || {}) };
    if (cookie) cabeceras.Cookie = cookie;
    const r = await fetch(base + ruta, { ...opciones, headers: cabeceras, redirect: 'manual' });
    const puesta = r.headers.get('set-cookie');
    if (puesta) cookie = puesta.split(';')[0];
    return r;
  };
}

async function entrar(pedir, base, password) {
  const csrf = await (await pedir('/api/csrf')).json();
  return pedir('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf.csrfToken, Origin: base },
    body: JSON.stringify({ password }),
  });
}

(async () => {
  const datos = fs.mkdtempSync(path.join(os.tmpdir(), 'login_bloqueo_'));
  const puerto = await puertoLibre();
  const base = `http://127.0.0.1:${puerto}`;
  const env = {
    ...process.env, DATA_DIR: datos, PORT: String(puerto), HOST: '127.0.0.1', NODE_ENV: 'test',
    SESSION_SECRET: 'prueba'.repeat(8), SECURE_COOKIES: 'false', APP_URL: base, APP_ORIGENES: base,
    MAX_FAILED_ATTEMPTS: '8', LOCKOUT_MINUTES: '15', TRUST_PROXY: '1',
  };
  const poner = (pw) => spawnSync(process.execPath, [path.join(RAIZ, 'bin', 'user.js'), 'poner', 'duena', '--password', pw],
    { env, encoding: 'utf8' });
  const creada = poner('la-llave-buena-123');
  ok('la cuenta se crea con user.js poner', creada.status === 0, creada.status === 0 ? undefined : creada.stderr);

  const srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let salida = '';
  srv.stdout.on('data', (d) => { salida += d; });
  srv.stderr.on('data', (d) => { salida += d; });
  try {
    for (let i = 0; i < 50 && !salida.includes('escuchando'); i += 1) await new Promise((r) => setTimeout(r, 100));
    ok('el servidor arranca', salida.includes('escuchando'), salida.includes('escuchando') ? undefined : salida.slice(-300));

    console.log('-- 1. una direccion que falla se bloquea a si misma');
    const atacante = cliente(base, '203.0.113.7');
    let ultimo = null;
    for (let i = 0; i < 8; i += 1) ultimo = await entrar(atacante, base, `mala-${i}`);
    ok('el octavo fallo bloquea', ultimo.status === 401 && /bloqueado/i.test((await ultimo.json()).error || ''));
    const noveno = await entrar(atacante, base, 'la-llave-buena-123');
    ok('desde esa direccion ni la buena entra mientras dura', noveno.status === 429, noveno.status);

    console.log('-- 2. la duena entra desde la suya');
    const duena = cliente(base, '198.51.100.20');
    const suya = await entrar(duena, base, 'la-llave-buena-123');
    ok('entra (antes: 429 para todos)', suya.status === 200, suya.status);

    console.log('-- 3. la sesion pasa por /api/_auth');
    const auth = await duena('/api/_auth');
    ok('200 con su nombre', auth.status === 200 && auth.headers.get('x-studio-user') === 'duena',
      [auth.status, auth.headers.get('x-studio-user')]);

    console.log('-- 5. /login ya dentro lleva a la raiz');
    const login = await duena('/login');
    ok('302 a /', login.status === 302 && login.headers.get('location') === '/', [login.status, login.headers.get('location')]);

    console.log('-- 4. cambiar la contrasena cierra la sesion de antes');
    const cambio = poner('otra-llave-distinta-456');
    ok('user.js poner cambia la contrasena', cambio.status === 0, cambio.status === 0 ? undefined : cambio.stderr);
    const tras = await duena('/api/_auth');
    ok('la sesion vieja ya no pasa', tras.status === 401, tras.status);
    const nueva = cliente(base, '198.51.100.20');
    const otra = await entrar(nueva, base, 'otra-llave-distinta-456');
    const authNueva = await nueva('/api/_auth');
    ok('con la nueva se entra y la sesion pasa', otra.status === 200 && authNueva.status === 200, [otra.status, authNueva.status]);

    console.log('-- 6. IPv6: estrenar direcciones del mismo /64 no da mas intentos');
    for (let i = 0; i < 8; i += 1) await entrar(cliente(base, `2001:db8:1:2::${(i + 1).toString(16)}`), base, `mala6-${i}`);
    const rotada = await entrar(cliente(base, '2001:0db8:0001:0002:abcd::9'), base, 'otra-llave-distinta-456');
    ok('otra direccion del mismo /64 sigue bloqueada', rotada.status === 429, rotada.status);
    const vecina = await entrar(cliente(base, '2001:db8:1:3::1'), base, 'otra-llave-distinta-456');
    ok('otro /64 entra', vecina.status === 200, vecina.status);
  } catch (e) {
    ok(`la prueba se corta: ${e && e.message}`, false);
  } finally {
    srv.kill();
    fs.rmSync(datos, { recursive: true, force: true });
  }
  console.log('-- 7. la clave del bloqueo');
  process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'login_clave_'));
  process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'prueba'.repeat(8);
  const { claveDeBloqueo } = require('../lib/db');
  for (const [dada, esperada] of [['203.0.113.7', '203.0.113.7'], ['::ffff:203.0.113.7', '203.0.113.7'],
    ['2001:db8:1:2::a', '2001:db8:1:2::/64'], ['2001:0DB8:0001:0002:abcd:0:0:9', '2001:db8:1:2::/64'],
    ['fe80::1%eth0', 'fe80:0:0:0::/64'], ['', 'sin-direccion']]) {
    ok(`${JSON.stringify(dada)} -> ${esperada}`, claveDeBloqueo(dada) === esperada, claveDeBloqueo(dada));
  }
  console.log(fallos ? `\nBLOQUEO: ${fallos} fallo(s)` : '\nBLOQUEO OK');
  process.exit(fallos ? 1 : 0);
})();
