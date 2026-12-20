'use strict';
/**
 * Capa de datos (SQLite via better-sqlite3, sincrono y sin servidor aparte).
 * Dos ficheros: app.db (usuarios y auditoria) y sessions.db (sesiones).
 */
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const config = require('./config');

fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });

const db = new Database(path.join(config.dataDir, 'app.db'));
db.pragma('journal_mode = WAL');   // mejor concurrencia lectura/escritura
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 5000');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    display_name    TEXT,
    email           TEXT,
    password_hash   TEXT    NOT NULL,
    role            TEXT    NOT NULL DEFAULT 'user',
    is_active       INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    last_login_at   TEXT,
    created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT    NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS login_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT,
    user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    ip         TEXT,
    user_agent TEXT,
    success    INTEGER NOT NULL,
    reason     TEXT,
    at         TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE INDEX IF NOT EXISTS idx_login_events_at ON login_events(at DESC);

  -- EL BLOQUEO DEL ACCESO, UNA SOLA FILA. Desde que el login no pide usuario
  -- (10-09-2026) un intento fallido no es de ninguna cuenta --la contrasena no
  -- cuadro con ninguna--, asi que los fallos se cuentan para la instalacion
  -- entera. Las columnas de bloqueo de la tabla users se quedan (las usa el
  -- CLI y no hacen dano), pero el login ya no las mira.
  CREATE TABLE IF NOT EXISTS bloqueo (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    updated_at      TEXT    NOT NULL DEFAULT (datetime('now'))
  );
  INSERT OR IGNORE INTO bloqueo (id) VALUES (1);

  -- (19-12-2026) EL BLOQUEO VA POR DIRECCION. Con una sola cuenta de fallos
  -- para toda la instalacion, cualquiera en internet dejaba a todos fuera:
  -- 8 contrasenas malas cada 15 minutos (dentro de los limites de nginx y de
  -- express) y el dueno recibia «Acceso bloqueado» hasta que alguien lo
  -- desbloqueaba en la consola. Ahora se bloquea la direccion que falla; la
  -- tabla de arriba se queda (la limpia user.js unlock) pero el login ya no la
  -- usa.
  CREATE TABLE IF NOT EXISTS bloqueo_ip (
    ip              TEXT    PRIMARY KEY,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    updated_at      TEXT    NOT NULL DEFAULT (datetime('now'))
  );
  CREATE INDEX IF NOT EXISTS idx_bloqueo_ip_updated ON bloqueo_ip(updated_at);
`);

const stmt = {
  findByUsername: db.prepare('SELECT * FROM users WHERE username = ?'),
  findById:       db.prepare('SELECT * FROM users WHERE id = ?'),
  countUsers:     db.prepare('SELECT COUNT(*) AS n FROM users'),
  listUsers:      db.prepare(
    'SELECT id, username, display_name, email, role, is_active, last_login_at, created_at ' +
    'FROM users ORDER BY id'
  ),
  insertUser: db.prepare(`
    INSERT INTO users (username, display_name, email, password_hash, role)
    VALUES (@username, @display_name, @email, @password_hash, @role)
  `),
  updatePassword: db.prepare(`
    UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL,
                     updated_at = datetime('now')
    WHERE id = ?
  `),
  registerSuccess: db.prepare(`
    UPDATE users SET failed_attempts = 0, locked_until = NULL,
                     last_login_at = datetime('now'), updated_at = datetime('now')
    WHERE id = ?
  `),
  registerFailure: db.prepare(`
    UPDATE users SET failed_attempts = failed_attempts + 1, updated_at = datetime('now')
    WHERE id = ?
  `),
  lockAccount: db.prepare(`
    UPDATE users SET locked_until = datetime('now', ?), updated_at = datetime('now')
    WHERE id = ?
  `),
  insertLoginEvent: db.prepare(`
    INSERT INTO login_events (username, user_id, ip, user_agent, success, reason)
    VALUES (@username, @user_id, @ip, @user_agent, @success, @reason)
  `),
  recentEvents: db.prepare(
    'SELECT username, ip, success, reason, at FROM login_events ORDER BY id DESC LIMIT ?'
  ),
  // Las cuentas contra las que se comprueba la contrasena (ver lib/acceso.js).
  listActive: db.prepare('SELECT * FROM users WHERE is_active = 1 ORDER BY id'),
  // El bloqueo del acceso entero (el de antes: solo lo limpia `user.js unlock`).
  bloqueoLimpiar: db.prepare(`
    UPDATE bloqueo SET failed_attempts = 0, locked_until = NULL, updated_at = datetime('now')
    WHERE id = 1
  `),
  // El bloqueo de una direccion.
  ipLeer: db.prepare('SELECT * FROM bloqueo_ip WHERE ip = ?'),
  ipFallo: db.prepare(`
    INSERT INTO bloqueo_ip (ip, failed_attempts) VALUES (?, 1)
    ON CONFLICT(ip) DO UPDATE SET failed_attempts = failed_attempts + 1, updated_at = datetime('now')
  `),
  // Un bloqueo que ya vencio: se empieza a contar de cero (este fallo es el 1).
  ipReiniciar: db.prepare(`
    UPDATE bloqueo_ip SET failed_attempts = 1, locked_until = NULL, updated_at = datetime('now')
    WHERE ip = ?
  `),
  // Solo si no estaba ya bloqueada: un fallo a la vez que otro no alarga el bloqueo.
  ipBloquear: db.prepare(`
    UPDATE bloqueo_ip SET locked_until = datetime('now', ?), updated_at = datetime('now')
    WHERE ip = ? AND (locked_until IS NULL OR locked_until <= datetime('now'))
  `),
  ipLimpiar: db.prepare('DELETE FROM bloqueo_ip WHERE ip = ?'),
  ipLimpiarTodo: db.prepare('DELETE FROM bloqueo_ip'),
  // Lo viejo no se guarda para siempre: una direccion sin fallos en un dia sale.
  ipCaducar: db.prepare(`
    DELETE FROM bloqueo_ip WHERE updated_at < datetime('now', '-1 day')
      AND (locked_until IS NULL OR locked_until <= datetime('now'))
  `),
};

/** Devuelve los minutos que le quedan de bloqueo, o 0 si no esta bloqueado. */
function lockRemainingMinutes(user) {
  if (!user || !user.locked_until) return 0;
  const until = new Date(user.locked_until.replace(' ', 'T') + 'Z').getTime();
  if (Number.isNaN(until)) return 0;
  const diffMs = until - Date.now();
  return diffMs > 0 ? Math.ceil(diffMs / 60000) : 0;
}

/* ------------------------------------------------ el bloqueo del acceso ----
 * Por DIRECCION (19-12-2026; antes una sola cuenta para toda la instalacion,
 * ver la tabla `bloqueo_ip`). N fallos seguidos desde una direccion, M minutos
 * sin entrar desde ella; las demas entran. Configurables en el .env. */

// Una direccion IPv6 cuenta por su /64: quien recibe un prefijo puede estrenar
// direcciones dentro de el (las de privacidad) y, contando cada una aparte,
// tendria N intentos por direccion en vez de N en total. Una IPv4 dentro de
// IPv6 (::ffff:1.2.3.4) es la IPv4.
function _ip(ip) {
  let texto = String(ip || '').trim().toLowerCase();
  if (!texto) return 'sin-direccion';
  const v4 = texto.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) return v4[1];
  if (!texto.includes(':')) return texto;
  texto = texto.split('%')[0];
  const [izq, der = null] = texto.split('::');
  const a = izq ? izq.split(':') : [];
  const b = der === null ? [] : (der ? der.split(':') : []);
  const ceros = der === null ? [] : Array(Math.max(0, 8 - a.length - b.length)).fill('0');
  const grupos = [...a, ...ceros, ...b];
  if (grupos.length !== 8 || grupos.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return texto;
  return grupos.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

// Limpiar lo viejo no va en cada fallo (con muchas direcciones distintas seria
// un borrado por intento): como mucho una vez por hora, y con su indice.
let _ultimaLimpieza = 0;
function _caducar() {
  const ahora = Date.now();
  if (ahora - _ultimaLimpieza < 60 * 60 * 1000) return;
  _ultimaLimpieza = ahora;
  try { stmt.ipCaducar.run(); } catch (_) { /* limpiar no es imprescindible */ }
}

/** Minutos que le quedan al bloqueo de esta direccion, o 0. */
function minutosDeBloqueo(ip) {
  return lockRemainingMinutes(stmt.ipLeer.get(_ip(ip)));
}

/** Apunta un fallo de esta direccion y devuelve cuantos lleva seguidos. */
function registrarFallo(ip) {
  const clave = _ip(ip);
  const fila = stmt.ipLeer.get(clave);
  // Si habia un bloqueo y ya ha vencido, la racha anterior no cuenta: esto es
  // el primer fallo de la nueva.
  if (fila && fila.locked_until && lockRemainingMinutes(fila) === 0) {
    stmt.ipReiniciar.run(clave);
    return 1;
  }
  stmt.ipFallo.run(clave);
  _caducar();
  return (stmt.ipLeer.get(clave) || {}).failed_attempts || 0;
}

function bloquearAcceso(ip, minutos) {
  stmt.ipBloquear.run(`+${Number(minutos) || 15} minutes`, _ip(ip));
}

/** Sin direccion, limpia todas (la consola: `user.js unlock`). */
function limpiarBloqueo(ip) {
  if (ip === undefined) {
    stmt.ipLimpiarTodo.run();
    stmt.bloqueoLimpiar.run();
    return;
  }
  stmt.ipLimpiar.run(_ip(ip));
}

/** La huella de la contrasena de una cuenta, para la sesion: si la contrasena
 *  cambia, las sesiones abiertas con la de antes dejan de valer. Es el final
 *  del hash scrypt (sal y resultado), nunca la contrasena. */
function huellaDe(user) {
  return String((user && user.password_hash) || '').slice(-24);
}

module.exports = {
  db, stmt, lockRemainingMinutes,
  minutosDeBloqueo, registrarFallo, bloquearAcceso, limpiarBloqueo, huellaDe,
  claveDeBloqueo: _ip,
};
