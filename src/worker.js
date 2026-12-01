// Cloudflare Worker: Xác thực & quản lý tài khoản dùng SQLite (Cloudflare D1)
// Không lưu mật khẩu dạng chữ thường; dùng PBKDF2-SHA256 + HttpOnly Session Cookie.

const SESSION_COOKIE_NAME = 'tn_session';
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 ngày
const PBKDF2_ITERATIONS = 100000;

const DEFAULT_ADMIN_PROFILE = {
  username: 'admin',
  email: 'phuongthuy291988@gmail.com',
  full_name: 'Nguyễn Thị Thúy (Tuệ Ngọc)',
  role: 'admin',
  title: 'Quản trị viên hệ thống',
};

const VALID_ROLES = new Set(['admin', 'moderator', 'member']);
const VALID_ROOMS = new Set(['hon-nhan', 'cong-so', 'tu-ky', 'vi-thanh-nien', 'chanh-niem']);
const VALID_REG_STATUSES = new Set(['pending', 'invited', 'completed', 'archived']);

function jsonResponse(data, status = 200, extraHeaders = {}) {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  return new Response(JSON.stringify(data), { status, headers });
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  if (!hex || hex.length % 2 !== 0) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) return null;
    out[i] = byte;
  }
  return out;
}

async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
}

async function hashPassword(password) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );
  return `pbkdf2_sha256$${PBKDF2_ITERATIONS}$${bytesToHex(salt)}$${bytesToHex(new Uint8Array(derivedBits))}`;
}

async function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
  const iterations = Number.parseInt(parts[1], 10);
  const salt = hexToBytes(parts[2]);
  const expected = hexToBytes(parts[3]);
  if (!iterations || !salt || !expected) return false;

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    expected.length * 8
  );
  const actual = new Uint8Array(derivedBits);
  if (actual.length !== expected.length) return false;
  return crypto.subtle.timingSafeEqual(actual, expected);
}

function generateSessionToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) cookies[key] = decodeURIComponent(val);
  }
  return cookies;
}

function buildSessionCookie(token, maxAgeSeconds, isSecure) {
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'Path=/',
    'SameSite=Lax',
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isSecure) attrs.push('Secure');
  return attrs.join('; ');
}

function sanitizeUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    full_name: row.full_name,
    role: row.role,
    title: row.title,
    is_active: Boolean(row.is_active),
    must_change_password: Boolean(row.must_change_password),
    phone: row.phone || '',
    bio: row.bio || '',
    created_at: row.created_at,
    updated_at: row.updated_at,
    last_login_at: row.last_login_at,
  };
}

function validateUsername(raw) {
  const username = String(raw || '').trim().toLowerCase();
  if (!/^[a-z0-9._-]{3,30}$/.test(username)) {
    return {
      ok: false,
      error: 'Tên đăng nhập (username) dài 3–30 ký tự, chỉ gồm chữ thường không dấu, số, dấu chấm, gạch ngang hoặc gạch dưới.',
    };
  }
  return { ok: true, value: username };
}

function validateEmail(raw) {
  const email = String(raw || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 120) {
    return { ok: false, error: 'Địa chỉ email chưa đúng định dạng.' };
  }
  return { ok: true, value: email };
}

function validatePassword(raw) {
  const password = String(raw || '');
  if (password.length < 8 || password.length > 128) {
    return { ok: false, error: 'Mật khẩu cần dài từ 8 đến 128 ký tự.' };
  }
  return { ok: true, value: password };
}

function validateFullName(raw) {
  const fullName = String(raw || '').trim();
  if (fullName.length < 2 || fullName.length > 80) {
    return { ok: false, error: 'Họ và tên cần dài từ 2 đến 80 ký tự.' };
  }
  return { ok: true, value: fullName };
}

async function readJsonBody(request) {
  const contentLength = Number(request.headers.get('content-length') || '0');
  if (contentLength > 16384) {
    return { ok: false, status: 413, error: 'Dữ liệu gửi lên quá lớn.' };
  }
  try {
    const body = await request.json();
    if (!body || typeof body !== 'object') {
      return { ok: false, status: 400, error: 'Dữ liệu JSON không hợp lệ.' };
    }
    return { ok: true, body };
  } catch {
    return { ok: false, status: 400, error: 'Không đọc được dữ liệu JSON.' };
  }
}

async function ensureSchemaAndSeed(env) {
  const db = env.DB;
  if (!db) {
    return { ready: false, hasAdmin: false };
  }

  await db.batch([
    db.prepare(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
        full_name TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'moderator', 'member')),
        title TEXT NOT NULL DEFAULT 'Thành viên cộng đồng',
        password_hash TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
        must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
        phone TEXT DEFAULT '',
        bio TEXT DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        last_login_at TEXT
      )
    `),
    db.prepare(`
      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        user_agent TEXT DEFAULT '',
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      )
    `),
    db.prepare(`
      CREATE TABLE IF NOT EXISTS room_registrations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        room_key TEXT NOT NULL,
        nickname TEXT NOT NULL,
        telegram_handle TEXT NOT NULL,
        participation_style TEXT NOT NULL DEFAULT 'listen',
        preferred_time TEXT DEFAULT '',
        expectation TEXT DEFAULT '',
        answers_json TEXT NOT NULL DEFAULT '{}',
        grounding_note TEXT DEFAULT '',
        confirmed_18_plus INTEGER NOT NULL DEFAULT 1 CHECK (confirmed_18_plus = 1),
        agreed_safety INTEGER NOT NULL DEFAULT 1 CHECK (agreed_safety = 1),
        status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'invited', 'completed', 'archived')),
        admin_note TEXT DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    `),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_room_reg_room_key ON room_registrations(room_key)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_room_reg_status ON room_registrations(status)'),
  ]);

  // Tự động nâng cấp bảng room_registrations cũ (nếu đang khóa cứng 4 phòng) để hỗ trợ thêm Phòng 05 Chánh niệm mà không mất dữ liệu
  const regSchemaRow = await db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'room_registrations'")
    .first();
  if (regSchemaRow?.sql && regSchemaRow.sql.includes('CHECK (room_key IN')) {
    await db.batch([
      db.prepare(`
        CREATE TABLE IF NOT EXISTS room_registrations_v2 (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          room_key TEXT NOT NULL,
          nickname TEXT NOT NULL,
          telegram_handle TEXT NOT NULL,
          participation_style TEXT NOT NULL DEFAULT 'listen',
          preferred_time TEXT DEFAULT '',
          expectation TEXT DEFAULT '',
          answers_json TEXT NOT NULL DEFAULT '{}',
          grounding_note TEXT DEFAULT '',
          confirmed_18_plus INTEGER NOT NULL DEFAULT 1 CHECK (confirmed_18_plus = 1),
          agreed_safety INTEGER NOT NULL DEFAULT 1 CHECK (agreed_safety = 1),
          status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'invited', 'completed', 'archived')),
          admin_note TEXT DEFAULT '',
          created_at TEXT NOT NULL DEFAULT (datetime('now')),
          updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
      `),
      db.prepare('INSERT INTO room_registrations_v2 SELECT * FROM room_registrations'),
      db.prepare('DROP TABLE room_registrations'),
      db.prepare('ALTER TABLE room_registrations_v2 RENAME TO room_registrations'),
      db.prepare('CREATE INDEX IF NOT EXISTS idx_room_reg_room_key ON room_registrations(room_key)'),
      db.prepare('CREATE INDEX IF NOT EXISTS idx_room_reg_status ON room_registrations(status)'),
    ]);
  }

  let adminCountRow = await db
    .prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'")
    .first();
  let hasAdmin = Number(adminCountRow?.count || 0) > 0;

  // Nếu đã cấu hình Cloudflare Secret ADMIN_DEFAULT_PASSWORD và chưa có admin -> tự tạo admin mặc định
  if (!hasAdmin && env.ADMIN_DEFAULT_PASSWORD && String(env.ADMIN_DEFAULT_PASSWORD).length >= 8) {
    const passwordHash = await hashPassword(String(env.ADMIN_DEFAULT_PASSWORD));
    await db
      .prepare(`
        INSERT OR IGNORE INTO users (username, email, full_name, role, title, password_hash, is_active, must_change_password)
        VALUES (?, ?, ?, 'admin', ?, ?, 1, 1)
      `)
      .bind(
        DEFAULT_ADMIN_PROFILE.username,
        DEFAULT_ADMIN_PROFILE.email,
        DEFAULT_ADMIN_PROFILE.full_name,
        DEFAULT_ADMIN_PROFILE.title,
        passwordHash
      )
      .run();
    adminCountRow = await db
      .prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'")
      .first();
    hasAdmin = Number(adminCountRow?.count || 0) > 0;
  }

  return { ready: true, hasAdmin };
}

async function createSession(env, userId, request) {
  const token = generateSessionToken();
  const tokenHash = await sha256Hex(token);
  const sessionId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
  const userAgent = (request.headers.get('user-agent') || '').slice(0, 200);

  await env.DB.prepare(
    'INSERT INTO sessions (id, user_id, token_hash, expires_at, user_agent) VALUES (?, ?, ?, ?, ?)'
  )
    .bind(sessionId, userId, tokenHash, expiresAt, userAgent)
    .run();

  return token;
}

async function getCurrentUser(env, request) {
  if (!env.DB) return null;
  const cookies = parseCookies(request.headers.get('cookie'));
  const token = cookies[SESSION_COOKIE_NAME];
  if (!token) return null;

  const tokenHash = await sha256Hex(token);
  const nowIso = new Date().toISOString();
  const row = await env.DB.prepare(`
    SELECT u.*, s.id AS session_id
    FROM sessions s
    INNER JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > ? AND u.is_active = 1
    LIMIT 1
  `)
    .bind(tokenHash, nowIso)
    .first();

  return row || null;
}

async function handleApi(request, env, url) {
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const isSecure = url.protocol === 'https:';

  let dbState;
  try {
    dbState = await ensureSchemaAndSeed(env);
  } catch (err) {
    console.error(JSON.stringify({ event: 'db_init_error', message: String(err) }));
    return jsonResponse(
      { ok: false, error: 'Lỗi khởi tạo cơ sở dữ liệu SQLite (D1). Vui lòng kiểm tra cấu hình binding DB.' },
      500
    );
  }

  if (path === '/api/health' && method === 'GET') {
    return jsonResponse({
      ok: true,
      dbReady: dbState.ready,
      hasAdmin: dbState.hasAdmin,
      defaultAdmin: {
        username: DEFAULT_ADMIN_PROFILE.username,
        email: DEFAULT_ADMIN_PROFILE.email,
        full_name: DEFAULT_ADMIN_PROFILE.full_name,
        role: DEFAULT_ADMIN_PROFILE.role,
        title: DEFAULT_ADMIN_PROFILE.title,
      },
    });
  }

  if (path === '/api/auth/me' && method === 'GET') {
    const user = dbState.ready ? await getCurrentUser(env, request) : null;
    return jsonResponse({
      ok: true,
      dbReady: dbState.ready,
      hasAdmin: dbState.hasAdmin,
      defaultAdmin: {
        username: DEFAULT_ADMIN_PROFILE.username,
        email: DEFAULT_ADMIN_PROFILE.email,
        full_name: DEFAULT_ADMIN_PROFILE.full_name,
        role: DEFAULT_ADMIN_PROFILE.role,
        title: DEFAULT_ADMIN_PROFILE.title,
      },
      user: sanitizeUser(user),
    });
  }

  if (!dbState.ready) {
    return jsonResponse(
      {
        ok: false,
        error: 'Chưa gắn cơ sở dữ liệu SQLite (Cloudflare D1) với tên biến DB trên Cloudflare Worker.',
      },
      503
    );
  }

  // Kích hoạt tài khoản admin mặc định lần đầu (tự khóa vĩnh viễn ngay khi đã có admin)
  if (path === '/api/auth/setup-admin' && method === 'POST') {
    if (dbState.hasAdmin) {
      return jsonResponse({ ok: false, error: 'Tài khoản quản trị mặc định đã được kích hoạt trước đó.' }, 409);
    }
    const parsed = await readJsonBody(request);
    if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);

    const { body } = parsed;
    const uCheck = validateUsername(body.username || DEFAULT_ADMIN_PROFILE.username);
    const eCheck = validateEmail(body.email || DEFAULT_ADMIN_PROFILE.email);
    const nCheck = validateFullName(body.full_name || DEFAULT_ADMIN_PROFILE.full_name);
    const pCheck = validatePassword(body.password);
    if (!uCheck.ok) return jsonResponse({ ok: false, error: uCheck.error }, 400);
    if (!eCheck.ok) return jsonResponse({ ok: false, error: eCheck.error }, 400);
    if (!nCheck.ok) return jsonResponse({ ok: false, error: nCheck.error }, 400);
    if (!pCheck.ok) return jsonResponse({ ok: false, error: pCheck.error }, 400);

    const title = String(body.title || DEFAULT_ADMIN_PROFILE.title).trim().slice(0, 80) || DEFAULT_ADMIN_PROFILE.title;
    const passwordHash = await hashPassword(pCheck.value);

    try {
      const insertRes = await env.DB.prepare(`
        INSERT INTO users (username, email, full_name, role, title, password_hash, is_active, must_change_password, last_login_at)
        VALUES (?, ?, ?, 'admin', ?, ?, 1, 0, datetime('now'))
      `)
        .bind(uCheck.value, eCheck.value, nCheck.value, title, passwordHash)
        .run();

      const adminId = insertRes.meta?.last_row_id;
      const adminRow = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(adminId).first();
      const token = await createSession(env, adminRow.id, request);

      console.log(JSON.stringify({ event: 'admin_initialized', username: uCheck.value }));
      return jsonResponse(
        { ok: true, message: 'Đã kích hoạt tài khoản Quản trị viên mặc định thành công.', user: sanitizeUser(adminRow) },
        201,
        { 'Set-Cookie': buildSessionCookie(token, SESSION_TTL_SECONDS, isSecure) }
      );
    } catch (err) {
      console.error(JSON.stringify({ event: 'setup_admin_error', message: String(err) }));
      return jsonResponse({ ok: false, error: 'Không thể tạo tài khoản quản trị (username hoặc email đã tồn tại).' }, 409);
    }
  }

  // Đăng ký tài khoản thành viên mới (luôn gán role = 'member')
  if (path === '/api/auth/register' && method === 'POST') {
    const parsed = await readJsonBody(request);
    if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);

    const { body } = parsed;
    const uCheck = validateUsername(body.username);
    const eCheck = validateEmail(body.email);
    const nCheck = validateFullName(body.full_name);
    const pCheck = validatePassword(body.password);
    if (!uCheck.ok) return jsonResponse({ ok: false, error: uCheck.error }, 400);
    if (!eCheck.ok) return jsonResponse({ ok: false, error: eCheck.error }, 400);
    if (!nCheck.ok) return jsonResponse({ ok: false, error: nCheck.error }, 400);
    if (!pCheck.ok) return jsonResponse({ ok: false, error: pCheck.error }, 400);

    const title = String(body.title || 'Thành viên cộng đồng').trim().slice(0, 80) || 'Thành viên cộng đồng';
    const phone = String(body.phone || '').trim().slice(0, 25);

    const existing = await env.DB.prepare(
      'SELECT id, username, email FROM users WHERE lower(username) = ? OR lower(email) = ? LIMIT 1'
    )
      .bind(uCheck.value, eCheck.value)
      .first();

    if (existing) {
      return jsonResponse({ ok: false, error: 'Tên đăng nhập hoặc email này đã được sử dụng.' }, 409);
    }

    const passwordHash = await hashPassword(pCheck.value);
    const insertRes = await env.DB.prepare(`
      INSERT INTO users (username, email, full_name, role, title, phone, password_hash, is_active, must_change_password, last_login_at)
      VALUES (?, ?, ?, 'member', ?, ?, ?, 1, 0, datetime('now'))
    `)
      .bind(uCheck.value, eCheck.value, nCheck.value, title, phone, passwordHash)
      .run();

    const userId = insertRes.meta?.last_row_id;
    const newUser = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(userId).first();
    const token = await createSession(env, newUser.id, request);

    console.log(JSON.stringify({ event: 'user_registered', userId: newUser.id, username: newUser.username }));
    return jsonResponse(
      { ok: true, message: 'Đăng ký tài khoản thành công.', user: sanitizeUser(newUser) },
      201,
      { 'Set-Cookie': buildSessionCookie(token, SESSION_TTL_SECONDS, isSecure) }
    );
  }

  // Đăng nhập bằng username hoặc email
  if (path === '/api/auth/login' && method === 'POST') {
    const parsed = await readJsonBody(request);
    if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);

    const identifier = String(parsed.body.identifier || parsed.body.username || parsed.body.email || '')
      .trim()
      .toLowerCase();
    const password = String(parsed.body.password || '');

    if (!identifier || !password) {
      return jsonResponse({ ok: false, error: 'Vui lòng nhập đầy đủ tên đăng nhập/email và mật khẩu.' }, 400);
    }

    const user = await env.DB.prepare(
      'SELECT * FROM users WHERE lower(username) = ? OR lower(email) = ? LIMIT 1'
    )
      .bind(identifier, identifier)
      .first();

    if (!user) {
      return jsonResponse({ ok: false, error: 'Tên đăng nhập, email hoặc mật khẩu chưa đúng.' }, 401);
    }
    if (!user.is_active) {
      return jsonResponse({ ok: false, error: 'Tài khoản này đang tạm khóa. Vui lòng liên hệ quản trị viên.' }, 403);
    }

    const valid = await verifyPassword(password, user.password_hash);
    if (!valid) {
      return jsonResponse({ ok: false, error: 'Tên đăng nhập, email hoặc mật khẩu chưa đúng.' }, 401);
    }

    await env.DB.prepare("UPDATE users SET last_login_at = datetime('now') WHERE id = ?")
      .bind(user.id)
      .run();
    const refreshedUser = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(user.id).first();
    const token = await createSession(env, user.id, request);

    console.log(JSON.stringify({ event: 'user_logged_in', userId: user.id, role: user.role }));
    return jsonResponse(
      { ok: true, message: 'Đăng nhập thành công.', user: sanitizeUser(refreshedUser) },
      200,
      { 'Set-Cookie': buildSessionCookie(token, SESSION_TTL_SECONDS, isSecure) }
    );
  }

  // Đăng xuất
  if (path === '/api/auth/logout' && method === 'POST') {
    const cookies = parseCookies(request.headers.get('cookie'));
    const token = cookies[SESSION_COOKIE_NAME];
    if (token) {
      const tokenHash = await sha256Hex(token);
      await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    }
    return jsonResponse(
      { ok: true, message: 'Đã đăng xuất.' },
      200,
      { 'Set-Cookie': buildSessionCookie('', 0, isSecure) }
    );
  }

  // Đổi mật khẩu (người đang đăng nhập)
  if (path === '/api/auth/change-password' && method === 'POST') {
    const currentUser = await getCurrentUser(env, request);
    if (!currentUser) {
      return jsonResponse({ ok: false, error: 'Bạn cần đăng nhập để đổi mật khẩu.' }, 401);
    }
    const parsed = await readJsonBody(request);
    if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);

    const oldPassword = String(parsed.body.current_password || '');
    const newCheck = validatePassword(parsed.body.new_password);
    if (!oldPassword) return jsonResponse({ ok: false, error: 'Vui lòng nhập mật khẩu hiện tại.' }, 400);
    if (!newCheck.ok) return jsonResponse({ ok: false, error: newCheck.error }, 400);

    const valid = await verifyPassword(oldPassword, currentUser.password_hash);
    if (!valid) {
      return jsonResponse({ ok: false, error: 'Mật khẩu hiện tại chưa chính xác.' }, 401);
    }

    const nextHash = await hashPassword(newCheck.value);
    await env.DB.prepare(
      "UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = datetime('now') WHERE id = ?"
    )
      .bind(nextHash, currentUser.id)
      .run();

    return jsonResponse({ ok: true, message: 'Đã cập nhật mật khẩu mới thành công.' });
  }

  // Các API quản trị (chỉ dành cho role = 'admin')
  if (path.startsWith('/api/admin/')) {
    const currentUser = await getCurrentUser(env, request);
    if (!currentUser) {
      return jsonResponse({ ok: false, error: 'Bạn cần đăng nhập.' }, 401);
    }
    if (currentUser.role !== 'admin') {
      return jsonResponse({ ok: false, error: 'Bạn không có quyền quản trị viên.' }, 403);
    }

    if (path === '/api/admin/users' && method === 'GET') {
      const { results } = await env.DB.prepare(`
        SELECT id, username, email, full_name, role, title, is_active, must_change_password, phone, bio, created_at, updated_at, last_login_at
        FROM users
        ORDER BY CASE role WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 ELSE 3 END, id ASC
      `).all();
      return jsonResponse({ ok: true, users: (results || []).map(sanitizeUser) });
    }

    if (path === '/api/admin/users' && method === 'POST') {
      const parsed = await readJsonBody(request);
      if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);

      const { body } = parsed;
      const uCheck = validateUsername(body.username);
      const eCheck = validateEmail(body.email);
      const nCheck = validateFullName(body.full_name);
      const pCheck = validatePassword(body.password);
      const role = VALID_ROLES.has(body.role) ? body.role : 'member';
      if (!uCheck.ok) return jsonResponse({ ok: false, error: uCheck.error }, 400);
      if (!eCheck.ok) return jsonResponse({ ok: false, error: eCheck.error }, 400);
      if (!nCheck.ok) return jsonResponse({ ok: false, error: nCheck.error }, 400);
      if (!pCheck.ok) return jsonResponse({ ok: false, error: pCheck.error }, 400);

      const title = String(body.title || (role === 'admin' ? 'Quản trị viên' : role === 'moderator' ? 'Cộng tác viên' : 'Thành viên cộng đồng')).trim().slice(0, 80);
      const phone = String(body.phone || '').trim().slice(0, 25);

      const existing = await env.DB.prepare(
        'SELECT id FROM users WHERE lower(username) = ? OR lower(email) = ? LIMIT 1'
      )
        .bind(uCheck.value, eCheck.value)
        .first();
      if (existing) {
        return jsonResponse({ ok: false, error: 'Tên đăng nhập hoặc email đã tồn tại.' }, 409);
      }

      const passwordHash = await hashPassword(pCheck.value);
      const insertRes = await env.DB.prepare(`
        INSERT INTO users (username, email, full_name, role, title, phone, password_hash, is_active, must_change_password)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1)
      `)
        .bind(uCheck.value, eCheck.value, nCheck.value, role, title, phone, passwordHash)
        .run();

      const created = await env.DB.prepare('SELECT * FROM users WHERE id = ?')
        .bind(insertRes.meta?.last_row_id)
        .first();
      return jsonResponse({ ok: true, message: 'Đã tạo tài khoản mới.', user: sanitizeUser(created) }, 201);
    }

    const userIdMatch = path.match(/^\/api\/admin\/users\/(\d+)$/);
    if (userIdMatch && method === 'PATCH') {
      const targetId = Number.parseInt(userIdMatch[1], 10);
      const parsed = await readJsonBody(request);
      if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);

      const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
      if (!target) return jsonResponse({ ok: false, error: 'Không tìm thấy tài khoản.' }, 404);

      const nextRole = parsed.body.role !== undefined ? String(parsed.body.role) : target.role;
      if (!VALID_ROLES.has(nextRole)) {
        return jsonResponse({ ok: false, error: 'Vai trò không hợp lệ (chỉ nhận admin, moderator, member).' }, 400);
      }
      const nextActive =
        parsed.body.is_active !== undefined ? (parsed.body.is_active ? 1 : 0) : target.is_active;
      const nextTitle =
        parsed.body.title !== undefined
          ? String(parsed.body.title).trim().slice(0, 80) || target.title
          : target.title;

      if (target.id === currentUser.id && (nextRole !== 'admin' || nextActive === 0)) {
        return jsonResponse(
          { ok: false, error: 'Không thể tự hạ quyền hoặc tự khóa tài khoản quản trị đang đăng nhập.' },
          400
        );
      }

      await env.DB.prepare(
        "UPDATE users SET role = ?, title = ?, is_active = ?, updated_at = datetime('now') WHERE id = ?"
      )
        .bind(nextRole, nextTitle, nextActive, targetId)
        .run();

      if (nextActive === 0) {
        await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId).run();
      }

      const updated = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
      return jsonResponse({ ok: true, message: 'Đã cập nhật tài khoản.', user: sanitizeUser(updated) });
    }

    // Quản trị danh sách đăng ký 4 phòng chia sẻ ẩn danh
    if (path === '/api/admin/registrations' && method === 'GET') {
      const roomFilter = url.searchParams.get('room');
      let stmt;
      if (roomFilter && VALID_ROOMS.has(roomFilter)) {
        stmt = env.DB.prepare(
          'SELECT * FROM room_registrations WHERE room_key = ? ORDER BY id DESC LIMIT 200'
        ).bind(roomFilter);
      } else {
        stmt = env.DB.prepare('SELECT * FROM room_registrations ORDER BY id DESC LIMIT 200');
      }
      const { results } = await stmt.all();
      const registrations = (results || []).map((row) => {
        let answers = {};
        try {
          answers = JSON.parse(row.answers_json || '{}');
        } catch {
          answers = {};
        }
        return {
          id: row.id,
          room_key: row.room_key,
          nickname: row.nickname,
          telegram_handle: row.telegram_handle,
          participation_style: row.participation_style,
          preferred_time: row.preferred_time || '',
          expectation: row.expectation || '',
          answers,
          grounding_note: row.grounding_note || '',
          status: row.status,
          admin_note: row.admin_note || '',
          created_at: row.created_at,
          updated_at: row.updated_at,
        };
      });
      return jsonResponse({ ok: true, registrations });
    }

    const regIdMatch = path.match(/^\/api\/admin\/registrations\/(\d+)$/);
    if (regIdMatch && method === 'PATCH') {
      const regId = Number.parseInt(regIdMatch[1], 10);
      const parsed = await readJsonBody(request);
      if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);

      const existing = await env.DB.prepare('SELECT * FROM room_registrations WHERE id = ?')
        .bind(regId)
        .first();
      if (!existing) return jsonResponse({ ok: false, error: 'Không tìm thấy đơn đăng ký.' }, 404);

      const nextStatus =
        parsed.body.status !== undefined ? String(parsed.body.status) : existing.status;
      if (!VALID_REG_STATUSES.has(nextStatus)) {
        return jsonResponse({ ok: false, error: 'Trạng thái không hợp lệ.' }, 400);
      }
      const nextNote =
        parsed.body.admin_note !== undefined
          ? String(parsed.body.admin_note).trim().slice(0, 300)
          : existing.admin_note || '';

      await env.DB.prepare(
        "UPDATE room_registrations SET status = ?, admin_note = ?, updated_at = datetime('now') WHERE id = ?"
      )
        .bind(nextStatus, nextNote, regId)
        .run();

      return jsonResponse({ ok: true, message: 'Đã cập nhật trạng thái đơn đăng ký.' });
    }
  }

  // Đăng ký phòng chia sẻ đồng đẳng ẩn danh (công khai, có xác nhận 18+ & an toàn)
  if (path === '/api/rooms/register' && method === 'POST') {
    const parsed = await readJsonBody(request);
    if (!parsed.ok) return jsonResponse({ ok: false, error: parsed.error }, parsed.status);

    const { body } = parsed;
    const roomKey = String(body.room_key || '').trim();
    if (!VALID_ROOMS.has(roomKey)) {
      return jsonResponse({ ok: false, error: 'Vui lòng chọn một phòng chia sẻ hợp lệ.' }, 400);
    }

    const nickname = String(body.nickname || '').trim();
    if (nickname.length < 2 || nickname.length > 50) {
      return jsonResponse({ ok: false, error: 'Biệt danh cần dài từ 2 đến 50 ký tự.' }, 400);
    }

    let telegram = String(body.telegram_handle || '').trim();
    if (telegram && !telegram.startsWith('@')) telegram = `@${telegram}`;
    if (!/^@[a-zA-Z0-9_]{4,35}$/.test(telegram)) {
      return jsonResponse(
        {
          ok: false,
          error: 'Tài khoản Telegram (@username) cần gồm 4–35 ký tự chữ không dấu, số hoặc dấu gạch dưới (vd: @ten_cua_ban).',
        },
        400
      );
    }

    if (!body.confirmed_18_plus) {
      return jsonResponse({ ok: false, error: 'Bạn cần xác nhận đủ 18 tuổi trở lên để tham gia.' }, 400);
    }
    if (!body.agreed_safety) {
      return jsonResponse(
        { ok: false, error: 'Vui lòng xác nhận các thỏa thuận an toàn và tôn trọng ẩn danh trước khi gửi.' },
        400
      );
    }

    const participationStyle = String(body.participation_style || 'Chỉ ngồi nghe trước').trim().slice(0, 100);
    const preferredTime = String(body.preferred_time || '').trim().slice(0, 120);
    const expectation = String(body.expectation || '').trim().slice(0, 500);
    const groundingNote = String(body.grounding_note || '').trim().slice(0, 300);

    const rawAnswers = body.answers && typeof body.answers === 'object' ? body.answers : {};
    const cleanAnswers = {};
    for (const [k, v] of Object.entries(rawAnswers).slice(0, 8)) {
      const key = String(k).trim().slice(0, 80);
      const val = String(v ?? '').trim().slice(0, 500);
      if (key && val) cleanAnswers[key] = val;
    }

    const insertRes = await env.DB.prepare(`
      INSERT INTO room_registrations (
        room_key, nickname, telegram_handle, participation_style, preferred_time,
        expectation, answers_json, grounding_note, confirmed_18_plus, agreed_safety, status
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, 'pending')
    `)
      .bind(
        roomKey,
        nickname,
        telegram,
        participationStyle,
        preferredTime,
        expectation,
        JSON.stringify(cleanAnswers),
        groundingNote
      )
      .run();

    console.log(
      JSON.stringify({
        event: 'room_registered',
        registrationId: insertRes.meta?.last_row_id,
        roomKey,
      })
    );

    return jsonResponse(
      {
        ok: true,
        message:
          'Đã ghi nhận đăng ký ẩn danh của bạn! Khi đủ nhóm (tối đa 5 thành viên/phòng), quản trị viên Trạm Chữa Lành sẽ liên hệ mời qua Telegram theo tài khoản bạn đã gửi.',
      },
      201
    );
  }

  return jsonResponse({ ok: false, error: 'Không tìm thấy đường dẫn API.' }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return handleApi(request, env, url);
    }
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response('Không tìm thấy tài nguyên tĩnh.', { status: 404 });
  },
};
