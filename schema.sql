-- Cơ sở dữ liệu SQLite (Cloudflare D1) cho website Tuệ Ngọc
-- Gồm 3 bảng: users (tài khoản), sessions (phiên đăng nhập), room_registrations (đăng ký 4 phòng chia sẻ ẩn danh)
-- Chú ý: Worker (src/worker.js) cũng tự động tạo đủ 3 bảng này nếu chưa tồn tại.

PRAGMA foreign_keys = ON;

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
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  user_agent TEXT DEFAULT '',
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS room_registrations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  room_key TEXT NOT NULL CHECK (room_key IN ('hon-nhan', 'cong-so', 'tu-ky', 'vi-thanh-nien')),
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
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_room_reg_room_key ON room_registrations(room_key);
CREATE INDEX IF NOT EXISTS idx_room_reg_status ON room_registrations(status);
