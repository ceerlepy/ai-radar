-- One row per (day, device, app, provider). Device id is an HMAC of a random
-- per-install UUID, so we can count distinct devices without knowing who they are.
CREATE TABLE IF NOT EXISTS reports (
  day       TEXT    NOT NULL,           -- YYYY-MM-DD (UTC)
  device    TEXT    NOT NULL,           -- hex HMAC(install_id, SALT)
  pkg       TEXT    NOT NULL,
  provider  TEXT    NOT NULL,
  hits      INTEGER NOT NULL,
  PRIMARY KEY (day, device, pkg, provider)
);
CREATE INDEX IF NOT EXISTS idx_reports_day ON reports(day);
