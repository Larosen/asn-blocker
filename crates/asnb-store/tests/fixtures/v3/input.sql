PRAGMA user_version=3;
BEGIN TRANSACTION;
CREATE TABLE applied (type TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (type, value));
CREATE TABLE asn_names (asn INTEGER PRIMARY KEY, name TEXT NOT NULL, class TEXT, cc TEXT);
CREATE TABLE asn_rules (
  asn INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '', action TEXT NOT NULL CHECK (action IN ('ban','captcha')),
  note TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'manual', updated_at REAL NOT NULL, expires_at REAL);
INSERT INTO "asn_rules" VALUES(64500,'A','ban','n','manual',5.0,9000000000.0);
INSERT INTO "asn_rules" VALUES(64501,'B','captcha','','import',6.0,NULL);
CREATE TABLE attack_ips (day TEXT NOT NULL, ip TEXT NOT NULL, asn INTEGER, as_name TEXT NOT NULL DEFAULT '',
  alerts INTEGER NOT NULL, scenarios TEXT NOT NULL DEFAULT '[]', last_seen REAL NOT NULL, PRIMARY KEY (day, ip));
CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, user TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT);
CREATE TABLE cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, fetched_at REAL NOT NULL);
CREATE TABLE exempt_index (cidr TEXT NOT NULL, label TEXT NOT NULL);
CREATE TABLE exemptions (
  kind TEXT NOT NULL CHECK (kind IN ('asn','cidr')), value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (kind, value));
INSERT INTO "exemptions" VALUES('asn','64502','cdn');
INSERT INTO "exemptions" VALUES('cidr','203.0.113.0/24','partner');
CREATE TABLE protected (kind TEXT NOT NULL CHECK (kind IN ('asn','ip')), value TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', created REAL NOT NULL DEFAULT 0, mode TEXT NOT NULL DEFAULT 'exempt', PRIMARY KEY (kind, value));
INSERT INTO "protected" VALUES('ip','198.51.100.42','home',7.0,'exempt');
INSERT INTO "protected" VALUES('asn','64503','isp',8.0,'captcha');
INSERT INTO "protected" VALUES('asn','64502','also exempt',9.0,'exempt');
CREATE TABLE run_changes (run_id INTEGER NOT NULL, op TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL);
INSERT INTO "run_changes" VALUES(1,'+','ban','192.0.2.0/24');
CREATE TABLE runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, status TEXT NOT NULL, triggered_by TEXT NOT NULL,
  started_at REAL NOT NULL, finished_at REAL, summary TEXT, log TEXT NOT NULL DEFAULT '');
INSERT INTO "runs" VALUES(1,'apply','ok','admin',1765539900.0,1765539910.0,'{"ban": 1}','10:00:00 start
10:00:05 done');
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO "settings" VALUES('spamhaus_asndrop','null');
INSERT INTO "settings" VALUES('vpn_modes','{"nordvpn": "net"}');
CREATE TABLE vpn_rules (provider TEXT NOT NULL, country TEXT NOT NULL, PRIMARY KEY (provider, country));
INSERT INTO "vpn_rules" VALUES('nordvpn','DE');
INSERT INTO "vpn_rules" VALUES('mullvad','SE');
CREATE TABLE watch_ips (ip TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', last_status TEXT);
CREATE INDEX run_changes_run ON run_changes(run_id);
CREATE INDEX attack_ips_asn ON attack_ips(asn, day);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('runs',1);
COMMIT;
