PRAGMA user_version=0;
BEGIN TRANSACTION;
CREATE TABLE applied (type TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (type, value));
INSERT INTO "applied" VALUES('ban','192.0.2.0/24');
INSERT INTO "applied" VALUES('captcha','198.51.100.0/24');
CREATE TABLE asn_names (asn INTEGER PRIMARY KEY, name TEXT NOT NULL, class TEXT, cc TEXT);
INSERT INTO "asn_names" VALUES(13335,'Cloudflare','content',NULL);
INSERT INTO "asn_names" VALUES(24940,'Hetzner Online GmbH','isp','DE');
CREATE TABLE asn_rules (
  asn INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '', action TEXT NOT NULL CHECK (action IN ('ban','captcha')),
  note TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'manual', updated_at REAL NOT NULL, expires_at REAL);
INSERT INTO "asn_rules" VALUES(14061,'DIGITALOCEAN-ASN','ban','automatic: keeps attacking','attackers',1765536999.75,NULL);
INSERT INTO "asn_rules" VALUES(16509,'AMAZON-02','captcha','','import',1765535999.5,NULL);
INSERT INTO "asn_rules" VALUES(24940,'HETZNER-AS','ban','x','manual',1765535000.0,NULL);
INSERT INTO "asn_rules" VALUES(64666,'TEMP','captcha','t','manual',1765539990.0,1766144800.0);
CREATE TABLE attack_ips (day TEXT NOT NULL, ip TEXT NOT NULL, asn INTEGER, as_name TEXT NOT NULL DEFAULT '',
  alerts INTEGER NOT NULL, scenarios TEXT NOT NULL DEFAULT '[]', last_seen REAL NOT NULL, PRIMARY KEY (day, ip));
INSERT INTO "attack_ips" VALUES('2025-12-10','192.0.2.55',24940,'HETZNER-AS',12,'["crowdsecurity/ssh-bf", "crowdsecurity/http-probing"]',1765539900.0);
INSERT INTO "attack_ips" VALUES('2025-12-11','192.0.2.55',24940,'HETZNER-AS',3,'[]',1765539950.0);
INSERT INTO "attack_ips" VALUES('2025-12-11','198.51.100.200',NULL,'',1,'[]',1765539960.0);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, user TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT);
INSERT INTO "audit_log" VALUES(1,1765539100.0,'admin','asn.put','{"asn": 24940, "action": "ban"}');
INSERT INTO "audit_log" VALUES(2,1765539200.0,'admin','note.set','{"text": "Überprüft – ok"}');
INSERT INTO "audit_log" VALUES(3,1765539300.0,'system','run.apply',NULL);
CREATE TABLE cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, fetched_at REAL NOT NULL);
INSERT INTO "cache" VALUES('ip:192.0.2.1','{"asn": 24940}',1765539900.0);
CREATE TABLE exempt_index (cidr TEXT NOT NULL, label TEXT NOT NULL);
INSERT INTO "exempt_index" VALUES('203.0.113.0/24','Manual: partner');
INSERT INTO "exempt_index" VALUES('104.16.0.0/13','Exempt AS13335');
CREATE TABLE exemptions (
  kind TEXT NOT NULL CHECK (kind IN ('asn','cidr')), value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (kind, value));
INSERT INTO "exemptions" VALUES('asn','13335','cdn');
INSERT INTO "exemptions" VALUES('cidr','203.0.113.0/24','partner');
CREATE TABLE protected (kind TEXT NOT NULL CHECK (kind IN ('asn','ip')), value TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', created REAL NOT NULL DEFAULT 0, mode TEXT NOT NULL DEFAULT 'exempt', PRIMARY KEY (kind, value));
INSERT INTO "protected" VALUES('ip','198.51.100.42','home',1765534000.0,'exempt');
INSERT INTO "protected" VALUES('asn','64503','isp',1765534100.0,'exempt');
INSERT INTO "protected" VALUES('asn','64510','captcha only',1765534200.0,'captcha');
CREATE TABLE run_changes (run_id INTEGER NOT NULL, op TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL);
INSERT INTO "run_changes" VALUES(1,'+','ban','192.0.2.0/24');
INSERT INTO "run_changes" VALUES(1,'+','captcha','198.51.100.0/24');
INSERT INTO "run_changes" VALUES(2,'-','ban','203.0.113.0/25');
CREATE TABLE runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, status TEXT NOT NULL, triggered_by TEXT NOT NULL,
  started_at REAL NOT NULL, finished_at REAL, summary TEXT, log TEXT NOT NULL DEFAULT '');
INSERT INTO "runs" VALUES(1,'plan','ok','admin',1765538000.0,1765538009.5,'{"ban": 2, "captcha": 1, "ban_added": 1, "ban_removed": 0, "ban_refreshed": 1, "captcha_added": 1, "captcha_removed": 0, "captcha_refreshed": 0, "watch_hits": ["198.51.100.7"]}','12:00:01 start
12:00:02 sources loaded
12:00:09 done');
INSERT INTO "runs" VALUES(2,'apply','failed','scheduler',1765539000.0,1765539010.0,'{"ban": 2}','13:00:00 start
13:00:03 ERROR: crowdsec unreachable');
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, expires REAL NOT NULL);
INSERT INTO "sessions" VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','admin',1765626400.0);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO "settings" VALUES('auth_mode','"proxy"');
INSERT INTO "settings" VALUES('auth_user_header','"Remote-User"');
INSERT INTO "settings" VALUES('trusted_proxies','["10.9.9.9/32", "172.18.0.0/16"]');
INSERT INTO "settings" VALUES('crowdsec_mode','"lapi"');
INSERT INTO "settings" VALUES('lapi_url','"http://crowdsec:8080"');
INSERT INTO "settings" VALUES('lapi_machine_id','"m\u00fcller"');
INSERT INTO "settings" VALUES('interval_hours','48');
INSERT INTO "settings" VALUES('include_ipv6','false');
INSERT INTO "settings" VALUES('vpn_modes','{"nordvpn": "net"}');
INSERT INTO "settings" VALUES('notify_format','"ntfy"');
INSERT INTO "settings" VALUES('config_rev','7');
INSERT INTO "settings" VALUES('applied_rev','5');
INSERT INTO "settings" VALUES('attackers_updated','1765539000.123456');
INSERT INTO "settings" VALUES('spamhaus_asndrop','"ban"');
CREATE TABLE vpn_rules (provider TEXT NOT NULL, country TEXT NOT NULL, PRIMARY KEY (provider, country));
INSERT INTO "vpn_rules" VALUES('nordvpn','DE');
INSERT INTO "vpn_rules" VALUES('mullvad','SE');
CREATE TABLE watch_ips (ip TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', last_status TEXT);
INSERT INTO "watch_ips" VALUES('198.51.100.7','home','ban');
INSERT INTO "watch_ips" VALUES('2001:db8::1','',NULL);
INSERT INTO "watch_ips" VALUES('::ffff:192.0.2.1','mapped','clear');
CREATE INDEX run_changes_run ON run_changes(run_id);
CREATE INDEX attack_ips_asn ON attack_ips(asn, day);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('runs',3);
INSERT INTO "sqlite_sequence" VALUES('audit_log',3);
COMMIT;
