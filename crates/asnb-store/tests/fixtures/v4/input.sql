PRAGMA user_version=4;
BEGIN TRANSACTION;
CREATE TABLE applied (type TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (type, value));
INSERT INTO "applied" VALUES('ban','192.0.2.0/24');
INSERT INTO "applied" VALUES('captcha','198.51.100.0/24');
CREATE TABLE asn_names (asn INTEGER PRIMARY KEY, name TEXT NOT NULL, class TEXT, cc TEXT);
INSERT INTO "asn_names" VALUES(13335,'Cloudflare','content',NULL);
INSERT INTO "asn_names" VALUES(24940,'Hetzner Online GmbH','isp','DE');
CREATE TABLE attack_ips (day TEXT NOT NULL, ip TEXT NOT NULL, asn INTEGER, as_name TEXT NOT NULL DEFAULT '',
  alerts INTEGER NOT NULL, scenarios TEXT NOT NULL DEFAULT '[]', last_seen REAL NOT NULL, PRIMARY KEY (day, ip));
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
CREATE TABLE policies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source TEXT NOT NULL CHECK (source IN ('asn','cidr','ip','vpn','list')),
      value TEXT NOT NULL,
      effect TEXT NOT NULL CHECK (effect IN ('ban','captcha','cap','allow')),
      locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0,1)),
      name TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL DEFAULT 'manual',
      created REAL NOT NULL DEFAULT 0, updated REAL NOT NULL DEFAULT 0, expires_at REAL);
INSERT INTO "policies" VALUES(1,'asn','14061','ban',0,'DIGITALOCEAN-ASN','automatic: keeps attacking','attackers',1765536999.75,1765536999.75,NULL);
INSERT INTO "policies" VALUES(2,'asn','16509','captcha',0,'AMAZON-02','','import',1765535999.5,1765535999.5,1765626400.0);
INSERT INTO "policies" VALUES(3,'asn','24940','ban',0,'HETZNER-AS','x','manual',1765535000.0,1765535000.0,NULL);
INSERT INTO "policies" VALUES(4,'asn','13335','allow',0,'','cdn','manual',0.0,0.0,NULL);
INSERT INTO "policies" VALUES(5,'cidr','203.0.113.0/24','allow',0,'','partner','manual',0.0,0.0,NULL);
INSERT INTO "policies" VALUES(6,'vpn','nordvpn:DE','allow',0,'','','manual',0.0,0.0,NULL);
INSERT INTO "policies" VALUES(7,'vpn','mullvad:SE','allow',0,'','','manual',0.0,0.0,NULL);
INSERT INTO "policies" VALUES(8,'ip','198.51.100.42','allow',1,'','home','manual',1765534000.0,1765534000.0,NULL);
INSERT INTO "policies" VALUES(9,'asn','64503','allow',1,'','isp','manual',1765534100.0,1765534100.0,NULL);
INSERT INTO "policies" VALUES(10,'asn','64510','cap',1,'','captcha only','manual',1765534200.0,1765534200.0,NULL);
INSERT INTO "policies" VALUES(11,'list','spamhaus-asndrop','captcha',0,'Spamhaus ASN-DROP','','manual',0.0,0.0,NULL);
INSERT INTO "policies" VALUES(12,'asn','64666','ban',0,'ROGUE','automatic: keeps attacking','attackers',1765539800.0,1765539850.0,1768132000.0);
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
INSERT INTO "runs" VALUES(6,'apply','blocked','scheduler',1765539940.0,1765539950.0,'{"ban": 5000, "captcha": 10, "stopped": ["too many changes"]}','15:00:00 start
15:00:02 BLOCKED: too many changes
');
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
CREATE TABLE watch_ips (ip TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', last_status TEXT);
INSERT INTO "watch_ips" VALUES('198.51.100.7','home','ban');
INSERT INTO "watch_ips" VALUES('2001:db8::1','',NULL);
INSERT INTO "watch_ips" VALUES('::ffff:192.0.2.1','mapped','clear');
CREATE INDEX run_changes_run ON run_changes(run_id);
CREATE INDEX attack_ips_asn ON attack_ips(asn, day);
CREATE UNIQUE INDEX policies_one_per_kind ON policies(source, value, locked, CASE WHEN effect IN ('ban','captcha') THEN 'block' ELSE effect END);
CREATE INDEX policies_effect ON policies(effect, source);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('runs',6);
INSERT INTO "sqlite_sequence" VALUES('audit_log',3);
INSERT INTO "sqlite_sequence" VALUES('policies',13);
COMMIT;
