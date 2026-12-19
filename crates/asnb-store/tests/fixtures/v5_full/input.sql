PRAGMA user_version=5;
BEGIN TRANSACTION;
CREATE TABLE applied (type TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (type, value));
INSERT INTO "applied" VALUES('ban','192.0.2.0/24');
INSERT INTO "applied" VALUES('ban','203.0.114.0/24');
INSERT INTO "applied" VALUES('captcha','198.51.100.0/24');
CREATE TABLE asn_names (asn INTEGER PRIMARY KEY, name TEXT NOT NULL, class TEXT, cc TEXT);
INSERT INTO "asn_names" VALUES(13335,'Cloudflare','content',NULL);
INSERT INTO "asn_names" VALUES(24940,'Hetzner Online GmbH','isp','DE');
CREATE TABLE attack_ips (day TEXT NOT NULL, ip TEXT NOT NULL, asn INTEGER, as_name TEXT NOT NULL DEFAULT '',
  alerts INTEGER NOT NULL, scenarios TEXT NOT NULL DEFAULT '[]', last_seen REAL NOT NULL, PRIMARY KEY (day, ip));
INSERT INTO "attack_ips" VALUES('2025-12-10','192.0.2.55',24940,'HETZNER-AS',12,'["crowdsecurity/ssh-bf", "crowdsecurity/http-probing"]',1765539900.0);
INSERT INTO "attack_ips" VALUES('2025-12-11','192.0.2.55',24940,'HETZNER-AS',3,'[]',1765539950.0);
INSERT INTO "attack_ips" VALUES('2025-12-11','198.51.100.200',NULL,'',1,'[]',1765539960.0);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, user TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT);
INSERT INTO "audit_log" VALUES(1,1765538000.0,'admin','asn.put','{"asn": 24940, "action": "ban"}');
INSERT INTO "audit_log" VALUES(2,1765538000.0,'admin','settings.put','{"notify_url": "https://ntfy.example/secret-topic"}');
INSERT INTO "audit_log" VALUES(3,1765538000.0,'system','proxy.names_learned','{"names": ["gerbil"]}');
INSERT INTO "audit_log" VALUES(4,1765538000.0,'cli','auth.reset',NULL);
INSERT INTO "audit_log" VALUES(5,1765538000.0,'admin','note.set','{"text": "Überprüft – ok"}');
CREATE TABLE cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, fetched_at REAL NOT NULL);
INSERT INTO "cache" VALUES('ip:192.0.2.1','{"asn": 24940, "ranges": ["192.0.2.0/24"]}',1765538000.0);
CREATE TABLE exempt_index (cidr TEXT NOT NULL, label TEXT NOT NULL);
INSERT INTO "exempt_index" VALUES('203.0.113.0/24','Manual: partner');
INSERT INTO "exempt_index" VALUES('104.16.0.0/13','Exempt AS13335');
INSERT INTO "exempt_index" VALUES('198.51.100.42/32','Self-protection: home');
CREATE TABLE policies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source TEXT NOT NULL CHECK (source IN ('asn','cidr','ip','vpn','list')),
      value TEXT NOT NULL,
      effect TEXT NOT NULL CHECK (effect IN ('ban','captcha','cap','allow')),
      locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0,1)),
      name TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL DEFAULT 'manual',
      created REAL NOT NULL DEFAULT 0, updated REAL NOT NULL DEFAULT 0, expires_at REAL);
INSERT INTO "policies" VALUES(1,'asn','24940','ban',0,'HETZNER-AS','changed','manual',1765532000.0,1765532100.0,NULL);
INSERT INTO "policies" VALUES(2,'asn','16509','captcha',0,'AMAZON-02','','import',1765532000.0,1765532000.0,NULL);
INSERT INTO "policies" VALUES(3,'asn','64666','ban',0,'ROGUE','automatic: keeps attacking','attackers',1765532000.0,1765532000.0,1768132000.0);
INSERT INTO "policies" VALUES(5,'asn','13335','allow',0,'','cdn','manual',1765532500.0,1765532500.0,NULL);
INSERT INTO "policies" VALUES(6,'cidr','203.0.113.0/24','allow',0,'','partner','manual',1765532500.0,1765532500.0,NULL);
INSERT INTO "policies" VALUES(7,'vpn','nordvpn:DE','allow',0,'','','manual',1765532500.0,1765532500.0,NULL);
INSERT INTO "policies" VALUES(8,'vpn','nordvpn:SE','allow',0,'','','manual',1765532500.0,1765532500.0,NULL);
INSERT INTO "policies" VALUES(9,'vpn','mullvad:SE','allow',0,'','','manual',1765532500.0,1765532500.0,NULL);
INSERT INTO "policies" VALUES(10,'list','spamhaus-asndrop','captcha',0,'Spamhaus ASN-DROP','','manual',1765532500.0,1765532500.0,NULL);
INSERT INTO "policies" VALUES(11,'ip','198.51.100.42','allow',1,'','home','manual',1765532500.0,1765532500.0,NULL);
INSERT INTO "policies" VALUES(12,'asn','64503','allow',1,'','isp','manual',1765532500.0,1765532500.0,NULL);
INSERT INTO "policies" VALUES(13,'asn','64510','cap',1,'','captcha only','manual',1765532500.0,1765532500.0,NULL);
CREATE TABLE run_changes (run_id INTEGER NOT NULL, op TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL);
INSERT INTO "run_changes" VALUES(1,'+','ban','192.0.2.0/24');
INSERT INTO "run_changes" VALUES(1,'+','captcha','198.51.100.0/24');
INSERT INTO "run_changes" VALUES(2,'+','ban','192.0.2.0/24');
INSERT INTO "run_changes" VALUES(2,'+','ban','203.0.114.0/24');
INSERT INTO "run_changes" VALUES(2,'-','captcha','198.51.100.0/24');
CREATE TABLE run_log (run_id INTEGER NOT NULL, seq INTEGER NOT NULL, line TEXT NOT NULL, PRIMARY KEY (run_id, seq)) WITHOUT ROWID;
INSERT INTO "run_log" VALUES(1,0,'12:00:01 start');
INSERT INTO "run_log" VALUES(1,1,'12:00:02 sources loaded');
INSERT INTO "run_log" VALUES(1,2,'12:00:09 done');
INSERT INTO "run_log" VALUES(2,0,'13:00:00 start');
INSERT INTO "run_log" VALUES(2,1,'13:00:02 pushing');
INSERT INTO "run_log" VALUES(2,2,'13:00:30 verified');
INSERT INTO "run_log" VALUES(3,0,'14:00:00 start');
INSERT INTO "run_log" VALUES(3,1,'14:00:01 BLOCKED: too many changes');
CREATE TABLE runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, status TEXT NOT NULL, triggered_by TEXT NOT NULL,
  started_at REAL NOT NULL, finished_at REAL, summary TEXT, phase TEXT, progress REAL);
INSERT INTO "runs" VALUES(1,'plan','ok','admin',1765535000.0,1765535010.0,'{"ban": 2, "captcha": 1, "ban_added": 2, "captcha_added": 1, "watch_hits": []}',NULL,NULL);
INSERT INTO "runs" VALUES(2,'apply','ok','scheduler',1765536000.0,1765536100.0,'{"ban": 2, "captcha": 1, "ban_added": 2, "ban_active": 2, "captcha_active": 1, "watch_hits": ["198.51.100.7"]}',NULL,NULL);
INSERT INTO "runs" VALUES(3,'apply','blocked','admin',1765537000.0,1765537000.0,'{"ban": 9000, "captcha": 1, "stopped": ["too many changes"]}',NULL,NULL);
INSERT INTO "runs" VALUES(4,'plan','running','admin',1765539900.0,NULL,NULL,'sources',0.0);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, expires REAL NOT NULL);
INSERT INTO "sessions" VALUES('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','admin',1765626400.0);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO "settings" VALUES('auth_mode','"proxy"');
INSERT INTO "settings" VALUES('auth_user_header','"Remote-User"');
INSERT INTO "settings" VALUES('trusted_proxies','["10.9.9.9/32", "gerbil"]');
INSERT INTO "settings" VALUES('local_user','"admin"');
INSERT INTO "settings" VALUES('local_password_hash','"scrypt$abababababababababababababababab$cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"');
INSERT INTO "settings" VALUES('setup_token_hash','null');
INSERT INTO "settings" VALUES('crowdsec_mode','"docker"');
INSERT INTO "settings" VALUES('docker_container','"crowdsec-prod"');
INSERT INTO "settings" VALUES('lapi_url','"http://crowdsec:8080"');
INSERT INTO "settings" VALUES('lapi_machine_id','"m\u00fcller"');
INSERT INTO "settings" VALUES('lapi_password','""');
INSERT INTO "settings" VALUES('interval_hours','48');
INSERT INTO "settings" VALUES('decision_hours','96');
INSERT INTO "settings" VALUES('include_ipv6','true');
INSERT INTO "settings" VALUES('sanity_percent','30');
INSERT INTO "settings" VALUES('notify_url','"https://ntfy.example/secret-topic"');
INSERT INTO "settings" VALUES('notify_format','"ntfy"');
INSERT INTO "settings" VALUES('notify_token','"tk_abc123"');
INSERT INTO "settings" VALUES('public_url','"https://asn.example"');
INSERT INTO "settings" VALUES('attackers_last_id','42');
INSERT INTO "settings" VALUES('attackers_updated','1765539000.123456');
INSERT INTO "settings" VALUES('attackers_error','null');
INSERT INTO "settings" VALUES('attackers_notified','{"24940": 1765500000.5}');
INSERT INTO "settings" VALUES('attackers_auto','"recommended"');
INSERT INTO "settings" VALUES('attackers_auto_days','30');
INSERT INTO "settings" VALUES('attackers_auto_added','{"64666": 1765530000.0}');
INSERT INTO "settings" VALUES('routes_updated','1765538000.0');
INSERT INTO "settings" VALUES('routes_count','1200000');
INSERT INTO "settings" VALUES('routes_tried','1765538000.0');
INSERT INTO "settings" VALUES('routes_error','null');
INSERT INTO "settings" VALUES('asn_names_updated','1765537000.0');
INSERT INTO "settings" VALUES('config_rev','12');
INSERT INTO "settings" VALUES('vpn_modes','{"nordvpn": "net", "mullvad": "exact"}');
INSERT INTO "settings" VALUES('applied_rev','12');
CREATE TABLE watch_ips (ip TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', last_status TEXT);
INSERT INTO "watch_ips" VALUES('198.51.100.7','home','ban');
INSERT INTO "watch_ips" VALUES('2001:db8::1','','clear');
INSERT INTO "watch_ips" VALUES('::ffff:192.0.2.1','mapped','captcha');
CREATE INDEX run_changes_run ON run_changes(run_id);
CREATE INDEX attack_ips_asn ON attack_ips(asn, day);
CREATE UNIQUE INDEX policies_one_per_kind ON policies(source, value, locked, CASE WHEN effect IN ('ban','captcha') THEN 'block' ELSE effect END);
CREATE INDEX policies_effect ON policies(effect, source);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('policies',13);
INSERT INTO "sqlite_sequence" VALUES('runs',4);
INSERT INTO "sqlite_sequence" VALUES('audit_log',5);
COMMIT;
