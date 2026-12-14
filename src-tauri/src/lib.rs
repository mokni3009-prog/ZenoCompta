
use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Key, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, io::{Read, Write}, path::PathBuf, sync::Mutex};
use tauri::{Manager, State};

pub struct Db(pub Mutex<Connection>, pub PathBuf);
const VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO: &str = "mokni3009-prog/ZenoCompta";
const DEFAULT_SYNC: &str = "https://raw.githubusercontent.com/mokni3009-prog/ZenoProfits/main/data.json";

fn init_db(path: &PathBuf) -> Connection {
    let conn = Connection::open(path).expect("open db");
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL DEFAULT 'bank', currency TEXT NOT NULL DEFAULT 'TND', opening_minor INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS transactions(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'pro', category TEXT DEFAULT '', source TEXT DEFAULT '', amount_minor INTEGER NOT NULL, currency TEXT NOT NULL DEFAULT 'TND', date TEXT NOT NULL, account_id INTEGER, note TEXT DEFAULT '', pending INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY, direction TEXT NOT NULL, party TEXT NOT NULL, number TEXT DEFAULT '', category TEXT DEFAULT '', issue_date TEXT DEFAULT '', due_date TEXT DEFAULT '', amount_minor INTEGER NOT NULL, currency TEXT NOT NULL DEFAULT 'TND', paid_minor INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'unpaid', attachment TEXT DEFAULT '', note TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS taxes(id INTEGER PRIMARY KEY, name TEXT NOT NULL, year INTEGER DEFAULT 0, amount_minor INTEGER NOT NULL DEFAULT 0, currency TEXT NOT NULL DEFAULT 'TND', deadline TEXT DEFAULT '', paid_minor INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'unpaid', attachment TEXT DEFAULT '', note TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS service_earnings(id INTEGER PRIMARY KEY, source TEXT NOT NULL, date TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL DEFAULT 'USD', UNIQUE(source,date));",
    ).expect("schema");
    conn
}

fn rows(conn: &Connection, sql: &str) -> Vec<Value> {
    let mut stmt = conn.prepare(sql).unwrap();
    let cols: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let mapped = stmt.query_map([], |row| {
        let mut obj = serde_json::Map::new();
        for (i, c) in cols.iter().enumerate() {
            let v: rusqlite::types::Value = row.get(i)?;
            obj.insert(c.clone(), match v {
                rusqlite::types::Value::Null => Value::Null,
                rusqlite::types::Value::Integer(n) => json!(n),
                rusqlite::types::Value::Real(f) => json!(f),
                rusqlite::types::Value::Text(t) => json!(t),
                rusqlite::types::Value::Blob(_) => Value::Null,
            });
        }
        Ok(Value::Object(obj))
    }).unwrap();
    mapped.filter_map(|r| r.ok()).collect()
}

#[tauri::command]
fn get_state(db: State<Db>) -> Value {
    let conn = db.0.lock().unwrap();
    let mut settings = serde_json::Map::new();
    for r in rows(&conn, "SELECT k,v FROM settings") {
        if let (Some(k), Some(v)) = (r["k"].as_str(), r["v"].as_str()) {
            if k != "lock_hash" && k != "lock_salt" { settings.insert(k.into(), json!(v)); }
        }
    }
    let has_lock: i64 = conn.query_row("SELECT COUNT(*) FROM settings WHERE k='lock_hash'", [], |r| r.get(0)).unwrap_or(0);
    json!({
        "version": VERSION,
        "has_lock": has_lock > 0,
        "settings": settings,
        "accounts": rows(&conn, "SELECT * FROM accounts ORDER BY id"),
        "transactions": rows(&conn, "SELECT * FROM transactions ORDER BY date DESC, id DESC"),
        "invoices": rows(&conn, "SELECT * FROM invoices ORDER BY due_date, id DESC"),
        "taxes": rows(&conn, "SELECT * FROM taxes ORDER BY deadline, id DESC"),
        "service_earnings": rows(&conn, "SELECT * FROM service_earnings ORDER BY date DESC, source"),
        "db_path": db.1.to_string_lossy(),
    })
}

fn table_cols(table: &str) -> Option<&'static [&'static str]> {
    match table {
        "accounts" => Some(&["name","type","currency","opening_minor"]),
        "transactions" => Some(&["kind","scope","category","source","amount_minor","currency","date","account_id","note","pending"]),
        "invoices" => Some(&["direction","party","number","category","issue_date","due_date","amount_minor","currency","paid_minor","status","attachment","note"]),
        "taxes" => Some(&["name","year","amount_minor","currency","deadline","paid_minor","status","attachment","note"]),
        _ => None,
    }
}

#[tauri::command]
fn add_record(db: State<Db>, table: String, data: Value) -> Result<i64, String> {
    let cols = table_cols(&table).ok_or("bad table")?;
    let present: Vec<&&str> = cols.iter().filter(|c| data.get(**c).is_some()).collect();
    if present.is_empty() { return Err("empty".into()); }
    let names: Vec<String> = present.iter().map(|c| c.to_string()).collect();
    let marks: Vec<String> = present.iter().map(|_| "?".into()).collect();
    let sql = format!("INSERT INTO {} ({}) VALUES ({})", table, names.join(","), marks.join(","));
    let conn = db.0.lock().unwrap();
    let vals: Vec<rusqlite::types::Value> = present.iter().map(|c| match &data[**c] {
        Value::Number(n) => rusqlite::types::Value::Integer(n.as_i64().unwrap_or(0)),
        Value::Bool(b) => rusqlite::types::Value::Integer(if *b {1} else {0}),
        Value::Null => rusqlite::types::Value::Null,
        v => rusqlite::types::Value::Text(v.as_str().unwrap_or("").to_string()),
    }).collect();
    conn.execute(&sql, rusqlite::params_from_iter(vals)).map_err(|e| e.to_string())?;
    Ok(conn.last_insert_rowid())
}

#[tauri::command]
fn update_record(db: State<Db>, table: String, id: i64, data: Value) -> Result<(), String> {
    let cols = table_cols(&table).ok_or("bad table")?;
    let present: Vec<&&str> = cols.iter().filter(|c| data.get(**c).is_some()).collect();
    if present.is_empty() { return Ok(()); }
    let sets: Vec<String> = present.iter().map(|c| format!("{}=?", c)).collect();
    let sql = format!("UPDATE {} SET {} WHERE id=?", table, sets.join(","));
    let conn = db.0.lock().unwrap();
    let mut vals: Vec<rusqlite::types::Value> = present.iter().map(|c| match &data[**c] {
        Value::Number(n) => rusqlite::types::Value::Integer(n.as_i64().unwrap_or(0)),
        Value::Bool(b) => rusqlite::types::Value::Integer(if *b {1} else {0}),
        Value::Null => rusqlite::types::Value::Null,
        v => rusqlite::types::Value::Text(v.as_str().unwrap_or("").to_string()),
    }).collect();
    vals.push(rusqlite::types::Value::Integer(id));
    conn.execute(&sql, rusqlite::params_from_iter(vals)).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn delete_record(db: State<Db>, table: String, id: i64) -> Result<(), String> {
    if table_cols(&table).is_none() { return Err("bad table".into()); }
    let conn = db.0.lock().unwrap();
    conn.execute(&format!("DELETE FROM {} WHERE id=?", table), params![id]).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn set_setting(db: State<Db>, k: String, v: String) -> Result<(), String> {
    if k == "lock_hash" || k == "lock_salt" { return Err("forbidden".into()); }
    let conn = db.0.lock().unwrap();
    conn.execute("INSERT INTO settings(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v", params![k, v]).map_err(|e| e.to_string())?;
    Ok(())
}

fn derive(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, 200_000, &mut key);
    key
}

#[tauri::command]
fn set_lock(db: State<Db>, password: String) -> Result<(), String> {
    let conn = db.0.lock().unwrap();
    if password.is_empty() {
        conn.execute("DELETE FROM settings WHERE k IN ('lock_hash','lock_salt')", []).map_err(|e| e.to_string())?;
        return Ok(());
    }
    let mut salt = [0u8; 16]; rand::thread_rng().fill_bytes(&mut salt);
    let hash = derive(&password, &salt);
    conn.execute("INSERT INTO settings(k,v) VALUES('lock_salt',?1) ON CONFLICT(k) DO UPDATE SET v=excluded.v", params![B64.encode(salt)]).map_err(|e| e.to_string())?;
    conn.execute("INSERT INTO settings(k,v) VALUES('lock_hash',?1) ON CONFLICT(k) DO UPDATE SET v=excluded.v", params![B64.encode(hash)]).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn verify_lock(db: State<Db>, password: String) -> bool {
    let conn = db.0.lock().unwrap();
    let salt_b64: Result<String, _> = conn.query_row("SELECT v FROM settings WHERE k='lock_salt'", [], |r| r.get(0));
    let hash_b64: Result<String, _> = conn.query_row("SELECT v FROM settings WHERE k='lock_hash'", [], |r| r.get(0));
    match (salt_b64, hash_b64) {
        (Ok(s), Ok(h)) => {
            let salt = B64.decode(s).unwrap_or_default();
            B64.encode(derive(&password, &salt)) == h
        }
        _ => true,
    }
}

#[tauri::command]
fn save_attachment(db: State<Db>, name: String, base64_data: String) -> Result<String, String> {
    let dir = db.1.parent().unwrap().join("attachments");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let safe: String = name.chars().map(|c| if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' }).collect();
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let file = format!("{}-{}", stamp, safe);
    let bytes = B64.decode(base64_data).map_err(|e| e.to_string())?;
    fs::write(dir.join(&file), bytes).map_err(|e| e.to_string())?;
    Ok(file)
}

#[tauri::command]
fn import_csv(db: State<Db>, account_id: i64, content: String) -> Result<i64, String> {
    // Expected columns: date,description,amount,currency (amount signed, decimal)
    let conn = db.0.lock().unwrap();
    let mut count = 0i64;
    for (i, line) in content.lines().enumerate() {
        if i == 0 && line.to_lowercase().contains("date") { continue; }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 3 { continue; }
        let date = parts[0].trim(); let desc = parts[1].trim();
        let amount: f64 = parts[2].trim().replace(' ', "").parse().unwrap_or(0.0);
        if amount == 0.0 || date.is_empty() { continue; }
        let currency = if parts.len() > 3 { parts[3].trim().to_uppercase() } else { "TND".into() };
        let factor = if currency == "TND" { 1000.0 } else { 100.0 };
        let minor = (amount.abs() * factor).round() as i64;
        let kind = if amount >= 0.0 { "income" } else { "expense" };
        conn.execute("INSERT INTO transactions(kind,scope,category,source,amount_minor,currency,date,account_id,note) VALUES(?1,'pro','import',?2,?3,?4,?5,?6,'CSV')",
            params![kind, desc, minor, currency, date, account_id]).map_err(|e| e.to_string())?;
        count += 1;
    }
    Ok(count)
}

#[tauri::command]
fn export_report(app: tauri::AppHandle, content: String) -> Result<String, String> {
    let dir = app.path().document_dir().map_err(|e| e.to_string())?;
    let path = dir.join("ZenoCompta-report.csv");
    fs::write(&path, content).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().to_string())
}

#[tauri::command]
async fn sync_now(db: State<'_, Db>) -> Result<Value, String> {
    let url = {
        let conn = db.0.lock().unwrap();
        conn.query_row("SELECT v FROM settings WHERE k='sync_url'", [], |r| r.get::<_, String>(0)).unwrap_or_else(|_| DEFAULT_SYNC.into())
    };
    let client = reqwest::Client::builder().user_agent("ZenoCompta").build().map_err(|e| e.to_string())?;
    let data: Value = client.get(&url).send().await.map_err(|e| e.to_string())?
        .error_for_status().map_err(|e| e.to_string())?
        .json().await.map_err(|e| e.to_string())?;
    let mut items: Vec<(String, String, i64)> = Vec::new();
    if let Some(days) = data["days"].as_array() {
        for d in days {
            let date = d["date"].as_str().unwrap_or("").to_string();
            if date.is_empty() { continue; }
            if let Some(m) = d["monetag"].as_object() {
                for (k, v) in m { items.push((format!("Monetag {}", k), date.clone(), (v.as_f64().unwrap_or(0.0) * 100.0).round() as i64)); }
            }
            if let Some(net) = d["whop"]["net"].as_f64() {
                items.push(("Whop".into(), date.clone(), (net * 100.0).round() as i64));
            }
        }
    }
    if let Some(arr) = data["earnings"].as_array() {
        for e in arr {
            items.push((e["source"].as_str().unwrap_or("service").into(), e["date"].as_str().unwrap_or("").into(),
                (e["amount"].as_f64().unwrap_or(0.0) * 100.0).round() as i64));
        }
    }
    let n = items.len();
    {
        let conn = db.0.lock().unwrap();
        for (source, date, minor) in items {
            if date.is_empty() { continue; }
            conn.execute("INSERT INTO service_earnings(source,date,amount_minor,currency) VALUES(?1,?2,?3,'USD') ON CONFLICT(source,date) DO UPDATE SET amount_minor=excluded.amount_minor",
                params![source, date, minor]).map_err(|e| e.to_string())?;
        }
        let now = data["updated"].as_str().unwrap_or("").to_string();
        conn.execute("INSERT INTO settings(k,v) VALUES('last_sync',?1) ON CONFLICT(k) DO UPDATE SET v=excluded.v", params![now]).map_err(|e| e.to_string())?;
    }
    Ok(json!({"synced": n, "updated": data["updated"]}))
}

fn parse_ver(v: &str) -> Vec<u64> { v.trim_start_matches('v').split('.').map(|p| p.parse().unwrap_or(0)).collect() }

#[tauri::command]
async fn check_update() -> Result<Value, String> {
    let client = reqwest::Client::builder().user_agent("ZenoCompta").build().map_err(|e| e.to_string())?;
    let rel: Value = client.get(format!("https://api.github.com/repos/{}/releases/latest", REPO))
        .send().await.map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?
        .json().await.map_err(|e| e.to_string())?;
    let tag = rel["tag_name"].as_str().unwrap_or("").to_string();
    let mut installer = String::new(); let mut sha_url = String::new();
    if let Some(assets) = rel["assets"].as_array() {
        for a in assets {
            let name = a["name"].as_str().unwrap_or("");
            let url = a["browser_download_url"].as_str().unwrap_or("").to_string();
            if name.ends_with(".exe") && !name.ends_with(".sha256") { installer = url.clone(); }
            if name.ends_with(".sha256") { sha_url = url; }
        }
    }
    Ok(json!({"current": VERSION, "latest": tag, "available": parse_ver(&tag) > parse_ver(VERSION) && !installer.is_empty(),
              "installer_url": installer, "sha_url": sha_url}))
}

#[tauri::command]
async fn apply_update(app: tauri::AppHandle, installer_url: String, sha_url: String) -> Result<(), String> {
    let client = reqwest::Client::builder().user_agent("ZenoCompta").build().map_err(|e| e.to_string())?;
    let bytes = client.get(&installer_url).send().await.map_err(|e| e.to_string())?
        .error_for_status().map_err(|e| e.to_string())?.bytes().await.map_err(|e| e.to_string())?;
    if !sha_url.is_empty() {
        let expected = client.get(&sha_url).send().await.map_err(|e| e.to_string())?
            .error_for_status().map_err(|e| e.to_string())?.text().await.map_err(|e| e.to_string())?;
        let expected = expected.split_whitespace().next().unwrap_or("").to_lowercase();
        let actual = format!("{:x}", Sha256::digest(&bytes));
        if expected != actual { return Err("checksum mismatch".into()); }
    }
    let tmp = std::env::temp_dir().join("ZenoCompta-setup.exe");
    fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    // NSIS silent install over existing install; local DB in AppData is untouched.
    std::process::Command::new(&tmp).arg("/S").spawn().map_err(|e| e.to_string())?;
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn backup_create(db: State<Db>, password: String, path: String) -> Result<(), String> {
    if password.len() < 6 { return Err("password too short".into()); }
    {
        let conn = db.0.lock().unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").map_err(|e| e.to_string())?;
    }
    let mut zip_buf: Vec<u8> = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_buf));
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("compta.db", opts).map_err(|e| e.to_string())?;
        zw.write_all(&fs::read(&db.1).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let att = db.1.parent().unwrap().join("attachments");
        if att.exists() {
            for entry in fs::read_dir(&att).map_err(|e| e.to_string())? {
                let entry = entry.map_err(|e| e.to_string())?;
                zw.start_file(format!("attachments/{}", entry.file_name().to_string_lossy()), opts).map_err(|e| e.to_string())?;
                zw.write_all(&fs::read(entry.path()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            }
        }
        zw.finish().map_err(|e| e.to_string())?;
    }
    let mut salt = [0u8; 16]; rand::thread_rng().fill_bytes(&mut salt);
    let mut nonce_bytes = [0u8; 12]; rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let key = derive(&password, &salt);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let ct = cipher.encrypt(Nonce::from_slice(&nonce_bytes), zip_buf.as_slice()).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    out.extend_from_slice(b"ZCBK1"); out.extend_from_slice(&salt); out.extend_from_slice(&nonce_bytes); out.extend_from_slice(&ct);
    fs::write(&path, out).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn backup_restore(db: State<Db>, password: String, path: String) -> Result<(), String> {
    let data = fs::read(&path).map_err(|e| e.to_string())?;
    if data.len() < 33 || &data[0..5] != b"ZCBK1" { return Err("bad backup file".into()); }
    let salt = &data[5..21]; let nonce = &data[21..33];
    let key = derive(&password, salt);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let plain = cipher.decrypt(Nonce::from_slice(nonce), &data[33..]).map_err(|_| "wrong password or corrupted backup".to_string())?;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(plain)).map_err(|e| e.to_string())?;
    let dir = db.1.parent().unwrap().to_path_buf();
    // close current connection by replacing it after writing files
    for i in 0..archive.len() {
        let mut f = archive.by_index(i).map_err(|e| e.to_string())?;
        let name = f.name().to_string();
        if name.contains("..") { continue; }
        let dest = dir.join(&name);
        if let Some(parent) = dest.parent() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        let mut buf = Vec::new(); f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        fs::write(&dest, buf).map_err(|e| e.to_string())?;
    }
    let mut guard = db.0.lock().unwrap();
    *guard = init_db(&db.1);
    Ok(())
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let dir = app.path().app_data_dir().expect("app data dir");
            fs::create_dir_all(dir.join("attachments")).ok();
            let db_path = dir.join("compta.db");
            let conn = init_db(&db_path);
            app.manage(Db(Mutex::new(conn), db_path));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_state, add_record, update_record, delete_record, set_setting,
            set_lock, verify_lock, save_attachment, import_csv, export_report,
            sync_now, check_update, apply_update, backup_create, backup_restore
        ])
        .run(tauri::generate_context!())
        .expect("error while running Zeno Compta");
}
