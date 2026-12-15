use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    digest, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::{num::NonZeroU32, path::Path};
use subtle::ConstantTimeEq;

#[derive(Serialize, Deserialize)]
struct Record {
    version: u32,
    username: String,
    algorithm: String,
    iterations: u32,
    salt: String,
    hash: String,
}

const ITERATIONS: NonZeroU32 = NonZeroU32::new(100_000).unwrap();

pub fn is_initialized(path: &Path) -> Result<bool> {
    if !path.try_exists()? {
        return Ok(false);
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let has_table: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='admin')",
        [],
        |row| row.get(0),
    )?;
    if !has_table {
        return Ok(false);
    }
    Ok(
        conn.query_row("SELECT EXISTS(SELECT 1 FROM admin WHERE id=1)", [], |row| {
            row.get(0)
        })?,
    )
}

pub fn initialize(path: &Path, username: &str, password: &str) -> Result<()> {
    let record = build_record(username, password)?;
    store_record(path, &record, false)
}

pub fn reset(path: &Path, username: &str, password: &str) -> Result<()> {
    let record = build_record(username, password)?;
    store_record(path, &record, true)
}

fn build_record(username: &str, password: &str) -> Result<Record> {
    ensure!(
        (3..=64).contains(&username.len())
            && username
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        "invalid username"
    );
    ensure!(
        (8..=128).contains(&password.chars().count()),
        "password must contain 8 to 128 characters"
    );
    let mut salt = [0; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("cannot generate salt"))?;
    let mut hash = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        ITERATIONS,
        &salt,
        password.as_bytes(),
        &mut hash,
    );
    Ok(Record {
        version: 1,
        username: username.into(),
        algorithm: "pbkdf2-hmac-sha256".into(),
        iterations: ITERATIONS.get(),
        salt: URL_SAFE_NO_PAD.encode(salt),
        hash: URL_SAFE_NO_PAD.encode(hash),
    })
}

pub fn import_admin(source: &Path, destination: &Path) -> Result<()> {
    let record = read_record(source)?;
    validate_record(&record)?;
    store_record(destination, &record, false)
}

fn store_record(path: &Path, record: &Record, replace: bool) -> Result<()> {
    let mut conn = Connection::open(path)?;
    let tx = conn.transaction()?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS admin (id INTEGER PRIMARY KEY CHECK (id=1), record TEXT NOT NULL CHECK (length(record)<=4096))")?;
    let sql = if replace {
        "INSERT OR REPLACE INTO admin(id, record) VALUES(1, ?1)"
    } else {
        "INSERT INTO admin(id, record) VALUES(1, ?1)"
    };
    tx.execute(sql, [serde_json::to_string(&record)?])?;
    tx.commit()?;
    Ok(())
}

pub fn verify(path: &Path, username: &str, password: &str) -> Result<bool> {
    let r = read_record(path)?;
    let (salt, hash) = validate_record(&r)?;
    let expected = digest::digest(&digest::SHA256, r.username.as_bytes());
    let submitted = digest::digest(&digest::SHA256, username.as_bytes());
    let name_ok = bool::from(expected.as_ref().ct_eq(submitted.as_ref()));
    let pass_ok = pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(r.iterations).unwrap(),
        &salt,
        password.as_bytes(),
        &hash,
    )
    .is_ok();
    Ok(name_ok & pass_ok)
}

fn read_record(path: &Path) -> Result<Record> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let raw: String = conn.query_row(
        "SELECT CAST(record AS TEXT) FROM admin WHERE id=1",
        [],
        |row| row.get(0),
    )?;
    Ok(serde_json::from_str(&raw)?)
}

fn validate_record(record: &Record) -> Result<([u8; 16], [u8; 32])> {
    ensure!(
        record.version == 1
            && record.algorithm == "pbkdf2-hmac-sha256"
            && (100_000..=1_000_000).contains(&record.iterations),
        "unsupported credential record"
    );
    let salt = URL_SAFE_NO_PAD.decode(&record.salt)?;
    let hash = URL_SAFE_NO_PAD.decode(&record.hash)?;
    ensure!(
        salt.len() == 16 && hash.len() == 32,
        "invalid credential record"
    );
    Ok((salt.try_into().unwrap(), hash.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_is_once_and_reset_overwrites() {
        let dir = std::env::temp_dir().join(format!("flit_auth_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("flit.db");
        assert!(!is_initialized(&db).unwrap());

        initialize(&db, "admin", "password123").unwrap();
        assert!(is_initialized(&db).unwrap());
        assert!(verify(&db, "admin", "password123").unwrap());
        assert!(initialize(&db, "admin", "otherpass1").is_err());

        reset(&db, "newadmin", "newpass456").unwrap();
        assert!(!verify(&db, "admin", "password123").unwrap());
        assert!(verify(&db, "newadmin", "newpass456").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
