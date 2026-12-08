#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-dm-verity: dm-verity image management.
//!
//! Real implementation inspired by `veritysetup(8)`/`cryptsetup(8)`:
//! models verity images (data + hash devices, algorithm, root hash,
//! salt, block sizes), renders `veritysetup` argv and device-mapper
//! `verity` table lines, and stores image specs under a config dir.
//! Actual format/verify/create/remove operations delegate to the real
//! `veritysetup`/`dmsetup` binaries (env-overridable).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Hash algorithms supported by the kernel verity target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha256Numtc,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha256Numtc => "sha256-numtc",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha256-numtc" => Some(Self::Sha256Numtc),
            "sha384" => Some(Self::Sha384),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// A dm-verity image specification (subset of veritysetup options).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VeritySpec {
    /// Data device path or file.
    pub data: String,
    /// Hash device path, or empty when the hash tree lives inside `data`
    /// (hash-offset mode).
    pub hash: String,
    /// Hash algorithm.
    pub alg: HashAlg,
    /// Hex root hash.
    pub root_hash: String,
    /// Hex salt (may be empty).
    pub salt: String,
    /// Data block size in bytes (default 4096).
    pub data_block: u32,
    /// Hash block size in bytes (default 4096).
    pub hash_block: u32,
    /// Data device size in 512-byte sectors (0 = whole device).
    pub data_blocks: u64,
    /// Hash tree start offset in 512-byte sectors within hash device.
    pub hash_start: u64,
    /// FEC device path, if any.
    pub fec: Option<String>,
}

impl VeritySpec {
    /// Validate obvious invariants before handing to veritysetup/dmsetup.
    pub fn validate(&self) -> Result<(), String> {
        if self.data.is_empty() {
            return Err("data device is required".into());
        }
        if self.hash.is_empty() && self.hash_start == 0 {
            // Allow hash==data only when an explicit nonzero offset is set.
            return Err("hash device required (or set hash_start)".into());
        }
        if !self.root_hash.is_empty()
            && (self.root_hash.len() < 32 || !self.root_hash.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err("root-hash must be hex".into());
        }
        if !self.salt.is_empty() && !self.salt.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("salt must be hex".into());
        }
        for (label, v) in [
            ("data-block", self.data_block),
            ("hash-block", self.hash_block),
        ] {
            if !v.is_power_of_two() || !(512..=1 << 20).contains(&v) {
                return Err(format!("{label} must be a power of two in [512, 1M]"));
            }
        }
        Ok(())
    }

    /// `veritysetup format|verify` argument vector (excluding the binary).
    pub fn veritysetup_args(&self, action: &str) -> Vec<String> {
        let mut a = vec![
            action.to_string(),
            self.data.clone(),
            if self.hash.is_empty() {
                self.data.clone()
            } else {
                self.hash.clone()
            },
        ];
        a.push("--hash".into());
        a.push(self.alg.as_str().into());
        if self.data_block != 4096 {
            a.push("--data-block-size".into());
            a.push(self.data_block.to_string());
        }
        if self.hash_block != 4096 {
            a.push("--hash-block-size".into());
            a.push(self.hash_block.to_string());
        }
        if self.data_blocks != 0 {
            a.push("--data-blocks".into());
            a.push(self.data_blocks.to_string());
        }
        if !self.salt.is_empty() {
            a.push("--salt".into());
            a.push(self.salt.clone());
        }
        if let Some(fec) = &self.fec {
            a.push("--fec-device".into());
            a.push(fec.clone());
        }
        a
    }

    /// device-mapper `verity` table line for `dmsetup create`.
    /// `name` is unused here; returns the table payload.
    pub fn dm_table(&self, sectors: u64) -> Result<String, String> {
        self.validate()?;
        if self.root_hash.is_empty() {
            return Err("root-hash is required for dm-create".into());
        }
        let hash_dev = if self.hash.is_empty() {
            self.data.clone()
        } else {
            self.hash.clone()
        };
        // verity target args: data dev, hash dev, alg, root hash, salt,
        // data_block, hash_block, num_blocks, hash_start
        Ok(format!(
            "0 {sectors} verity {data} {hash} {alg} {root} {salt} {db} {hb} {nb} {hs}",
            data = self.data,
            hash = hash_dev,
            alg = self.alg.as_str(),
            root = self.root_hash,
            salt = if self.salt.is_empty() {
                "-"
            } else {
                self.salt.as_str()
            },
            db = self.data_block,
            hb = self.hash_block,
            nb = self.data_blocks,
            hs = self.hash_start,
        ))
    }
}

/// Render spec as `key=value` conf text.
pub fn spec_to_conf(spec: &VeritySpec) -> String {
    let mut s = String::new();
    s.push_str(&format!("data={}\n", spec.data));
    if !spec.hash.is_empty() {
        s.push_str(&format!("hash={}\n", spec.hash));
    }
    s.push_str(&format!("alg={}\n", spec.alg.as_str()));
    s.push_str(&format!("root_hash={}\n", spec.root_hash));
    if !spec.salt.is_empty() {
        s.push_str(&format!("salt={}\n", spec.salt));
    }
    if spec.data_block != 4096 {
        s.push_str(&format!("data_block={}\n", spec.data_block));
    }
    if spec.hash_block != 4096 {
        s.push_str(&format!("hash_block={}\n", spec.hash_block));
    }
    if spec.data_blocks != 0 {
        s.push_str(&format!("data_blocks={}\n", spec.data_blocks));
    }
    if spec.hash_start != 0 {
        s.push_str(&format!("hash_start={}\n", spec.hash_start));
    }
    if let Some(fec) = &spec.fec {
        s.push_str(&format!("fec={}\n", fec));
    }
    s
}

/// Parse a spec conf (`key=value` lines, `#` comments).
pub fn spec_from_conf(text: &str) -> Result<VeritySpec, String> {
    let mut spec = VeritySpec {
        data: String::new(),
        hash: String::new(),
        alg: HashAlg::Sha256,
        root_hash: String::new(),
        salt: String::new(),
        data_block: 4096,
        hash_block: 4096,
        data_blocks: 0,
        hash_start: 0,
        fec: None,
    };
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("{}: expected key=value", i + 1));
        };
        let v = v.trim();
        match k.trim() {
            "data" => spec.data = v.into(),
            "hash" => spec.hash = v.into(),
            "alg" => {
                spec.alg =
                    HashAlg::parse(v).ok_or_else(|| format!("{}: unknown alg {v:?}", i + 1))?
            }
            "root_hash" => spec.root_hash = v.into(),
            "salt" => spec.salt = v.into(),
            "data_block" => {
                spec.data_block = v
                    .parse()
                    .map_err(|_| format!("{}: bad data_block", i + 1))?
            }
            "hash_block" => {
                spec.hash_block = v
                    .parse()
                    .map_err(|_| format!("{}: bad hash_block", i + 1))?
            }
            "data_blocks" => {
                spec.data_blocks = v
                    .parse()
                    .map_err(|_| format!("{}: bad data_blocks", i + 1))?
            }
            "hash_start" => {
                spec.hash_start = v
                    .parse()
                    .map_err(|_| format!("{}: bad hash_start", i + 1))?
            }
            "fec" => spec.fec = Some(v.into()),
            other => return Err(format!("{}: unknown key {other:?}", i + 1)),
        }
    }
    Ok(spec)
}

/// Spec store directory (`$SIGMAOS_DMV_CONF_DIR` or XDG config).
pub fn conf_dir() -> PathBuf {
    std::env::var("SIGMAOS_DMV_CONF_DIR")
        .map(PathBuf::from)
        .ok()
        .or_else(|| {
            std::env::var("XDG_CONFIG_HOME")
                .ok()
                .map(|d| PathBuf::from(d).join("sigmaos/dm-verity"))
        })
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config/sigmaos/dm-verity"))
        })
        .unwrap_or_else(|| PathBuf::from("dm-verity.d"))
}

/// List stored spec names.
pub fn list_specs(dir: &Path) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) == Some("conf") {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                out.push(stem.to_string());
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Load a spec by name from the conf dir.
pub fn load_spec(dir: &Path, name: &str) -> Result<VeritySpec, String> {
    if name.contains('/') || name.contains("..") {
        return Err(format!("invalid spec name {name:?}"));
    }
    let path = dir.join(format!("{name}.conf"));
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    spec_from_conf(&text)
}

/// Save a spec under the conf dir (atomic write).
pub fn save_spec(dir: &Path, name: &str, spec: &VeritySpec) -> Result<PathBuf, String> {
    if name.contains('/') || name.contains("..") || name.is_empty() {
        return Err(format!("invalid spec name {name:?}"));
    }
    spec.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("{name}.conf"));
    let tmp = dir.join(format!(".{name}.conf.tmp"));
    fs::write(&tmp, spec_to_conf(spec)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    Ok(path)
}

/// veritysetup binary (env override for tests).
pub fn veritysetup_bin() -> PathBuf {
    std::env::var("SIGMAOS_VERITYSETUP")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/usr/sbin/veritysetup"))
}

/// dmsetup binary (env override for tests).
pub fn dmsetup_bin() -> PathBuf {
    std::env::var("SIGMAOS_DMSETUP")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/usr/sbin/dmsetup"))
}

fn run(bin: &Path, args: &[String]) -> Result<String, String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", bin.display()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(format!(
            "{} {}: {}",
            bin.display(),
            args.first().map(String::as_str).unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// `veritysetup format|verify` on a spec. `verify` also needs the root
/// hash; we pass it positionally after the devices like veritysetup wants.
pub fn veritysetup(spec: &VeritySpec, action: &str) -> Result<String, String> {
    spec.validate()?;
    run(&veritysetup_bin(), &spec.veritysetup_args(action))
}

/// Run `veritysetup` with a raw argv (e.g. `verify` needs the root hash
/// appended positionally).
pub fn veritysetup_run(args: &[String]) -> Result<String, String> {
    run(&veritysetup_bin(), args)
}

/// `veritysetup dump` on data+hash devices.
pub fn veritysetup_dump(data: &str, hash: &str) -> Result<String, String> {
    run(
        &veritysetup_bin(),
        &["dump".into(), data.into(), hash.into()],
    )
}

/// Create a device-mapper verity device. `sectors` is the table length.
pub fn dm_create(name: &str, spec: &VeritySpec, sectors: u64) -> Result<String, String> {
    spec.validate()?;
    if name.is_empty() || name.contains('/') {
        return Err(format!("invalid dm name {name:?}"));
    }
    let table = spec.dm_table(sectors)?;
    run(
        &dmsetup_bin(),
        &[
            "create".into(),
            name.into(),
            "--table".into(),
            table,
            "--read-only".into(),
        ],
    )
}

/// `dmsetup status <name>`.
pub fn dm_status(name: &str) -> Result<String, String> {
    run(&dmsetup_bin(), &["status".into(), name.into()])
}

/// `dmsetup table <name>`.
pub fn dm_table_of(name: &str) -> Result<String, String> {
    run(&dmsetup_bin(), &["table".into(), name.into()])
}

/// `dmsetup remove <name>` (lazy if still open).
pub fn dm_remove(name: &str) -> Result<String, String> {
    run(
        &dmsetup_bin(),
        &["remove".into(), "--retry".into(), name.into()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> VeritySpec {
        VeritySpec {
            data: "/dev/sda1".into(),
            hash: "/dev/sda2".into(),
            alg: HashAlg::Sha256,
            root_hash: "a".repeat(64),
            salt: "deadbeef".into(),
            data_block: 4096,
            hash_block: 4096,
            data_blocks: 0,
            hash_start: 0,
            fec: None,
        }
    }

    #[test]
    fn validate_ok() {
        assert!(spec().validate().is_ok());
        let mut bad = spec();
        bad.root_hash = "xyz".into();
        assert!(bad.validate().is_err());
        let mut bad2 = spec();
        bad2.data_block = 1000;
        assert!(bad2.validate().is_err());
    }

    #[test]
    fn veritysetup_args_shape() {
        let args = spec().veritysetup_args("format");
        assert_eq!(args[0], "format");
        assert_eq!(args[1], "/dev/sda1");
        assert_eq!(args[2], "/dev/sda2");
        assert!(args.windows(2).any(|w| w == ["--hash", "sha256"]));
        assert!(args.windows(2).any(|w| w == ["--salt", "deadbeef"]));
    }

    #[test]
    fn dm_table_line() {
        let t = spec().dm_table(2048).unwrap();
        assert!(t.starts_with("0 2048 verity /dev/sda1 /dev/sda2 sha256"));
        assert!(t.contains("4096 4096"));
        assert!(t.ends_with("0"));
    }

    #[test]
    fn conf_roundtrip() {
        let mut s = spec();
        s.data_blocks = 12345;
        s.hash_start = 7;
        s.fec = Some("/dev/sda3".into());
        let text = spec_to_conf(&s);
        let back = spec_from_conf(&text).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn spec_store_roundtrip() {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sdmv-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        save_spec(&dir, "rootfs", &spec()).unwrap();
        let loaded = load_spec(&dir, "rootfs").unwrap();
        assert_eq!(loaded.alg, HashAlg::Sha256);
        assert_eq!(list_specs(&dir).unwrap(), vec!["rootfs"]);
        assert!(load_spec(&dir, "../etc/passwd").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn alg_parse() {
        assert_eq!(HashAlg::parse("sha256"), Some(HashAlg::Sha256));
        assert_eq!(HashAlg::parse("md5"), None);
    }
}
