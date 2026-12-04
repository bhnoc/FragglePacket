//! Evidence bundle creation and SHA-256 manifest generation.
//!
//! Creates an immutable, tamper-evident bundle directory containing diagnostic
//! results (JSON, PCAP captures, etc.) along with a `manifest.json` documenting
//! cryptographic SHA-256 hashes, file sizes, and timestamps.
//!
//! Notice: A hash manifest without a cryptographic signature proves integrity
//! only against accidental change or corruption, not against a malicious editor
//! who rewrites both the files and the manifest. Optional detached signing
//! is supported via external Ed25519 signing tools (`minisign` or `ssh-keygen`).

use chrono::Utc;
use hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const TOOL_NAME: &str = "fraggle-packet";
pub const TOOL_VERSION: &str = "0.2.0";
pub const INTEGRITY_NOTICE: &str = "A hash manifest without a cryptographic signature proves integrity only against accidental change or corruption, not against a malicious editor who rewrites the manifest.";

/// Single file entry in the bundle manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BundleFileEntry {
    /// File name within the bundle
    pub name: String,
    /// Cryptographic SHA-256 digest in hex lowercase
    pub sha256: String,
    /// Exact file size in bytes
    pub size_bytes: u64,
    /// Last modification timestamp in RFC3339
    pub modified: String,
}

/// Manifest documenting all bundle contents and integrity status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BundleManifest {
    pub tool: String,
    pub version: String,
    pub created_at: String,
    pub signature_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_backend: Option<String>,
    pub integrity_notice: String,
    pub files: Vec<BundleFileEntry>,
}

/// Report emitted after creating an evidence bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceBundleReport {
    pub command: String,
    pub verdict: String,
    pub bundle_dir: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub signature_status: String,
    pub manifest_sha256: String,
    pub integrity_notice: String,
    pub files: Vec<BundleFileEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_note: Option<String>,
}

/// Compute SHA-256 digest of raw byte slice.
pub fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Compute SHA-256 digest of a file on disk.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let bytes = fs::read(path)?;
    Ok(sha256_digest(&bytes))
}

use crate::network_tests::evidence_verify::{run_with_timeout, verify_external_signature};

/// Create an evidence bundle directory containing copies of named files and manifest.json.
pub fn create_evidence_bundle(
    file_paths: &[PathBuf],
    out_dir: &Path,
    key_path: Option<&Path>,
    detached_sig_path: Option<&Path>,
) -> Result<EvidenceBundleReport, String> {
    create_evidence_bundle_full(file_paths, out_dir, key_path, detached_sig_path, None)
}

/// Create an evidence bundle with optional public key verification of supplied detached signature.
pub fn create_evidence_bundle_full(
    file_paths: &[PathBuf],
    out_dir: &Path,
    key_path: Option<&Path>,
    detached_sig_path: Option<&Path>,
    pubkey_path: Option<&Path>,
) -> Result<EvidenceBundleReport, String> {
    if file_paths.is_empty() {
        return Err("No evidence files supplied to bundle".to_string());
    }

    fs::create_dir_all(out_dir).map_err(|e| format!("Failed to create bundle dir: {}", e))?;

    let mut bundle_entries = Vec::new();
    let mut total_bytes = 0u64;

    for src_path in file_paths {
        if !src_path.exists() {
            return Err(format!("Source file does not exist: {:?}", src_path));
        }

        let file_name = src_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("Invalid file name: {:?}", src_path))?;

        let dest_path = out_dir.join(file_name);
        fs::copy(src_path, &dest_path)
            .map_err(|e| format!("Failed to copy {:?} into bundle: {}", src_path, e))?;

        let bytes = fs::read(&dest_path)
            .map_err(|e| format!("Failed to read copied file {:?}: {}", dest_path, e))?;

        let size_bytes = bytes.len() as u64;
        total_bytes += size_bytes;

        let digest = sha256_digest(&bytes);

        let modified = fs::metadata(&dest_path)
            .and_then(|m| m.modified())
            .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339())
            .unwrap_or_else(|_| Utc::now().to_rfc3339());

        bundle_entries.push(BundleFileEntry {
            name: file_name.to_string(),
            sha256: digest,
            size_bytes,
            modified,
        });
    }

    let mut signature_status = "unsigned".to_string();
    let mut signature_note = None;

    let mut manifest = BundleManifest {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        created_at: Utc::now().to_rfc3339(),
        signature_status: signature_status.clone(),
        signer_backend: None,
        integrity_notice: INTEGRITY_NOTICE.to_string(),
        files: bundle_entries.clone(),
    };

    let manifest_path = out_dir.join("manifest.json");
    let write_manifest = |m: &BundleManifest| -> Result<(), String> {
        let manifest_bytes = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
        fs::write(&manifest_path, &manifest_bytes).map_err(|e| e.to_string())
    };

    if let Some(sig_path) = detached_sig_path {
        let is_minisig = sig_path.extension().map_or(false, |ext| ext == "minisig");
        let dest_sig = if is_minisig {
            out_dir.join("manifest.json.minisig")
        } else {
            out_dir.join("manifest.json.sig")
        };
        fs::copy(sig_path, &dest_sig).map_err(|e| format!("Failed to copy detached signature: {}", e))?;

        let mut verified = false;
        if let Some(pk) = pubkey_path {
            manifest.signature_status = "signed-by-detached-file".to_string();
            manifest.signer_backend = Some("external-detached".to_string());
            write_manifest(&manifest)?;

            let minisig_file = out_dir.join("manifest.json.minisig");
            let sig_file = out_dir.join("manifest.json.sig");
            if let Ok(true) = verify_external_signature(&manifest_path, pk, &minisig_file, &sig_file) {
                verified = true;
                signature_status = "signed".to_string();
                signature_note = Some("Supplied detached signature verified against manifest bytes".to_string());
            }
        }

        if !verified {
            signature_status = "unverified-signature".to_string();
            manifest.signature_status = "unverified-signature".to_string();
            manifest.signer_backend = Some("external-detached".to_string());
            write_manifest(&manifest)?;
            signature_note = Some("Attached external detached signature (unverified)".to_string());
        }
    } else if let Some(kpath) = key_path {
        // Rewrite manifest status BEFORE signing so the signature covers final bytes.
        // Initially set status to "signed" and backend "minisign", or update based on backend.
        let mut signed = false;
        let mut backend_used = "minisign";

        manifest.signature_status = if pubkey_path.is_some() {
            "signed".to_string()
        } else {
            "unverified-signature".to_string()
        };
        manifest.signer_backend = Some("minisign".to_string());
        write_manifest(&manifest)?;

        let minisig_out = out_dir.join("manifest.json.minisig");
        let child = Command::new("minisign")
            .arg("-S")
            .arg("-s").arg(kpath)
            .arg("-m").arg(&manifest_path)
            .arg("-x").arg(&minisig_out)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn();

        let mut stderr_str = String::new();
        if let Ok(mut c) = child {
            let mut stderr = c.stderr.take();
            if let Ok(true) = run_with_timeout(c, 5) {
                if minisig_out.exists() {
                    signed = true;
                }
            }
            if !signed {
                if let Some(mut err) = stderr {
                    use std::io::Read;
                    let _ = err.read_to_string(&mut stderr_str);
                }
            }
        }

        if !signed {
            backend_used = "ssh-keygen";
            manifest.signer_backend = Some("ssh-keygen".to_string());
            write_manifest(&manifest)?;

            let sig_out = out_dir.join("manifest.json.sig");
            let child2 = Command::new("ssh-keygen")
                .arg("-Y").arg("sign")
                .arg("-f").arg(kpath)
                .arg("-n").arg("fraggle-evidence")
                .arg(&manifest_path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn();

            if let Ok(mut c) = child2 {
                let mut stderr = c.stderr.take();
                if let Ok(true) = run_with_timeout(c, 5) {
                    if sig_out.exists() {
                        signed = true;
                    }
                }
                if !signed {
                    if let Some(mut err) = stderr {
                        use std::io::Read;
                        let _ = err.read_to_string(&mut stderr_str);
                    }
                }
            }
        }

        if signed {
            // After signing succeeds, if pubkey was supplied, verify the written manifest bytes.
            // Only report "signed" if verification succeeds!
            // If no pubkey was supplied, status is "unverified-signature" (signature present, not checked).
            if let Some(pk) = pubkey_path {
                let minisig_file = out_dir.join("manifest.json.minisig");
                let sig_file = out_dir.join("manifest.json.sig");
                let ver_ok = verify_external_signature(&manifest_path, pk, &minisig_file, &sig_file);
                if let Ok(true) = ver_ok {
                    signature_status = "signed".to_string();
                    signature_note = Some(format!("Manifest signed with external {} key and verified", backend_used));
                } else {
                    manifest.signature_status = "unverified-signature".to_string();
                    let _ = write_manifest(&manifest);
                    return Err(format!("External signing succeeded with {}, but verification failed", backend_used));
                }
            } else {
                signature_status = "unverified-signature".to_string();
                // We already set "unverified-signature" in manifest! So no write_manifest.
                signature_note = Some(format!("Manifest signed with external {} key (unverified, no --pubkey supplied)", backend_used));
            }
        } else {
            manifest.signature_status = "unsigned".to_string();
            manifest.signer_backend = None;
            let _ = write_manifest(&manifest);
            if stderr_str.contains("passphrase") || stderr_str.contains("password") {
                return Err(format!("External signing failed: key requires a passphrase, which is not supported. Stderr: {}", stderr_str.trim()));
            } else if !stderr_str.is_empty() {
                return Err(format!("External signing failed or timed out. Stderr: {}", stderr_str.trim()));
            } else {
                return Err("External signing failed or timed out".to_string());
            }
        }
    } else {
        manifest.signature_status = "unsigned".to_string();
        manifest.signer_backend = None;
        write_manifest(&manifest)?;
    }

    let manifest_sha256 = sha256_digest(&fs::read(&manifest_path).unwrap_or_default());

    Ok(EvidenceBundleReport {
        command: "evidence-bundle".to_string(),
        verdict: "Pass".to_string(),
        bundle_dir: out_dir.to_string_lossy().to_string(),
        file_count: bundle_entries.len(),
        total_bytes,
        signature_status,
        manifest_sha256,
        integrity_notice: INTEGRITY_NOTICE.to_string(),
        files: bundle_entries,
        signature_note,
    })
}

pub static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fips_180_4_sha256_vectors() {
        // FIPS 180-4 standard test vectors
        assert_eq!(
            sha256_digest(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn test_bundle_creation_unsigned() {
        let dir = std::env::temp_dir().join(format!("fp-bundle-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let file1 = dir.join("result1.json");
        let file2 = dir.join("result2.json");

        fs::write(&file1, r#"{"command": "test1", "verdict": "Pass"}"#).unwrap();
        fs::write(&file2, r#"{"command": "test2", "verdict": "Finding"}"#).unwrap();

        let bundle_dir = dir.join("bundle");
        let report = create_evidence_bundle(&[file1, file2], &bundle_dir, None, None).unwrap();

        assert_eq!(report.file_count, 2);
        assert_eq!(report.signature_status, "unsigned");
        assert!(bundle_dir.join("manifest.json").exists());
        assert!(bundle_dir.join("result1.json").exists());
        assert!(bundle_dir.join("result2.json").exists());

        // Check manifest content
        let manifest_content = fs::read_to_string(bundle_dir.join("manifest.json")).unwrap();
        let manifest: BundleManifest = serde_json::from_str(&manifest_content).unwrap();
        assert_eq!(manifest.files.len(), 2);
        assert_eq!(manifest.signature_status, "unsigned");
        assert_eq!(manifest.integrity_notice, INTEGRITY_NOTICE);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bundle_creation_detached_sig() {
        let dir = std::env::temp_dir().join(format!("fp-bundle-test-sig-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let file1 = dir.join("result1.json");
        fs::write(&file1, r#"{"command": "test1", "verdict": "Pass"}"#).unwrap();

        let sig_file = dir.join("dummy.sig");
        fs::write(&sig_file, b"dummy signature bytes").unwrap();

        let bundle_dir = dir.join("bundle");
        let report = create_evidence_bundle(&[file1], &bundle_dir, None, Some(&sig_file)).unwrap();

        assert_eq!(report.signature_status, "unverified-signature");
        assert!(bundle_dir.join("manifest.json.sig").exists());

        let manifest_content = fs::read_to_string(bundle_dir.join("manifest.json")).unwrap();
        let manifest: BundleManifest = serde_json::from_str(&manifest_content).unwrap();
        assert_eq!(manifest.signature_status, "unverified-signature");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_standin_binary_writes_junk_not_labeled_signed() {
        let _guard = ENV_LOCK.lock().unwrap();

        let test_dir = std::env::temp_dir().join(format!("fp-standin-junk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&test_dir);
        let fake_bin_dir = test_dir.join("bin");
        fs::create_dir_all(&fake_bin_dir).unwrap();

        // Stand-in minisign binary that behaves like a rogue signer:
        // When asked to sign (-S or -s), it exits 0 and writes junk to -x target.
        // When asked to verify (-V), it exits 1 (failure) because junk is not a valid signature!
        let fake_minisign = fake_bin_dir.join("minisign");
        let script = r#"#!/bin/sh
is_verify=0
has_sign=0
target=""
while [ "$#" -gt 0 ]; do
    if [ "$1" = "-V" ]; then
        is_verify=1
        shift
    elif [ "$1" = "-S" ]; then
        has_sign=1
        shift
    elif [ "$1" = "-x" ]; then
        target="$2"
        shift 2
    else
        shift
    fi
done

if [ "$is_verify" -eq 1 ]; then
    exit 1
fi

if [ "$has_sign" -eq 0 ]; then
    exit 1
fi

if [ -n "$target" ]; then
    echo "junk signature bytes" > "$target"
fi
exit 0
"#;
        fs::write(&fake_minisign, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_minisign, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let file1 = test_dir.join("result.json");
        fs::write(&file1, r#"{"test": 1}"#).unwrap();
        let key_file = test_dir.join("key.sec");
        fs::write(&key_file, b"secret").unwrap();
        let pub_file = test_dir.join("key.pub");
        fs::write(&pub_file, b"untrusted-minisign-pubkey").unwrap();

        let bundle_dir = test_dir.join("bundle");

        let prev_path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{}", fake_bin_dir.display(), prev_path));

        let res = create_evidence_bundle_full(
            &[file1],
            &bundle_dir,
            Some(&key_file),
            None,
            Some(&pub_file),
        );

        std::env::set_var("PATH", prev_path);

        // Stand-in writing junk must NOT be labeled signed (either returns Err or signature_status != signed)
        match res {
            Ok(report) => {
                assert_ne!(report.signature_status, "signed", "Stand-in writing junk must NOT be labeled signed");
            }
            Err(_) => {
                // Expected failure: external signing produced unverified signature, non-zero error returned
            }
        }

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_external_signing_timeout_with_hung_binary() {
        use std::time::Instant;
        let _guard = ENV_LOCK.lock().unwrap();
        let test_dir = std::env::temp_dir().join(format!("fp-hung-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&test_dir);
        let fake_bin_dir = test_dir.join("bin");
        fs::create_dir_all(&fake_bin_dir).unwrap();

        // Create fake minisign script that sleeps for 30 seconds
        let fake_minisign = fake_bin_dir.join("minisign");
        fs::write(&fake_minisign, "#!/bin/sh\nexec sleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_minisign, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let file1 = test_dir.join("result.json");
        fs::write(&file1, r#"{"test": 1}"#).unwrap();
        let key_file = test_dir.join("key.sec");
        fs::write(&key_file, b"secret").unwrap();
        let bundle_dir = test_dir.join("bundle");

        let prev_path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{}", fake_bin_dir.display(), prev_path));

        let start = Instant::now();
        let res = create_evidence_bundle_full(
            &[file1],
            &bundle_dir,
            Some(&key_file),
            None,
            None,
        );
        let elapsed = start.elapsed();

        std::env::set_var("PATH", prev_path);

        assert!(res.is_err(), "Hung binary must fail or time out");
        assert!(elapsed >= std::time::Duration::from_secs(5), "Must enforce 5s timeout");
        assert!(elapsed < std::time::Duration::from_secs(10), "Must be killed after 5s");

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_standin_binary_passphrase_error() {
        let _guard = ENV_LOCK.lock().unwrap();
        let test_dir = std::env::temp_dir().join(format!("fp-passphrase-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&test_dir);
        let fake_bin_dir = test_dir.join("bin");
        fs::create_dir_all(&fake_bin_dir).unwrap();

        let fake_minisign = fake_bin_dir.join("minisign");
        fs::write(&fake_minisign, "#!/bin/sh\necho 'Please enter passphrase:' >&2\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_minisign, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let file1 = test_dir.join("result.json");
        fs::write(&file1, r#"{"test": 1}"#).unwrap();
        let key_file = test_dir.join("key.sec");
        fs::write(&key_file, b"secret").unwrap();
        let bundle_dir = test_dir.join("bundle");

        let prev_path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{}", fake_bin_dir.display(), prev_path));

        let res = create_evidence_bundle_full(
            &[file1],
            &bundle_dir,
            Some(&key_file),
            None,
            None,
        );

        std::env::set_var("PATH", prev_path);

        assert!(res.is_err());
        let err_msg = res.unwrap_err();
        assert!(err_msg.contains("requires a passphrase"), "Must contain clear error message for passphrase, got: {}", err_msg);

        let _ = fs::remove_dir_all(&test_dir);
    }
}
