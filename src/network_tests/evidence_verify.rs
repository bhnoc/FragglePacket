//! Verification of evidence bundles and detection of tampering.
//!
//! Re-computes SHA-256 digests of all bundled files, verifies against `manifest.json`,
//! and detects changed, missing, or extra files.
//! Verifies optional detached Ed25519 signatures using external tools with bounded timeout.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use super::evidence_bundle::{sha256_digest, BundleManifest, INTEGRITY_NOTICE};

/// Description of an integrity or tamper defect found in an evidence bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperIssue {
    pub file: String,
    pub kind: String, // "changed", "missing", "extra", "signature"
    pub details: String,
}

/// Comprehensive report emitted by `evidence-verify`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceVerifyReport {
    pub command: String,
    pub verdict: String, // "Pass" or "Finding" or "NoEvidence"
    pub tamper_detected: bool,
    pub bundle_dir: String,
    pub signature_status: String, // "unsigned", "valid", "invalid", "unverified"
    pub integrity_notice: String,
    pub files_expected: usize,
    pub files_checked: usize,
    pub changed_files: Vec<String>,
    pub missing_files: Vec<String>,
    pub extra_files: Vec<String>,
    pub issues: Vec<TamperIssue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Verify an evidence bundle directory against its manifest.
pub fn verify_evidence_bundle(
    bundle_path: &Path,
    pubkey_path: Option<&Path>,
) -> Result<EvidenceVerifyReport, String> {
    let bundle_dir = if bundle_path.is_file() && bundle_path.file_name().map_or(false, |n| n == "manifest.json") {
        bundle_path.parent().unwrap_or(Path::new("."))
    } else {
        bundle_path
    };

    if !bundle_dir.exists() {
        return Err(format!("Bundle directory does not exist: {:?}", bundle_dir));
    }

    let manifest_path = bundle_dir.join("manifest.json");
    if !manifest_path.exists() {
        return Err(format!("manifest.json not found in bundle directory {:?}", bundle_dir));
    }

    let manifest_content = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Failed to read manifest.json: {}", e))?;
    let manifest: BundleManifest = serde_json::from_str(&manifest_content)
        .map_err(|e| format!("Malformed manifest.json: {}", e))?;

    let mut changed_files = Vec::new();
    let mut missing_files = Vec::new();
    let mut extra_files = Vec::new();
    let mut issues = Vec::new();

    let mut manifest_file_names = BTreeSet::new();

    // 1. Check all files listed in manifest
    for entry in &manifest.files {
        manifest_file_names.insert(entry.name.clone());
        let file_path = bundle_dir.join(&entry.name);

        if !file_path.exists() {
            missing_files.push(entry.name.clone());
            issues.push(TamperIssue {
                file: entry.name.clone(),
                kind: "missing".to_string(),
                details: format!("File listed in manifest is missing from bundle: {}", entry.name),
            });
            continue;
        }

        let bytes = fs::read(&file_path)
            .map_err(|e| format!("Failed to read file {:?}: {}", file_path, e))?;

        let actual_hash = sha256_digest(&bytes);
        if actual_hash != entry.sha256 {
            changed_files.push(entry.name.clone());
            issues.push(TamperIssue {
                file: entry.name.clone(),
                kind: "changed".to_string(),
                details: format!(
                    "SHA-256 digest mismatch for {}: expected {}, actual {}",
                    entry.name, entry.sha256, actual_hash
                ),
            });
        }
    }

    // 2. Scan bundle directory on disk for extra files not in manifest
    if let Ok(entries) = fs::read_dir(bundle_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                    // Ignore manifest and signature files
                    if file_name == "manifest.json"
                        || file_name == "manifest.json.minisig"
                        || file_name == "manifest.json.sig"
                    {
                        continue;
                    }

                    if !manifest_file_names.contains(file_name) {
                        extra_files.push(file_name.to_string());
                        issues.push(TamperIssue {
                            file: file_name.to_string(),
                            kind: "extra".to_string(),
                            details: format!("Unmanifested extra file detected in bundle: {}", file_name),
                        });
                    }
                }
            }
        }
    }

    // 3. Signature verification (if public key or signature files exist)
    let minisig_file = bundle_dir.join("manifest.json.minisig");
    let sig_file = bundle_dir.join("manifest.json.sig");

    let signature_status = if let Some(pk_path) = pubkey_path {
        if !pk_path.exists() {
            return Err(format!("Supplied public key file does not exist: {:?}", pk_path));
        }

        let sig_valid = verify_external_signature(&manifest_path, pk_path, &minisig_file, &sig_file);
        match sig_valid {
            Ok(true) => {
                if manifest.signature_status == "unsigned" {
                    issues.push(TamperIssue {
                        file: "manifest.json".to_string(),
                        kind: "signature".to_string(),
                        details: "Cryptographic signature verified, but manifest.signature_status is 'unsigned'".to_string(),
                    });
                    "invalid".to_string()
                } else {
                    "valid".to_string()
                }
            }
            Ok(false) | Err(_) => {
                issues.push(TamperIssue {
                    file: "manifest.json".to_string(),
                    kind: "signature".to_string(),
                    details: "Cryptographic signature verification failed for manifest.json".to_string(),
                });
                "invalid".to_string()
            }
        }
    } else if minisig_file.exists() || sig_file.exists() {
        if manifest.signature_status == "unverified-signature" {
            "unverified-signature".to_string()
        } else {
            "unverified (no --pubkey supplied)".to_string()
        }
    } else {
        "unsigned".to_string()
    };

    let tamper_detected = !changed_files.is_empty()
        || !missing_files.is_empty()
        || !extra_files.is_empty()
        || signature_status == "invalid";

    let verdict = if tamper_detected {
        "Finding".to_string()
    } else {
        "Pass".to_string()
    };

    let reason = if tamper_detected {
        let mut parts = Vec::new();
        if !changed_files.is_empty() {
            parts.push(format!("{} changed file(s)", changed_files.len()));
        }
        if !missing_files.is_empty() {
            parts.push(format!("{} missing file(s)", missing_files.len()));
        }
        if !extra_files.is_empty() {
            parts.push(format!("{} extra file(s)", extra_files.len()));
        }
        if signature_status == "invalid" {
            parts.push("invalid signature".to_string());
        }
        Some(format!("Tampering detected: {}", parts.join(", ")))
    } else {
        Some("All bundle files match manifest hashes; no tampering detected".to_string())
    };

    Ok(EvidenceVerifyReport {
        command: "evidence-verify".to_string(),
        verdict,
        tamper_detected,
        bundle_dir: bundle_dir.to_string_lossy().to_string(),
        signature_status,
        integrity_notice: INTEGRITY_NOTICE.to_string(),
        files_expected: manifest.files.len(),
        files_checked: manifest.files.len() - missing_files.len(),
        changed_files,
        missing_files,
        extra_files,
        issues,
        reason,
    })
}

pub fn run_with_timeout(mut child: std::process::Child, timeout_secs: u64) -> Result<bool, String> {
    use std::time::{Duration, Instant};
    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Ok(status.success());
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Timeout elapsed".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn verify_external_signature(
    manifest_path: &Path,
    pubkey_path: &Path,
    minisig_file: &Path,
    sig_file: &Path,
) -> Result<bool, String> {
    if minisig_file.exists() {
        let child = Command::new("minisign")
            .arg("-V")
            .arg("-p").arg(pubkey_path)
            .arg("-m").arg(manifest_path)
            .arg("-x").arg(minisig_file)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();

        if let Ok(c) = child {
            if let Ok(success) = run_with_timeout(c, 5) {
                if success { return Ok(true); }
            }
        }
    }

    if sig_file.exists() {
        let child = Command::new("ssh-keygen")
            .arg("-Y").arg("verify")
            .arg("-f").arg(pubkey_path)
            .arg("-I").arg("operator")
            .arg("-n").arg("fraggle-packet")
            .arg("-s").arg(sig_file)
            .arg(manifest_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();

        if let Ok(c) = child {
            if let Ok(success) = run_with_timeout(c, 5) {
                if success { return Ok(true); }
            }
        }
    }

    Err("Signature file not found or verification tool failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_tests::evidence_bundle::create_evidence_bundle;

    fn get_test_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fp-verify-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_verify_clean_bundle() {
        let dir = get_test_dir("clean");
        let file1 = dir.join("res1.json");
        fs::write(&file1, r#"{"command": "t1", "verdict": "Pass"}"#).unwrap();

        let bundle_dir = dir.join("bundle");
        create_evidence_bundle(&[file1], &bundle_dir, None, None).unwrap();

        let verify_report = verify_evidence_bundle(&bundle_dir, None).unwrap();
        assert_eq!(verify_report.verdict, "Pass");
        assert!(!verify_report.tamper_detected);
        assert_eq!(verify_report.changed_files.len(), 0);
        assert_eq!(verify_report.missing_files.len(), 0);
        assert_eq!(verify_report.extra_files.len(), 0);
        assert_eq!(verify_report.signature_status, "unsigned");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_verify_tampered_changed_byte() {
        let dir = get_test_dir("tamper");
        let file1 = dir.join("res1.json");
        fs::write(&file1, r#"{"command": "t1", "verdict": "Pass"}"#).unwrap();

        let bundle_dir = dir.join("bundle");
        create_evidence_bundle(&[file1], &bundle_dir, None, None).unwrap();

        // Mutate one byte in res1.json inside bundle
        let in_bundle = bundle_dir.join("res1.json");
        let mut content = fs::read(&in_bundle).unwrap();
        content[0] ^= 0x01; // flip 1 bit
        fs::write(&in_bundle, content).unwrap();

        let verify_report = verify_evidence_bundle(&bundle_dir, None).unwrap();
        assert_eq!(verify_report.verdict, "Finding");
        assert!(verify_report.tamper_detected);
        assert_eq!(verify_report.changed_files, vec!["res1.json".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_verify_missing_file() {
        let dir = get_test_dir("missing");
        let file1 = dir.join("res1.json");
        fs::write(&file1, r#"{"command": "t1", "verdict": "Pass"}"#).unwrap();

        let bundle_dir = dir.join("bundle");
        create_evidence_bundle(&[file1], &bundle_dir, None, None).unwrap();

        // Delete file from bundle
        fs::remove_file(bundle_dir.join("res1.json")).unwrap();

        let verify_report = verify_evidence_bundle(&bundle_dir, None).unwrap();
        assert_eq!(verify_report.verdict, "Finding");
        assert!(verify_report.tamper_detected);
        assert_eq!(verify_report.missing_files, vec!["res1.json".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_verify_extra_file() {
        let dir = get_test_dir("extra");
        let file1 = dir.join("res1.json");
        fs::write(&file1, r#"{"command": "t1", "verdict": "Pass"}"#).unwrap();

        let bundle_dir = dir.join("bundle");
        create_evidence_bundle(&[file1], &bundle_dir, None, None).unwrap();

        // Add extra unmanifested file
        fs::write(bundle_dir.join("extra.txt"), "sneaky addition").unwrap();

        let verify_report = verify_evidence_bundle(&bundle_dir, None).unwrap();
        assert_eq!(verify_report.verdict, "Finding");
        assert!(verify_report.tamper_detected);
        assert_eq!(verify_report.extra_files, vec!["extra.txt".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_verify_invalid_signature() {
        let dir = get_test_dir("invalid-sig");
        let file1 = dir.join("res1.json");
        fs::write(&file1, r#"{"command": "t1", "verdict": "Pass"}"#).unwrap();

        let bundle_dir = dir.join("bundle");
        create_evidence_bundle(&[file1], &bundle_dir, None, None).unwrap();

        let dummy_pubkey = dir.join("dummy.pub");
        fs::write(&dummy_pubkey, "dummy key").unwrap();

        // Pass a pubkey to trigger verification
        let verify_report = verify_evidence_bundle(&bundle_dir, Some(&dummy_pubkey)).unwrap();
        assert_eq!(verify_report.verdict, "Finding");
        assert!(verify_report.tamper_detected);
        assert_eq!(verify_report.signature_status, "invalid");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_verify_signature_over_different_bytes_detects_tamper() {
        let dir = get_test_dir("sig-mismatch");
        let file1 = dir.join("res1.json");
        fs::write(&file1, r#"{"command": "t1", "verdict": "Pass"}"#).unwrap();

        let bundle_dir = dir.join("bundle");
        create_evidence_bundle(&[file1], &bundle_dir, None, None).unwrap();

        // Place a signature over different bytes
        let sig_file = bundle_dir.join("manifest.json.sig");
        fs::write(&sig_file, b"corrupted-or-different-signature-bytes").unwrap();

        let pubkey_file = dir.join("operator.pub");
        fs::write(&pubkey_file, b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG... operator").unwrap();

        let report = verify_evidence_bundle(&bundle_dir, Some(&pubkey_file)).unwrap();
        assert_eq!(report.verdict, "Finding");
        assert!(report.tamper_detected);
        assert_eq!(report.signature_status, "invalid");
        assert!(report.issues.iter().any(|i| i.kind == "signature"));

        let _ = fs::remove_dir_all(&dir);
    }
}
