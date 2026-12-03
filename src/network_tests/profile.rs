//! Venue scenario profile definition, authorization gating, and execution runner.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use serde::{Deserialize, Serialize};

use crate::network_tests::coverage::{Coverage, MissReason};
use crate::ui_bridge::registry;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthClass {
    ActiveProbe,
    Broadcast,
    Disruptive,
    Root,
}

impl AuthClass {
    pub fn from_str(s: &str) -> Option<AuthClass> {
        match s.trim().to_lowercase().as_str() {
            "active-probe" | "active_probe" | "active" => Some(AuthClass::ActiveProbe),
            "broadcast" => Some(AuthClass::Broadcast),
            "disruptive" | "idle" => Some(AuthClass::Disruptive),
            "root" | "privileged" => Some(AuthClass::Root),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AuthClass::ActiveProbe => "active-probe",
            AuthClass::Broadcast => "broadcast",
            AuthClass::Disruptive => "disruptive",
            AuthClass::Root => "root",
        }
    }
}

pub struct AuthFlagMapping {
    pub command: &'static str,
    pub class: AuthClass,
    pub flag_to_inject: &'static str,
}

pub const AUTH_MAPPINGS: &[AuthFlagMapping] = &[
    AuthFlagMapping { command: "idle-tcp", class: AuthClass::Disruptive, flag_to_inject: "--authorize-idle \"venue-run authorized\"" },
    AuthFlagMapping { command: "bacnet-audit", class: AuthClass::Broadcast, flag_to_inject: "--authorize-broadcast \"venue-run authorized\"" },
    AuthFlagMapping { command: "pci-segmentation", class: AuthClass::ActiveProbe, flag_to_inject: "--authorize-active \"venue-run authorized\"" },
    AuthFlagMapping { command: "nat-capacity", class: AuthClass::ActiveProbe, flag_to_inject: "--authorized \"venue-run authorized\"" },
    AuthFlagMapping { command: "dhcp-lifecycle", class: AuthClass::Disruptive, flag_to_inject: "--authorized \"venue-run authorized\"" },
    AuthFlagMapping { command: "resilience", class: AuthClass::Disruptive, flag_to_inject: "--authorized \"venue-run authorized\"" },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileStep {
    pub name: String,
    pub command: String,
    pub args: String,
    pub requires_auth: Option<AuthClass>,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub description: String,
    pub steps: Vec<ProfileStep>,
}

impl Profile {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut profile = Profile::default();
        let mut current: Option<ProfileStep> = None;

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                if let Some(step) = current.take() {
                    profile.steps.push(step);
                }
                continue;
            }

            if line.starts_with('#') {
                if let Some(rest) = line.strip_prefix("# step:").or_else(|| line.strip_prefix("#step:")) {
                    if let Some(step) = current.take() {
                        profile.steps.push(step);
                    }
                    current = Some(ProfileStep {
                        name: rest.trim().to_string(),
                        command: String::new(),
                        args: String::new(),
                        requires_auth: None,
                        timeout_secs: 30,
                    });
                } else if let Some(rest) = line.strip_prefix("# Profile:").or_else(|| line.strip_prefix("#Profile:")) {
                    profile.name = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("# Description:").or_else(|| line.strip_prefix("#Description:")) {
                    profile.description = rest.trim().to_string();
                }
                continue;
            }

            let Some(step) = current.as_mut() else {
                continue;
            };

            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_lowercase();
                let v = v.trim();
                match k.as_str() {
                    "command" | "cmd" => step.command = v.to_string(),
                    "args" => step.args = v.to_string(),
                    "auth" | "requires_auth" | "authorize" => {
                        step.requires_auth = AuthClass::from_str(v);
                    }
                    "timeout" | "timeout_secs" => {
                        let num_str = v.trim_end_matches('s').trim();
                        if let Ok(sec) = num_str.parse::<u64>() {
                            step.timeout_secs = sec;
                        }
                    }
                    _ => {}
                }
            }
        }

        if let Some(step) = current.take() {
            profile.steps.push(step);
        }

        if profile.name.is_empty() {
            profile.name = "unnamed".to_string();
        }

        Ok(profile)
    }

    pub fn load_or_find(name_or_path: &str) -> Result<Self, String> {
        let p = Path::new(name_or_path);
        if p.is_file() {
            let content = fs::read_to_string(p).map_err(|e| format!("cannot read profile at {}: {}", p.display(), e))?;
            return Self::parse(&content);
        }

        let with_ext = format!("{}.profile", name_or_path);
        let p_ext = Path::new(&with_ext);
        if p_ext.is_file() {
            let content = fs::read_to_string(p_ext).map_err(|e| format!("cannot read profile at {}: {}", p_ext.display(), e))?;
            return Self::parse(&content);
        }

        // Try under current working dir profiles/
        let candidate1 = Path::new("profiles").join(&with_ext);
        if candidate1.is_file() {
            let content = fs::read_to_string(&candidate1).map_err(|e| format!("cannot read {}: {}", candidate1.display(), e))?;
            return Self::parse(&content);
        }

        let candidate2 = Path::new("profiles").join(name_or_path);
        if candidate2.is_file() {
            let content = fs::read_to_string(&candidate2).map_err(|e| format!("cannot read {}: {}", candidate2.display(), e))?;
            return Self::parse(&content);
        }

        // Try relative to executable directory (e.g. target/release/../../profiles)
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(exe_dir) = exe_path.parent() {
                for ancestor in [exe_dir.to_path_buf(), exe_dir.join(".."), exe_dir.join("../.."), exe_dir.join("../../..")] {
                    let cand = ancestor.join("profiles").join(&with_ext);
                    if cand.is_file() {
                        let content = fs::read_to_string(&cand).map_err(|e| format!("cannot read {}: {}", cand.display(), e))?;
                        return Self::parse(&content);
                    }
                    let cand_no_ext = ancestor.join("profiles").join(name_or_path);
                    if cand_no_ext.is_file() {
                        let content = fs::read_to_string(&cand_no_ext).map_err(|e| format!("cannot read {}: {}", cand_no_ext.display(), e))?;
                        return Self::parse(&content);
                    }
                }
            }
        }

        Err(format!("profile '{}' not found as direct path or in profiles/ directory", name_or_path))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepExecutionRecord {
    pub name: String,
    pub command: String,
    pub status: String, // "completed", "skipped", "failed"
    pub reason: Option<String>,
    pub output_file: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VenueRunManifest {
    pub profile_name: String,
    pub timestamp: String,
    pub variables: HashMap<String, String>,
    pub authorized_classes: Vec<String>,
    pub steps: Vec<StepExecutionRecord>,
    pub coverage: Coverage,
}

pub fn substitute_vars(args_template: &str, vars: &HashMap<String, String>) -> Result<String, String> {
    let mut result = args_template.to_string();
    let mut missing_vars = Vec::new();

    // Check for $VAR
    let tokens: Vec<&str> = args_template.split_whitespace().collect();
    for token in tokens {
        if let Some(var) = token.strip_prefix('$') {
            let var_name = var.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
            if let Some(val) = vars.get(var_name) {
                result = result.replace(&format!("${}", var_name), val);
            } else if !missing_vars.contains(&var_name.to_string()) {
                missing_vars.push(var_name.to_string());
            }
        } else if token.contains("{{") && token.contains("}}") {
            let start = token.find("{{").unwrap();
            let end = token.find("}}").unwrap();
            let var_name = &token[start + 2..end].trim();
            if let Some(val) = vars.get(*var_name) {
                result = result.replace(&format!("{{{{{}}}}}", var_name), val);
            } else if !missing_vars.contains(&var_name.to_string()) {
                missing_vars.push(var_name.to_string());
            }
        }
    }

    if !missing_vars.is_empty() {
        return Err(format!("missing input variable(s): {}", missing_vars.join(", ")));
    }

    Ok(result)
}

pub fn execute_profile(
    profile: &Profile,
    authorized_classes: &[AuthClass],
    vars: &HashMap<String, String>,
    output_dir: &Path,
    default_timeout_secs: u64,
    custom_bin: Option<&Path>,
) -> Result<VenueRunManifest, String> {
    fs::create_dir_all(output_dir).map_err(|e| format!("cannot create output dir {}: {}", output_dir.display(), e))?;

    let binary = if let Some(b) = custom_bin {
        b.to_path_buf()
    } else {
        std::env::current_exe().map_err(|e| format!("cannot locate current executable: {}", e))?
    };

    let mut coverage = Coverage::new();
    let mut step_records = Vec::new();

    for step in &profile.steps {
        let t_start = Instant::now();

        // 1. Check variable substitution
        let substituted_args = match substitute_vars(&step.args, vars) {
            Ok(s) => s,
            Err(e) => {
                coverage.record_miss(MissReason::NotAttempted);
                step_records.push(StepExecutionRecord {
                    name: step.name.clone(),
                    command: step.command.clone(),
                    status: "skipped".to_string(),
                    reason: Some(format!("missing input: {}", e)),
                    output_file: None,
                    duration_ms: t_start.elapsed().as_millis() as u64,
                });
                continue;
            }
        };

        // 2. Check authorization requirement
        if let Some(req_class) = step.requires_auth {
            if !authorized_classes.contains(&req_class) {
                coverage.record_miss(MissReason::NotAttempted);
                step_records.push(StepExecutionRecord {
                    name: step.name.clone(),
                    command: step.command.clone(),
                    status: "skipped".to_string(),
                    reason: Some(format!("not authorized: {} class required", req_class.as_str())),
                    output_file: None,
                    duration_ms: t_start.elapsed().as_millis() as u64,
                });
                continue;
            }
        }

        // 3. Platform availability & privilege checks
        if let Some(cmd_meta) = registry::find(&step.command) {
            if cmd_meta.availability().is_blocked() {
                coverage.record_miss(MissReason::NotAttempted);
                step_records.push(StepExecutionRecord {
                    name: step.name.clone(),
                    command: step.command.clone(),
                    status: "skipped".to_string(),
                    reason: Some(format!("unsupported platform for command '{}'", step.command)),
                    output_file: None,
                    duration_ms: t_start.elapsed().as_millis() as u64,
                });
                continue;
            }

            if cmd_meta.needs_privilege && !authorized_classes.contains(&AuthClass::Root) && !substituted_args.contains("--pcap") {
                coverage.record_miss(MissReason::NotAttempted);
                step_records.push(StepExecutionRecord {
                    name: step.name.clone(),
                    command: step.command.clone(),
                    status: "skipped".to_string(),
                    reason: Some("not authorized: root privileges required".to_string()),
                    output_file: None,
                    duration_ms: t_start.elapsed().as_millis() as u64,
                });
                continue;
            }
        }

        // 4. Construct command line arguments
        let mut final_args = Vec::new();
        final_args.push(step.command.clone());

        // Tokenize substituted_args (handling quotes)
        let tokens = tokenize_args(&substituted_args);
        final_args.extend(tokens);

        // Check if authorization flag injection is needed
        if let Some(mapping) = AUTH_MAPPINGS.iter().find(|m| m.command == step.command.as_str()) {
            if authorized_classes.contains(&mapping.class) {
                let inject_tokens = tokenize_args(mapping.flag_to_inject);
                final_args.extend(inject_tokens);
            }
        }

        // Ensure --json is passed if command supports it
        let emits_json = registry::find(&step.command).map_or(true, |c| c.emits_json);
        if emits_json && !final_args.iter().any(|a| a == "--json") {
            final_args.push("--json".to_string());
        }

        // 5. Execute command as child process with bounded timeout
        let timeout_secs = if step.timeout_secs > 0 {
            step.timeout_secs
        } else {
            default_timeout_secs
        };

        let mut child = Command::new(&binary)
            .args(&final_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn child process for step '{}': {}", step.name, e))?;

        let timeout_dur = Duration::from_secs(timeout_secs);
        let start_time = Instant::now();

        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        let mut timed_out = false;
        let mut exit_ok = false;

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_ok = status.success();
                    if let Some(mut out) = child.stdout.take() {
                        use std::io::Read;
                        let _ = out.read_to_end(&mut stdout_bytes);
                    }
                    if let Some(mut err) = child.stderr.take() {
                        use std::io::Read;
                        let _ = err.read_to_end(&mut stderr_bytes);
                    }
                    break;
                }
                Ok(None) => {
                    if start_time.elapsed() >= timeout_dur {
                        let _ = child.kill();
                        timed_out = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => {
                    let _ = child.kill();
                    break;
                }
            }
        }

        let duration_ms = t_start.elapsed().as_millis() as u64;
        let stdout_str = String::from_utf8_lossy(&stdout_bytes).to_string();
        let out_filename = format!("{}.json", step.name);
        let out_path = output_dir.join(&out_filename);

        // Check if stdout contains JSON
        let json_payload = extract_json_payload(&stdout_str);

        if timed_out {
            coverage.record_miss(MissReason::NoAnswer);
            let error_json = serde_json::json!({
                "step": step.name,
                "command": step.command,
                "status": "timeout",
                "verdict": "NoEvidence",
                "reason": format!("command execution timed out after {} seconds", timeout_secs)
            });
            let _ = fs::write(&out_path, serde_json::to_string_pretty(&error_json).unwrap());
            step_records.push(StepExecutionRecord {
                name: step.name.clone(),
                command: step.command.clone(),
                status: "failed".to_string(),
                reason: Some(format!("timed out after {}s", timeout_secs)),
                output_file: Some(out_filename),
                duration_ms,
            });
        } else if let Some(valid_json) = json_payload {
            let _ = fs::write(&out_path, valid_json);
            if exit_ok {
                coverage.record_measured();
                step_records.push(StepExecutionRecord {
                    name: step.name.clone(),
                    command: step.command.clone(),
                    status: "completed".to_string(),
                    reason: None,
                    output_file: Some(out_filename),
                    duration_ms,
                });
            } else {
                coverage.record_miss(MissReason::NoAnswer);
                step_records.push(StepExecutionRecord {
                    name: step.name.clone(),
                    command: step.command.clone(),
                    status: "failed".to_string(),
                    reason: Some("non-zero exit code".to_string()),
                    output_file: Some(out_filename),
                    duration_ms,
                });
            }
        } else {
            coverage.record_miss(MissReason::NoAnswer);
            let error_json = serde_json::json!({
                "step": step.name,
                "command": step.command,
                "status": "error",
                "verdict": "NoEvidence",
                "reason": "command produced no parseable JSON output",
                "stderr": String::from_utf8_lossy(&stderr_bytes).trim()
            });
            let _ = fs::write(&out_path, serde_json::to_string_pretty(&error_json).unwrap());
            step_records.push(StepExecutionRecord {
                name: step.name.clone(),
                command: step.command.clone(),
                status: "failed".to_string(),
                reason: Some("invalid JSON stdout".to_string()),
                output_file: Some(out_filename),
                duration_ms,
            });
        }
    }

    let manifest = VenueRunManifest {
        profile_name: profile.name.clone(),
        timestamp: chrono_now_iso8601(),
        variables: vars.clone(),
        authorized_classes: authorized_classes.iter().map(|c| c.as_str().to_string()).collect(),
        steps: step_records,
        coverage,
    };

    let manifest_path = output_dir.join("manifest.json");
    let manifest_json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    fs::write(&manifest_path, manifest_json).map_err(|e| format!("failed to write manifest: {}", e))?;

    Ok(manifest)
}

fn tokenize_args(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut quote_char = ' ';

    for c in s.chars() {
        match c {
            '"' | '\'' if in_quotes && c == quote_char => {
                in_quotes = false;
            }
            '"' | '\'' if !in_quotes => {
                in_quotes = true;
                quote_char = c;
            }
            ' ' | '\t' if !in_quotes => {
                if !current.is_empty() {
                    tokens.push(current.clone());
                    current.clear();
                }
            }
            _ => {
                current.push(c);
            }
        }
    }

    if !current.is_empty() {
        tokens.push(current);
    }

    tokens
}

fn extract_json_payload(stdout: &str) -> Option<String> {
    // Try full string first
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        return Some(serde_json::to_string_pretty(&v).unwrap());
    }

    // Try finding the first '{' or '['
    if let Some(start) = stdout.find('{') {
        if let Some(end) = stdout.rfind('}') {
            if end >= start {
                let candidate = &stdout[start..=end];
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(candidate) {
                    return Some(serde_json::to_string_pretty(&v).unwrap());
                }
            }
        }
    }

    if let Some(start) = stdout.find('[') {
        if let Some(end) = stdout.rfind(']') {
            if end >= start {
                let candidate = &stdout[start..=end];
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(candidate) {
                    return Some(serde_json::to_string_pretty(&v).unwrap());
                }
            }
        }
    }

    None
}

fn chrono_now_iso8601() -> String {
    use std::time::SystemTime;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    format!("{}.{:03}Z", now.as_secs(), now.subsec_millis())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunStepResult {
    pub name: String,
    pub command: String,
    pub substituted_args: String,
    pub valid: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileDryRunResult {
    pub profile_name: String,
    pub valid: bool,
    pub steps: Vec<DryRunStepResult>,
}

pub fn dry_run_profile(
    profile: &Profile,
    vars: &HashMap<String, String>,
    custom_bin: Option<&Path>,
) -> ProfileDryRunResult {
    let binary = if let Some(b) = custom_bin {
        b.to_path_buf()
    } else {
        std::env::current_exe().unwrap_or_else(|_| Path::new("fraggle-packet").to_path_buf())
    };

    let mut step_results = Vec::new();
    let mut overall_valid = true;

    for step in &profile.steps {
        // 1. Variable substitution
        let sub_args = match substitute_vars(&step.args, vars) {
            Ok(s) => s,
            Err(e) => {
                overall_valid = false;
                step_results.push(DryRunStepResult {
                    name: step.name.clone(),
                    command: step.command.clone(),
                    substituted_args: step.args.clone(),
                    valid: false,
                    error: Some(format!("variable substitution failed: {}", e)),
                });
                continue;
            }
        };

        // 2. Check command exists in registry
        if registry::find(&step.command).is_none() {
            overall_valid = false;
            step_results.push(DryRunStepResult {
                name: step.name.clone(),
                command: step.command.clone(),
                substituted_args: sub_args,
                valid: false,
                error: Some(format!("unrecognized command '{}' in registry", step.command)),
            });
            continue;
        }

        // 3. Dry parse check: <bin> <cmd> <args> --help
        let tokens = tokenize_args(&sub_args);
        let mut dry_args = vec![step.command.clone()];
        dry_args.extend(tokens);
        dry_args.push("--help".to_string());

        let output = match Command::new(&binary).args(&dry_args).output() {
            Ok(o) => o,
            Err(e) => {
                overall_valid = false;
                step_results.push(DryRunStepResult {
                    name: step.name.clone(),
                    command: step.command.clone(),
                    substituted_args: sub_args,
                    valid: false,
                    error: Some(format!("failed to run clap validation: {}", e)),
                });
                continue;
            }
        };

        if !output.status.success() {
            overall_valid = false;
            let stderr_str = String::from_utf8_lossy(&output.stderr).trim().to_string();
            step_results.push(DryRunStepResult {
                name: step.name.clone(),
                command: step.command.clone(),
                substituted_args: sub_args,
                valid: false,
                error: Some(if stderr_str.is_empty() {
                    format!("clap rejected arguments (exit code {:?})", output.status.code())
                } else {
                    stderr_str
                }),
            });
        } else {
            step_results.push(DryRunStepResult {
                name: step.name.clone(),
                command: step.command.clone(),
                substituted_args: sub_args,
                valid: true,
                error: None,
            });
        }
    }

    ProfileDryRunResult {
        profile_name: profile.name.clone(),
        valid: overall_valid,
        steps: step_results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile_parsing() {
        let text = r#"
# Profile: test_profile
# Description: Test description

# step: step1
command: preflight
args: --target $TARGET
timeout: 15

# step: step2
command: idle-tcp
args: --target $TARGET
auth: disruptive
timeout: 45
"#;
        let p = Profile::parse(text).unwrap();
        assert_eq!(p.name, "test_profile");
        assert_eq!(p.description, "Test description");
        assert_eq!(p.steps.len(), 2);
        assert_eq!(p.steps[0].name, "step1");
        assert_eq!(p.steps[0].command, "preflight");
        assert_eq!(p.steps[0].timeout_secs, 15);
        assert_eq!(p.steps[0].requires_auth, None);

        assert_eq!(p.steps[1].name, "step2");
        assert_eq!(p.steps[1].command, "idle-tcp");
        assert_eq!(p.steps[1].timeout_secs, 45);
        assert_eq!(p.steps[1].requires_auth, Some(AuthClass::Disruptive));
    }

    #[test]
    fn test_substitute_vars() {
        let mut vars = HashMap::new();
        vars.insert("TARGET".to_string(), "192.168.1.1".to_string());
        vars.insert("PORT".to_string(), "8080".to_string());

        let res = substitute_vars("--target $TARGET --port $PORT", &vars).unwrap();
        assert_eq!(res, "--target 192.168.1.1 --port 8080");

        let missing = substitute_vars("--target $TARGET --iface $IFACE", &vars);
        assert!(missing.is_err());
        assert!(missing.unwrap_err().contains("IFACE"));
    }

    #[test]
    fn test_tokenize_args() {
        let tokens = tokenize_args("idle-tcp --target 127.0.0.1 --authorize-idle \"window ok\"");
        assert_eq!(tokens, vec!["idle-tcp", "--target", "127.0.0.1", "--authorize-idle", "window ok"]);
    }
}
