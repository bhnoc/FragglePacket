use serde_json::{json, Value};
use super::{RuleEvaluation, RuleStatus, Severity};

pub fn generate_sarif_json(evaluations: &[RuleEvaluation]) -> Value {
    let mut rules = Vec::new();
    let mut results = Vec::new();

    for (idx, eval) in evaluations.iter().enumerate() {
        let rule_id = format!("FP-RULE-{:03}", idx + 1);
        let default_level = if let Some(diag) = &eval.diagnosis {
            match diag.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            }
        } else {
            "warning"
        };

        rules.push(json!({
            "id": rule_id,
            "name": eval.rule_name,
            "shortDescription": { "text": eval.rule_name },
            "defaultConfiguration": { "level": default_level }
        }));

        if eval.status == RuleStatus::Triggered {
            let diag = eval.diagnosis.as_ref().unwrap();
            let level = match diag.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            };

            let locations: Vec<Value> = if !eval.cited_files.is_empty() {
                eval.cited_files.iter().map(|f| json!({
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f
                        }
                    }
                })).collect()
            } else {
                vec![json!({
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": "network://unknown"
                        }
                    }
                })]
            };

            results.push(json!({
                "ruleId": rule_id,
                "level": level,
                "message": { "text": diag.description },
                "locations": locations
            }));
        }
    }

    json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "FragglePacket Diagnosis Engine",
                        "version": "0.2.0",
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnosis::{Diagnosis, DiagnosisIssue, RuleStatus, Severity};

    #[test]
    fn test_sarif_json_generation() {
        let evals = vec![
            RuleEvaluation {
                rule_name: "Rule Triggered".to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::DnsFailure,
                    severity: Severity::High,
                    description: "DNS failure detected".to_string(),
                    recommendation: "Check resolv.conf".to_string(),
                    related_tests: vec!["dns".to_string()],
                }),
                missing_fields: Vec::new(),
                details: "triggered".to_string(),
                cited_files: vec!["dns_result.json".to_string()],
            },
        ];

        let sarif = generate_sarif_json(&evals);
        assert_eq!(sarif["version"], "2.1.0");
        let runs = sarif["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 1);
        let results = runs[0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[0]["message"]["text"], "DNS failure detected");
        let locs = results[0]["locations"].as_array().unwrap();
        assert_eq!(locs[0]["physicalLocation"]["artifactLocation"]["uri"], "dns_result.json");
    }
}
