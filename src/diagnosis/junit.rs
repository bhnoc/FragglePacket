use super::{RuleEvaluation, RuleStatus};

pub fn generate_junit_xml(evaluations: &[RuleEvaluation]) -> String {
    let total_tests = evaluations.len();
    let failures = evaluations.iter().filter(|e| e.status == RuleStatus::Triggered).count();
    let skipped = evaluations.iter().filter(|e| e.status == RuleStatus::Withheld).count();

    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<testsuite name=\"fragglepacket.venue_audit\" tests=\"{}\" failures=\"{}\" skipped=\"{}\" errors=\"0\" time=\"0.0\">\n",
        total_tests, failures, skipped
    ));

    for eval in evaluations {
        let classname = "fragglepacket.diagnosis.venue";
        let test_name = escape_xml(&eval.rule_name);
        xml.push_str(&format!("  <testcase name=\"{}\" classname=\"{}\" time=\"0.0\">\n", test_name, classname));

        match eval.status {
            RuleStatus::Triggered => {
                let desc = eval.diagnosis.as_ref().map(|d| d.description.as_str()).unwrap_or(&eval.details);
                let rec = eval.diagnosis.as_ref().map(|d| d.recommendation.as_str()).unwrap_or("");
                let cited = if !eval.cited_files.is_empty() {
                    format!("\nEvidence files: {}", eval.cited_files.join(", "))
                } else {
                    String::new()
                };
                let body = format!("{}\nRecommendation: {}{}", desc, rec, cited);
                xml.push_str(&format!(
                    "    <failure message=\"{}\">{}</failure>\n",
                    escape_xml(desc.lines().next().unwrap_or(&eval.rule_name)),
                    escape_xml(&body)
                ));
            }
            RuleStatus::Withheld => {
                let msg = format!("Withheld: Missing required evidence: {}", eval.missing_fields.join(", "));
                xml.push_str(&format!("    <skipped message=\"{}\"/>\n", escape_xml(&msg)));
            }
            RuleStatus::Pass => {}
        }

        xml.push_str("  </testcase>\n");
    }

    xml.push_str("</testsuite>\n");
    xml
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnosis::{Diagnosis, DiagnosisIssue, RuleStatus, Severity};

    #[test]
    fn test_junit_xml_generation() {
        let evals = vec![
            RuleEvaluation {
                rule_name: "Rule A".to_string(),
                status: RuleStatus::Pass,
                diagnosis: None,
                missing_fields: Vec::new(),
                details: "pass".to_string(),
                cited_files: Vec::new(),
            },
            RuleEvaluation {
                rule_name: "Rule B".to_string(),
                status: RuleStatus::Withheld,
                diagnosis: None,
                missing_fields: vec!["evidence_x".to_string()],
                details: "withheld".to_string(),
                cited_files: Vec::new(),
            },
            RuleEvaluation {
                rule_name: "Rule C".to_string(),
                status: RuleStatus::Triggered,
                diagnosis: Some(Diagnosis {
                    issue: DiagnosisIssue::MtuBlackhole,
                    severity: Severity::Critical,
                    description: "Blackhole found".to_string(),
                    recommendation: "Lower MTU".to_string(),
                    related_tests: vec!["https".to_string()],
                }),
                missing_fields: Vec::new(),
                details: "triggered".to_string(),
                cited_files: vec!["evidence.json".to_string()],
            },
        ];

        let xml = generate_junit_xml(&evals);
        assert!(xml.contains("<testsuite name=\"fragglepacket.venue_audit\" tests=\"3\" failures=\"1\" skipped=\"1\""));
        assert!(xml.contains("<failure message=\"Blackhole found\">"));
        assert!(xml.contains("<skipped message=\"Withheld: Missing required evidence: evidence_x\"/>"));
    }
}
