//! `azcipher conformance export`: renders the operation-level manifests ([ADR-0005]).
//!
//! The built-in manifests are the `specs/conformance/*.json` files this binary was built from.
//! Export fails, rather than publishing, when an operation has an unknown state or is rated
//! `exact` while its domain has no matched live Azure exchanges.
//!
//! [ADR-0005]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0005-publish-operation-level-conformance.md

use azuniverse_runtime::ConformanceFormat;
use ohno::{AppError, IntoAppError as _, app_err};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

// Packaged copies of the repository-root manifests; `scripts/audit-docs.py` keeps them
// byte-identical so `cargo package` never reaches outside the crate.
const BUILT_IN: [(&str, &str); 3] = [
    (
        "certificates",
        include_str!("../../specs/conformance/certificates.json"),
    ),
    ("keys", include_str!("../../specs/conformance/keys.json")),
    (
        "secrets",
        include_str!("../../specs/conformance/secrets.json"),
    ),
];

const STATES: [&str; 4] = ["unsupported", "known-difference", "compatible", "exact"];
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Manifest {
    service: String,
    api_version: String,
    live_azure_evidence: Evidence,
    operations: Vec<Operation>,
}

#[derive(Debug, Deserialize, Serialize)]
struct Evidence {
    cassettes: u64,
    matched_exchanges: u64,
    target_exchanges: u64,
    wire_discrepancies: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct Operation {
    name: String,
    state: String,
    #[serde(default)]
    authorization: Vec<String>,
    #[serde(default)]
    notes: String,
}

impl Manifest {
    fn summary(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for operation in &self.operations {
            *counts.entry(operation.state.as_str()).or_default() += 1;
        }
        counts
    }
}

/// Rejects unknown states and `exact` ratings without matched live Azure exchanges.
pub(crate) fn validate(manifests: &[Manifest]) -> Result<(), AppError> {
    let mut problems = Vec::new();
    for manifest in manifests {
        for operation in &manifest.operations {
            if !STATES.contains(&operation.state.as_str()) {
                problems.push(format!(
                    "{}: '{}' has unknown state '{}'",
                    manifest.service, operation.name, operation.state
                ));
            }
        }
        let evidence = &manifest.live_azure_evidence;
        let exact = manifest.summary().get("exact").copied().unwrap_or(0);
        if exact > 0 && (evidence.cassettes == 0 || evidence.matched_exchanges == 0) {
            problems.push(format!(
                "{}: {exact} operation(s) rated exact without matched live Azure exchanges",
                manifest.service
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(app_err!(
            "unverified conformance claims: {}",
            problems.join("; ")
        ))
    }
}

fn load(directory: Option<&Path>) -> Result<Vec<Manifest>, AppError> {
    let Some(directory) = directory else {
        return BUILT_IN
            .iter()
            .map(|(name, text)| {
                serde_json::from_str(text).into_app_err(format!("built-in {name} manifest"))
            })
            .collect();
    };
    let mut paths: Vec<_> = std::fs::read_dir(directory)
        .into_app_err("could not read --manifests")?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    paths.sort();
    if paths.is_empty() {
        return Err(app_err!("no *.json manifests in {}", directory.display()));
    }
    paths
        .iter()
        .map(|path| {
            use std::io::Read as _;
            let mut text = String::new();
            std::fs::File::open(path)
                .into_app_err(format!("could not open {}", path.display()))?
                .take(MAX_MANIFEST_BYTES)
                .read_to_string(&mut text)
                .into_app_err(format!("could not read {}", path.display()))?;
            serde_json::from_str(&text).into_app_err(format!("invalid manifest {}", path.display()))
        })
        .collect()
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

pub(crate) fn render(
    manifests: &[Manifest],
    format: ConformanceFormat,
) -> Result<String, AppError> {
    match format {
        ConformanceFormat::Json => {
            let services: Vec<_> = manifests
                .iter()
                .map(|manifest| {
                    serde_json::json!({
                        "service": manifest.service,
                        "api_version": manifest.api_version,
                        "live_azure_evidence": manifest.live_azure_evidence,
                        "summary": manifest.summary(),
                        "operations": manifest.operations,
                    })
                })
                .collect();
            let document = serde_json::json!({
                "product": "azcipher",
                "version": env!("CARGO_PKG_VERSION"),
                "services": services,
            });
            serde_json::to_string_pretty(&document).into_app_err("could not render JSON")
        }
        ConformanceFormat::Markdown => {
            let mut out = String::from("# Azcipher conformance\n");
            for manifest in manifests {
                let evidence = &manifest.live_azure_evidence;
                let summary = manifest
                    .summary()
                    .iter()
                    .map(|(state, count)| format!("{count} {state}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!(
                    "\n## {} (`api-version` {})\n\nLive Azure evidence: {} cassette(s), {} of {} \
                     exchanges matched, {} wire discrepancies. Operations: {summary}.\n\n\
                     | Operation | State | Notes |\n| --- | --- | --- |\n",
                    manifest.service,
                    manifest.api_version,
                    evidence.cassettes,
                    evidence.matched_exchanges,
                    evidence.target_exchanges,
                    evidence.wire_discrepancies,
                ));
                for operation in &manifest.operations {
                    out.push_str(&format!(
                        "| {} | `{}` | {} |\n",
                        cell(&operation.name),
                        operation.state,
                        cell(&operation.notes)
                    ));
                }
            }
            Ok(out)
        }
    }
}

pub fn export(format: ConformanceFormat, directory: Option<&Path>) -> Result<ExitCode, AppError> {
    let manifests = load(directory)?;
    validate(&manifests)?;
    println!("{}", render(&manifests, format)?.trim_end());
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(state: &str, matched: u64) -> Manifest {
        serde_json::from_value(serde_json::json!({
            "service": "secrets",
            "api_version": "2025-07-01",
            "live_azure_evidence": {
                "cassettes": 1, "matched_exchanges": matched,
                "target_exchanges": 4, "wire_discrepancies": 0
            },
            "operations": [{"name": "Get | Secret", "state": state, "notes": "a\nb"}]
        }))
        .unwrap()
    }

    #[test]
    fn built_in_manifests_validate_and_render() {
        let manifests = load(None).unwrap();
        assert_eq!(manifests.len(), 3);
        validate(&manifests).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&render(&manifests, ConformanceFormat::Json).unwrap()).unwrap();
        assert_eq!(json["services"].as_array().unwrap().len(), 3);
        let markdown = render(&manifests, ConformanceFormat::Markdown).unwrap();
        assert!(markdown.contains("## secrets (`api-version` 2025-07-01)"));
    }

    #[test]
    fn exact_without_matched_evidence_and_unknown_states_are_rejected() {
        assert!(validate(&[manifest("exact", 0)]).is_err());
        assert!(validate(&[manifest("perfect", 3)]).is_err());
        validate(&[manifest("exact", 3)]).unwrap();
        let markdown = render(&[manifest("compatible", 0)], ConformanceFormat::Markdown).unwrap();
        assert!(
            markdown.contains("| Get \\| Secret | `compatible` | a b |"),
            "{markdown}"
        );
    }
}
