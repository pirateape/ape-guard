//! Reads random data as the output of each scanner, which can quote the scanned code
#![no_main]
#![allow(dead_code, unfulfilled_lint_expectations)]

// ApeGuard is a program, not a library, so its modules are included here
#[path = "../../src/find/mod.rs"]
mod find;
#[path = "../../src/scanner/mod.rs"]
mod scanner;

use libfuzzer_sys::fuzz_target;
use scanner::trivy::{Trivy, TrivyMode};
use scanner::Scanner;

fuzz_target!(|data: &[u8]| {
    // The first byte picks the scanner
    let Some((pick, output)) = data.split_first() else {
        return;
    };
    let trivy = |mode| Box::new(Trivy::with_mode_and_binary(mode, None));
    let scanner: Box<dyn Scanner> = match pick % 14 {
        0 => Box::new(scanner::gitleaks::Gitleaks::with_binary(None)),
        1 => Box::new(scanner::trufflehog::Trufflehog::with_binary(None)),
        2 => Box::new(scanner::semgrep::Semgrep::with_binary(None)),
        3 => trivy(TrivyMode::Vuln),
        4 => trivy(TrivyMode::Secret),
        5 => trivy(TrivyMode::Misconfig),
        6 => Box::new(scanner::container::ContainerScanner::new("image", None)),
        7 => Box::new(scanner::dast::DastScanner::new("https://example.com")),
        8 => Box::new(scanner::checkov::Checkov::with_binary(None)),
        9 => Box::new(scanner::syft::Syft::with_binary(None)),
        10 => Box::new(scanner::terraform::TerraformScanner::with_binary(None)),
        11 => Box::new(scanner::betterleaks::Betterleaks::with_binary(None)),
        12 => Box::new(scanner::zizmor::Zizmor::with_binary(None)),
        _ => Box::new(scanner::osv::OsvScanner::with_binary(None)),
    };
    if let Ok(findings) = scanner.parse_output(output) {
        for finding in findings {
            finding.without_secret_text();
        }
    }
});
