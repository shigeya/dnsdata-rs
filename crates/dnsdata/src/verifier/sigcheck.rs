//! Signature checks and the chain steps that hold them.

use super::events::StepKind;
use super::{SigCheck, ValidationResult, Verifier, ZoneStep};
use crate::dnssec::SigResult;

/// The per-RRSIG results over `name` as [`SigCheck`]s.
pub(super) fn sig_checks(name: &str, results: &[SigResult]) -> Vec<SigCheck> {
    results
        .iter()
        .map(|r| SigCheck {
            name: name.to_string(),
            rr_type: r.rrsig.type_covered,
            key_tag: r.rrsig.key_tag,
            algorithm: r.rrsig.algorithm,
            signer: r.rrsig.signer.clone(),
            inception: r.rrsig.inception,
            expiration: r.rrsig.expire,
            result: r.status,
        })
        .collect()
}

impl Verifier {
    /// Puts `step` into the chain. A step for the same zone added by an
    /// earlier hop is kept, and only the checks it lacks are appended to
    /// it, so walking a zone again adds nothing twice.
    pub(super) fn add_step(&self, result: &mut ValidationResult, mut step: ZoneStep) {
        let checks = std::mem::take(&mut step.signatures);
        let i = match result.chain.iter().position(|s| s.zone == step.zone) {
            Some(i) => i,
            None => {
                self.emit(StepKind::Zone, &step.zone, String::new);
                result.chain.push(step);
                result.chain.len() - 1
            }
        };
        self.add_sigs(result, i, checks);
    }

    /// Appends `checks` to the chain step of `zone`, which the walk has
    /// already added.
    pub(super) fn add_zone_sigs(
        &self,
        result: &mut ValidationResult,
        zone: &str,
        checks: Vec<SigCheck>,
    ) {
        self.add_step(
            result,
            ZoneStep {
                zone: zone.to_string(),
                signatures: checks,
                ..ZoneStep::default()
            },
        );
    }

    /// Appends to `result.chain[i]` each check it does not hold yet,
    /// reporting each as a [`StepKind::Sig`] event.
    fn add_sigs(&self, result: &mut ValidationResult, i: usize, checks: Vec<SigCheck>) {
        for c in checks {
            let step = &mut result.chain[i];
            if step.signatures.contains(&c) {
                continue;
            }
            self.emit_sig(&step.zone, &c);
            step.signatures.push(c);
        }
    }
}
