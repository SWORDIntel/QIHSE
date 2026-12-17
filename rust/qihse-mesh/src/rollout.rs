//! P7: explicit staged rollout/rollback policy.
//!
//! Pure decision engine only: a caller must independently validate all
//! evidence and deliberately deploy a reviewed binary. The Rust library
//! never changes systemd units, firewalls, passwords, CT ownership or data.
//! Rollback stops mesh *participation*, not a committed CT2 migration.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Disabled = 0,
    ObserveOnly = 1,
    VerifyPeers = 2,
    MembershipObserve = 3,
    ScopedReconciliation = 4,
}
#[derive(Debug, Clone, Copy, Default)]
pub struct Gates {
    pub source_pinned: bool,
    pub rust_unit_passed: bool,
    pub full_qihse_suite_passed: bool,
    pub no_data_loss_backups: bool,
    pub bounded_multicast_drill: bool,
    pub native_mtls_pqc_verified: bool,
    pub crl_revocation_drill: bool,
    pub app_ack_and_identity_binding: bool,
    pub current_durable_grants: bool,
    pub qualified_consensus_policy: bool,
    pub classified_data_negative_test: bool,
    pub checksum_crash_resume_drill: bool,
    pub partition_isolation_drill: bool,
    pub operator_cleared_canary: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionRefusal {
    CannotSkipStages,
    TestsNotVerified,
    UnverifiedTransport,
    IncompleteMembership,
    UnsafeReplication,
    ManualCanaryApprovalRequired,
}
pub struct Rollout {
    stage: Stage,
}
impl Default for Rollout {
    fn default() -> Self {
        Self::new()
    }
}
impl Rollout {
    pub fn new() -> Self {
        Self {
            stage: Stage::Disabled,
        }
    }
    pub fn stage(&self) -> Stage {
        self.stage
    }
    /// Fail closed: a caller cannot force an active stage without preceding
    /// acceptance evidence. This is advisory, NOT a live config override.
    pub fn transition(&mut self, next: Stage, g: &Gates) -> Result<(), TransitionRefusal> {
        if next == Stage::Disabled {
            self.stage = Stage::Disabled;
            return Ok(());
        }
        if (next as u8) != (self.stage as u8) + 1 {
            return Err(TransitionRefusal::CannotSkipStages);
        }
        if !g.source_pinned
            || !g.rust_unit_passed
            || !g.full_qihse_suite_passed
            || !g.no_data_loss_backups
        {
            return Err(TransitionRefusal::TestsNotVerified);
        }
        match next {
            Stage::Disabled => unreachable!(),
            Stage::ObserveOnly => {
                if !g.bounded_multicast_drill {
                    return Err(TransitionRefusal::TestsNotVerified);
                }
            }
            Stage::VerifyPeers => {
                if !g.native_mtls_pqc_verified
                    || !g.crl_revocation_drill
                    || !g.app_ack_and_identity_binding
                {
                    return Err(TransitionRefusal::UnverifiedTransport);
                }
            }
            Stage::MembershipObserve => {
                if !g.current_durable_grants || !g.qualified_consensus_policy {
                    return Err(TransitionRefusal::IncompleteMembership);
                }
            }
            Stage::ScopedReconciliation => {
                if !g.classified_data_negative_test
                    || !g.checksum_crash_resume_drill
                    || !g.partition_isolation_drill
                {
                    return Err(TransitionRefusal::UnsafeReplication);
                }
                if !g.operator_cleared_canary {
                    return Err(TransitionRefusal::ManualCanaryApprovalRequired);
                }
            }
        }
        self.stage = next;
        Ok(())
    }
    pub fn local_database_unaffected(&self) -> bool {
        true
    }
    pub fn automatic_slot_ownership_enabled(&self) -> bool {
        false
    }
    pub fn automatic_ct1_promotion_enabled(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn all() -> Gates {
        Gates {
            source_pinned: true,
            rust_unit_passed: true,
            full_qihse_suite_passed: true,
            no_data_loss_backups: true,
            bounded_multicast_drill: true,
            native_mtls_pqc_verified: true,
            crl_revocation_drill: true,
            app_ack_and_identity_binding: true,
            current_durable_grants: true,
            qualified_consensus_policy: true,
            classified_data_negative_test: true,
            checksum_crash_resume_drill: true,
            partition_isolation_drill: true,
            operator_cleared_canary: true,
        }
    }
    #[test]
    fn no_skip_or_soft_security_bypass() {
        let mut rollout = Rollout::new();
        assert_eq!(
            rollout.transition(Stage::ScopedReconciliation, &all()),
            Err(TransitionRefusal::CannotSkipStages)
        );
        assert_eq!(
            rollout.transition(Stage::ObserveOnly, &Gates::default()),
            Err(TransitionRefusal::TestsNotVerified)
        );
        assert_eq!(rollout.stage(), Stage::Disabled);
        rollout.transition(Stage::ObserveOnly, &all()).unwrap();
        let mut g = all();
        g.crl_revocation_drill = false;
        assert_eq!(
            rollout.transition(Stage::VerifyPeers, &g),
            Err(TransitionRefusal::UnverifiedTransport)
        );
        assert_eq!(rollout.stage(), Stage::ObserveOnly);
    }
    #[test]
    fn rollback_never_carries_ct_authority() {
        let mut rollout = Rollout::new();
        let evidence = all();
        for stage in [
            Stage::ObserveOnly,
            Stage::VerifyPeers,
            Stage::MembershipObserve,
            Stage::ScopedReconciliation,
        ] {
            rollout.transition(stage, &evidence).unwrap();
            assert!(rollout.local_database_unaffected());
            assert!(!rollout.automatic_slot_ownership_enabled());
        }
        rollout
            .transition(Stage::Disabled, &Gates::default())
            .unwrap();
        assert_eq!(rollout.stage(), Stage::Disabled);
        assert!(!rollout.automatic_ct1_promotion_enabled());
    }
}
