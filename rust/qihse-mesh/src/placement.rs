//! P6: proposal-only CT1/CT2 placement safeguards.
//!
//! Network discovery does NOT establish slot ownership, replica authority,
//! voter membership or fresh CT1 generations. Current QIHSE CT2 transfer
//! receipts and CT1 promotion certificates are authoritative only when
//! independently verified by the native durable-ownership machinery.
//!
//! Nothing in this Rust module performs a CT mutation or can promote a node.

use crate::peer::NodeId;

pub const HASH_SLOT_COUNT: u16 = 16_384;

/// Default-off and intentionally not toggled through a discovery packet,
/// command-line convenience option or self-reported hardware capability.
pub const AUTOMATIC_CT_MUTATIONS: bool = false;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtRole {
    Standalone,
    Primary,
    Successor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    pub measured: bool,
    pub usable_ram_bytes: u64,
    pub free_disk_bytes: u64,
    pub existing_data_bytes: u64,
    pub reserved_disk_bytes: u64,
    pub current_load_pct: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementHost {
    pub id: NodeId,
    pub role: CtRole,
    pub generation: u64,
    pub connected: bool,
    pub capacity: Capacity,
    /// Separate standalone owners claiming every slot must not be merged
    /// just because the nodes become reachable.
    pub solo_all_slots: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotRange {
    start: u16,
    end: u16,
}
impl SlotRange {
    pub fn new(start: u16, end: u16) -> Option<Self> {
        if start <= end && end < HASH_SLOT_COUNT {
            Some(Self { start, end })
        } else {
            None
        }
    }
    pub fn first(self) -> u16 {
        self.start
    }
    pub fn last(self) -> u16 {
        self.end
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveEstimate {
    pub data_bytes: u64,
    pub write_log_budget_bytes: u64,
    pub required_ram_bytes: u64,
    pub existing_source_successor_healthy: bool,
    pub target_successor_healthy: bool,
    pub source_owner_responding: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementDeny {
    DifferentNodeRequired,
    IndependentSoloOwners,
    WrongRole,
    MissingCapacityEvidence,
    SourceUnavailable,
    MissingSuccessor,
    InsufficientDisk,
    InsufficientRam,
    OverloadedTarget,
    InvalidEpoch,
    InvalidRange,
}
/// An ESTIMATE ONLY; not a token to hand to CLUSTER CT2 TRANSFER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementProposal {
    pub source: NodeId,
    pub target: NodeId,
    pub range: SlotRange,
    pub observed_source_generation: u64,
    pub observed_target_generation: u64,
    pub estimated_bytes: u64,
    pub estimated_additional_ram: u64,
}
pub fn propose_ct2(
    source: PlacementHost,
    target: PlacementHost,
    range: SlotRange,
    estimate: MoveEstimate,
) -> Result<PlacementProposal, PlacementDeny> {
    if source.id == target.id {
        return Err(PlacementDeny::DifferentNodeRequired);
    }
    if source.solo_all_slots || target.solo_all_slots {
        return Err(PlacementDeny::IndependentSoloOwners);
    }
    if source.role != CtRole::Primary || target.role != CtRole::Primary {
        return Err(PlacementDeny::WrongRole);
    }
    if !source.connected || !target.connected || !estimate.source_owner_responding {
        return Err(PlacementDeny::SourceUnavailable);
    }
    if !estimate.existing_source_successor_healthy || !estimate.target_successor_healthy {
        return Err(PlacementDeny::MissingSuccessor);
    }
    if source.generation == 0 || target.generation == 0 {
        return Err(PlacementDeny::InvalidEpoch);
    }
    if !source.capacity.measured
        || !target.capacity.measured
        || estimate.data_bytes == 0
        || estimate.write_log_budget_bytes == 0
    {
        return Err(PlacementDeny::MissingCapacityEvidence);
    }
    let need_disk = estimate
        .data_bytes
        .checked_mul(2)
        .and_then(|v| v.checked_add(estimate.write_log_budget_bytes))
        .and_then(|v| v.checked_add(target.capacity.reserved_disk_bytes))
        .ok_or(PlacementDeny::InsufficientDisk)?;
    if target.capacity.free_disk_bytes < need_disk {
        return Err(PlacementDeny::InsufficientDisk);
    }
    if target.capacity.usable_ram_bytes < estimate.required_ram_bytes {
        return Err(PlacementDeny::InsufficientRam);
    }
    if target.capacity.current_load_pct > 80 {
        return Err(PlacementDeny::OverloadedTarget);
    }
    Ok(PlacementProposal {
        source: source.id,
        target: target.id,
        range,
        observed_source_generation: source.generation,
        observed_target_generation: target.generation,
        estimated_bytes: estimate.data_bytes,
        estimated_additional_ram: estimate.required_ram_bytes,
    })
}

/// A discovery-driven failure or split-brain NEVER promotes a CT1 successor.
/// Real promotion requires the existing C quorum-authorized decision,
/// generation/listener recovery, durable QCP2 receipt and replacement replica
/// coverage. This API deliberately has no "execute" method.
pub fn automatic_ct1_promotion_permitted() -> bool {
    AUTOMATIC_CT_MUTATIONS
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cap() -> Capacity {
        Capacity {
            measured: true,
            usable_ram_bytes: 16_000,
            free_disk_bytes: 100_000,
            existing_data_bytes: 20_000,
            reserved_disk_bytes: 5_000,
            current_load_pct: 10,
        }
    }
    fn host(id: u8) -> PlacementHost {
        PlacementHost {
            id: NodeId::new([id; 16]).unwrap(),
            role: CtRole::Primary,
            generation: 9,
            connected: true,
            capacity: cap(),
            solo_all_slots: false,
        }
    }
    fn estimate() -> MoveEstimate {
        MoveEstimate {
            data_bytes: 10_000,
            write_log_budget_bytes: 10_000,
            required_ram_bytes: 10_000,
            source_owner_responding: true,
            existing_source_successor_healthy: true,
            target_successor_healthy: true,
        }
    }
    #[test]
    fn proposal_only_never_enables_auto_ct() {
        let p = propose_ct2(
            host(1),
            host(2),
            SlotRange::new(0, 100).unwrap(),
            estimate(),
        )
        .unwrap();
        assert_eq!(p.range.last(), 100);
        assert!(!automatic_ct1_promotion_permitted());
    }
    #[test]
    fn reject_independent_solos_and_missing_redundancy() {
        let mut a = host(1);
        a.solo_all_slots = true;
        assert_eq!(
            propose_ct2(a, host(2), SlotRange::new(0, 1).unwrap(), estimate()),
            Err(PlacementDeny::IndependentSoloOwners)
        );
        let mut e = estimate();
        e.target_successor_healthy = false;
        assert_eq!(
            propose_ct2(host(1), host(2), SlotRange::new(0, 1).unwrap(), e),
            Err(PlacementDeny::MissingSuccessor)
        );
    }
    #[test]
    fn reject_unmeasured_capacity_and_overflow() {
        let mut b = host(2);
        b.capacity.measured = false;
        assert_eq!(
            propose_ct2(host(1), b, SlotRange::new(0, 1).unwrap(), estimate()),
            Err(PlacementDeny::MissingCapacityEvidence)
        );
        let mut e = estimate();
        e.data_bytes = u64::MAX;
        assert_eq!(
            propose_ct2(host(1), host(2), SlotRange::new(0, 1).unwrap(), e),
            Err(PlacementDeny::InsufficientDisk)
        );
        assert!(SlotRange::new(0, 16_384).is_none());
    }
    #[test]
    fn reject_target_out_of_space_and_overloaded() {
        let mut b = host(2);
        b.capacity.free_disk_bytes = 1;
        assert_eq!(
            propose_ct2(host(1), b, SlotRange::new(0, 1).unwrap(), estimate()),
            Err(PlacementDeny::InsufficientDisk)
        );
        let mut b = host(2);
        b.capacity.current_load_pct = 90;
        assert_eq!(
            propose_ct2(host(1), b, SlotRange::new(0, 1).unwrap(), estimate()),
            Err(PlacementDeny::OverloadedTarget)
        );
    }
}
