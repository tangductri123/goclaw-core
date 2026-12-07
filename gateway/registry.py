"""Gateway atom registry; Fable 5 core remains untouched."""
from __future__ import annotations

from typing import Type

from gateway.atoms.base_runner import BaseAtomRunner
from gateway.atoms.librarian.atom_10_memory_compactor_runner import Atom10MemoryCompactorRunner
from gateway.atoms.resource.atom_12_resource_allocator_runner import Atom12ResourceAllocatorRunner
from gateway.atoms.strategist.atom_11_market_hypothesis_runner import Atom11MarketHypothesisRunner

from gateway.team3.runners import Atom13Runner, Atom14Runner, Atom15Runner

from gateway.atoms.recon.atom_05_anomaly_signal_recon import (
    Atom05AnomalySignalReconRunner,
)
from gateway.atoms.referees.atom_35_access_controller import AccessController


ATOM_REGISTRY: dict[str, Type[BaseAtomRunner]] = {
    "atom_01_signal_recon": BaseAtomRunner,
    "atom_02_social_sentiment_recon": BaseAtomRunner,
    "atom_03_competitor_pricing_recon": BaseAtomRunner,
    "atom_04_repo_ecosystem_recon": BaseAtomRunner,
    "atom_05_anomaly_signal_recon": Atom05AnomalySignalReconRunner,
    "atom_06_librarian_indexer": BaseAtomRunner,
    "atom_10_memory_compactor": Atom10MemoryCompactorRunner,
    "atom_11_market_hypothesis": Atom11MarketHypothesisRunner,
    "atom_12_resource_allocator": Atom12ResourceAllocatorRunner,
    "atom_13": Atom13Runner,
    "atom_14": Atom14Runner,
    "atom_15": Atom15Runner,
    "atom_16_risk_pessimist": BaseAtomRunner,
    "atom_20_consensus_arbiter": BaseAtomRunner,
    "atom_21_code_builder": BaseAtomRunner,
    "atom_26_incident_sentinel": BaseAtomRunner,
    "atom_27_rollback_commander": BaseAtomRunner,
    "atom_30_fable5_error_logger": BaseAtomRunner,
    "atom_31_secret_leak_gatekeeper": BaseAtomRunner,
    "atom_34_pii_privacy_officer": BaseAtomRunner,
    "atom_35_capability_fencing_auditor": AccessController,
    "atom_36_ceo_daily_dispatcher": BaseAtomRunner,
    "atom_37_hitl_mutation_gatekeeper": BaseAtomRunner,
}
