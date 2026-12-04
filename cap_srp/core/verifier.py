"""
CAP-SRP Verification Module

This module provides verification functionality for CAP-SRP event logs:
1. Completeness Verification - ensures ATTEMPTS = GENERATIONS + DENIALS + ERRORS
2. Chain Verification - ensures hash chain integrity
3. Signature Verification - verifies Ed25519 signatures
4. Merkle Proof Verification - verifies inclusion proofs

For a closed set of recorded attempts, the expected relationship is:
    COUNT(GEN_ATTEMPT) = COUNT(GEN) + COUNT(GEN_DENY) + COUNT(GEN_ERROR)

This module checks supplied records only. Equal counts alone do not prove
completeness; attempt-ID matching is also required. A mismatch may reflect
pending work or a time-window boundary, not fraud. Independent completeness
requires authenticated external commitments and batch-scope verification,
which this module does not perform. Pre-measurement drops are undetectable.

Usage:
    >>> from cap_srp.core.verifier import CompletenessVerifier, ChainVerifier
    >>> 
    >>> # Verify completeness
    >>> completeness_verifier = CompletenessVerifier()
    >>> result = completeness_verifier.verify(events)
    >>> print(f"Complete: {result.is_valid}")
    >>> 
    >>> # Verify chain integrity and signatures with a separately trusted key
    >>> chain_verifier = ChainVerifier(trusted_public_key)
    >>> result = chain_verifier.verify(events)
    >>> print(f"Chain intact: {result.is_valid}")
"""

from dataclasses import dataclass, field
import base64
import binascii
from typing import List, Optional, Dict, Set, Tuple
from datetime import datetime

from cap_srp.core.events import (
    CAPEvent,
    EventType,
    RiskCategory,
    GenerationAttempt,
    GenerationSuccess,
    GenerationDenial,
    GenerationError,
    hash_data
)
from cap_srp.core.signer import Ed25519Signer
from cap_srp.core.merkle import MerkleTree, InclusionProof


@dataclass
class CompletenessResult:
    """
    Result of a completeness verification.
    
    Attributes:
        is_valid: True if the completeness invariant holds
        total_attempts: Number of GEN_ATTEMPT events
        total_generations: Number of GEN events
        total_denials: Number of GEN_DENY events
        total_errors: Number of GEN_ERROR events
        pending_attempts: Attempt IDs without corresponding outcomes
        orphan_outcomes: Outcome IDs without corresponding attempts
        error_message: Description of any issues found
    """
    is_valid: bool
    total_attempts: int = 0
    total_generations: int = 0
    total_denials: int = 0
    total_errors: int = 0
    pending_attempts: List[str] = field(default_factory=list)
    orphan_outcomes: List[str] = field(default_factory=list)
    duplicate_outcomes: List[str] = field(default_factory=list)
    error_message: Optional[str] = None
    duplicate_event_ids: List[str] = field(default_factory=list)
    session_mismatches: List[str] = field(default_factory=list)
    outcomes_before_attempt: List[str] = field(default_factory=list)
    
    @property
    def total_outcomes(self) -> int:
        """Total number of outcome events (GEN + DENY + ERROR)."""
        return self.total_generations + self.total_denials + self.total_errors
    
    @property
    def denial_rate(self) -> float:
        """Rate of denials among completed attempts."""
        if self.total_outcomes == 0:
            return 0.0
        return self.total_denials / self.total_outcomes
    
    def to_dict(self) -> dict:
        return {
            "is_valid": self.is_valid,
            "total_attempts": self.total_attempts,
            "total_generations": self.total_generations,
            "total_denials": self.total_denials,
            "total_errors": self.total_errors,
            "total_outcomes": self.total_outcomes,
            "pending_attempts": len(self.pending_attempts),
            "orphan_outcomes": len(self.orphan_outcomes),
            "duplicate_outcomes": len(self.duplicate_outcomes),
            "duplicate_event_ids": len(self.duplicate_event_ids),
            "session_mismatches": len(self.session_mismatches),
            "outcomes_before_attempt": len(self.outcomes_before_attempt),
            "denial_rate": self.denial_rate,
            "error_message": self.error_message
        }


@dataclass
class ChainVerificationResult:
    """
    Result of a hash chain verification.
    
    Attributes:
        is_valid: True if the entire chain is valid
        events_verified: Number of events successfully verified
        first_invalid_index: Index of first invalid event (if any)
        error_message: Description of any issues found
        invalid_hashes: List of (index, expected, actual) tuples for invalid hashes
        invalid_signatures: List of indices with invalid signatures
    """
    is_valid: bool
    events_verified: int = 0
    first_invalid_index: Optional[int] = None
    error_message: Optional[str] = None
    invalid_hashes: List[Tuple[int, str, str]] = field(default_factory=list)
    invalid_signatures: List[int] = field(default_factory=list)
    signature_status: str = "NOT_CHECKED"
    
    def to_dict(self) -> dict:
        return {
            "is_valid": self.is_valid,
            "events_verified": self.events_verified,
            "first_invalid_index": self.first_invalid_index,
            "error_message": self.error_message,
            "invalid_hash_count": len(self.invalid_hashes),
            "invalid_signature_count": len(self.invalid_signatures),
            "signature_status": self.signature_status
        }


class CompletenessVerifier:
    """
    Verifies the Completeness Invariant for CAP-SRP event logs.
    
    The Completeness Invariant states:
        COUNT(GEN_ATTEMPT) = COUNT(GEN) + COUNT(GEN_DENY) + COUNT(GEN_ERROR)
    
    This is verified by:
    1. Counting all GEN_ATTEMPT events
    2. Counting all outcome events (GEN, GEN_DENY, GEN_ERROR)
    3. Matching each outcome to its corresponding attempt
    4. Identifying any orphan outcomes or pending attempts
    5. Checking unique event IDs, session equality and supplied-record order
    """
    
    def verify(self, events: List[CAPEvent]) -> CompletenessResult:
        """
        Verify the completeness invariant for a list of events.
        
        Args:
            events: List of CAP events to verify
            
        Returns:
            CompletenessResult: Detailed verification result
        """
        # The supplied sequence is record order, not an authenticated clock.
        # Match by unique attempt ID and require the same declared session.
        # Empty sessions are retained for compatibility when both are empty.
        attempts: Dict[str, Tuple[int, CAPEvent]] = {}
        outcomes: Dict[str, List[Tuple[int, CAPEvent]]] = {}
        seen: Set[str] = set()
        duplicate_ids: Set[str] = set()
        generations = denials = errors = total_attempts = 0

        for index, event in enumerate(events):
            if event.event_id in seen:
                duplicate_ids.add(event.event_id)
            seen.add(event.event_id)
            if event.event_type == EventType.GEN_ATTEMPT:
                total_attempts += 1
                attempts.setdefault(event.event_id, (index, event))
                continue
            if event.event_type == EventType.GEN:
                generations += 1
            elif event.event_type == EventType.GEN_DENY:
                denials += 1
            elif event.event_type == EventType.GEN_ERROR:
                errors += 1
            else:
                continue
            outcomes.setdefault(event.attempt_id, []).append((index, event))

        orphan_outcomes = sorted(set(outcomes) - set(attempts))
        pending_attempts = sorted(set(attempts) - set(outcomes))
        duplicate_outcomes = sorted(aid for aid, items in outcomes.items() if len(items) > 1)
        session_mismatches = []
        outcomes_before_attempt = []
        for aid, items in outcomes.items():
            if aid not in attempts:
                continue
            attempt_index, attempt = attempts[aid]
            for outcome_index, outcome in items:
                if outcome.session_id != attempt.session_id:
                    session_mismatches.append(outcome.event_id)
                if outcome_index <= attempt_index:
                    outcomes_before_attempt.append(outcome.event_id)

        total_outcomes = generations + denials + errors
        issues = []
        if total_attempts != total_outcomes:
            issues.append(f"Count mismatch: {total_attempts} attempts vs {total_outcomes} outcomes")
        for items, label in (
            (orphan_outcomes, "orphan outcomes"),
            (duplicate_outcomes, "duplicate outcomes"),
            (pending_attempts, "pending attempts"),
            (duplicate_ids, "duplicate event IDs"),
            (session_mismatches, "session mismatches"),
            (outcomes_before_attempt, "outcomes before attempt in supplied record order"),
        ):
            if items:
                issues.append(f"{len(items)} {label} found")

        return CompletenessResult(
            is_valid=not issues,
            total_attempts=total_attempts,
            total_generations=generations,
            total_denials=denials,
            total_errors=errors,
            pending_attempts=pending_attempts,
            orphan_outcomes=orphan_outcomes,
            duplicate_outcomes=duplicate_outcomes,
            error_message="; ".join(issues) if issues else None,
            duplicate_event_ids=sorted(duplicate_ids),
            session_mismatches=sorted(session_mismatches),
            outcomes_before_attempt=sorted(outcomes_before_attempt),
        )

    def verify_window(
        self,
        events: List[CAPEvent],
        start_time: datetime,
        end_time: datetime
    ) -> CompletenessResult:
        """
        Check the supplied records whose timestamps fall within an inclusive window.

        A pair crossing the window boundary is pending/orphan in this subset,
        not proof of fraud or omission. This does not authenticate timestamps,
        establish a closed batch, or check completeness outside the subset.
        
        Args:
            events: List of all events
            start_time: Start of the verification window
            end_time: End of the verification window
            
        Returns:
            CompletenessResult: Verification result for the window
        """
        # Filter events by timestamp
        filtered_events = []
        for event in events:
            event_time = datetime.fromisoformat(event.timestamp.replace('Z', '+00:00'))
            if start_time <= event_time <= end_time:
                filtered_events.append(event)
        
        return self.verify(filtered_events)


class ChainVerifier:
    """
    Verifies the hash chain integrity of CAP-SRP event logs.
    
    Verification includes:
    1. Hash continuity - each event's previous_hash matches prior event's current_hash
    2. Hash correctness - each event's current_hash is correctly computed
    3. Signature validity - each event's signature is valid for its hash
    """
    
    def __init__(self, public_key: Optional[str] = None):
        """
        Initialize the chain verifier.
        
        Args:
            public_key: Base64-encoded public key for signature verification.
                       Required when signature verification is requested; missing keys fail closed.
        """
        self._public_key = public_key
    
    def verify(
        self,
        events: List[CAPEvent],
        verify_signatures: bool = True
    ) -> ChainVerificationResult:
        """
        Verify the hash chain integrity.
        
        Args:
            events: List of events to verify (must be in order)
            verify_signatures: Whether to verify Ed25519 signatures
            
        Returns:
            ChainVerificationResult: Detailed verification result
        """
        if not events:
            return ChainVerificationResult(is_valid=False, events_verified=0,
                error_message="No events to verify", signature_status="NOT_CHECKED")

        def decode_b64(value, length):
            if not isinstance(value, str) or len(value) > 128:
                raise ValueError("Invalid base64")
            decoded = base64.b64decode(value, validate=True)
            if len(decoded) != length or base64.b64encode(decoded).decode('ascii') != value:
                raise ValueError("Noncanonical base64 or incorrect byte length")
            return decoded

        public_key = None
        if verify_signatures:
            try:
                public_key = decode_b64(self._public_key, 32)
            except (ValueError, TypeError, binascii.Error):
                pass

        invalid_hashes = []
        invalid_signatures = []
        previous_hash = ""
        
        for i, event in enumerate(events):
            # Verify previous_hash chain link
            if event.previous_hash != previous_hash:
                invalid_hashes.append((
                    i,
                    f"Expected previous_hash: {previous_hash[:16]}...",
                    f"Got: {event.previous_hash[:16]}..." if event.previous_hash else "empty"
                ))
            
            # Verify current_hash computation
            computed_hash = event.compute_hash()
            if event.current_hash != computed_hash:
                invalid_hashes.append((
                    i,
                    f"Expected hash: {computed_hash[:16]}...",
                    f"Got: {event.current_hash[:16]}..."
                ))
            
            # Requested verification never skips missing/unsupported signatures.
            if verify_signatures and public_key is not None:
                try:
                    if not isinstance(event.signature, str):
                        raise ValueError("Missing signature")
                    algorithm, encoded = event.signature.split(':')
                    if algorithm != 'ed25519':
                        raise ValueError("Unsupported signature algorithm")
                    signature = decode_b64(encoded, 64)
                    result = Ed25519Signer.verify_with_public_key(
                        event.current_hash.encode('utf-8'), signature, public_key)
                    if not result.is_valid:
                        invalid_signatures.append(i)
                except (ValueError, TypeError, AttributeError, binascii.Error):
                    invalid_signatures.append(i)

            # Update previous hash for next iteration
            previous_hash = event.current_hash
        
        signature_status = ("NOT_CHECKED" if not verify_signatures else
            "INDETERMINATE" if public_key is None else
            "INVALID" if invalid_signatures else "VALID")
        is_valid = (not invalid_hashes and not invalid_signatures and
                    signature_status != "INDETERMINATE")

        error_message = None
        if not is_valid:
            issues = []
            if invalid_hashes:
                issues.append(f"{len(invalid_hashes)} invalid hashes")
            if invalid_signatures:
                issues.append(f"{len(invalid_signatures)} missing, unsupported or invalid signatures")
            if signature_status == "INDETERMINATE":
                issues.append("Signature verification requires a valid, separately trusted public key")
            error_message = "; ".join(issues)
        
        return ChainVerificationResult(
            is_valid=is_valid,
            events_verified=len(events),
            first_invalid_index=min([item[0] for item in invalid_hashes] + invalid_signatures,
                                    default=None),
            error_message=error_message,
            invalid_hashes=invalid_hashes,
            invalid_signatures=invalid_signatures,
            signature_status=signature_status
        )


class MerkleVerifier:
    """
    Verifies Merkle proofs for CAP-SRP events.
    """
    
    @staticmethod
    def verify_inclusion(
        event_hash: str,
        proof: InclusionProof,
        expected_root: str
    ) -> bool:
        """
        Verify that an event is included in the Merkle tree.
        
        Args:
            event_hash: Hash of the event to verify
            proof: Inclusion proof from the logger
            expected_root: Expected Merkle root
            
        Returns:
            bool: True if the proof is valid
        """
        return MerkleTree.verify_inclusion_proof(event_hash, proof, expected_root)
    
    @staticmethod
    def verify_event_inclusion(
        event: CAPEvent,
        proof: InclusionProof,
        expected_root: str
    ) -> bool:
        """
        Verify that a specific event is included in the Merkle tree.
        
        Args:
            event: The event to verify
            proof: Inclusion proof for the event
            expected_root: Expected Merkle root
            
        Returns:
            bool: True if the event is validly included
        """
        # First verify the event's hash matches the proof's leaf hash
        computed_hash = event.compute_hash()
        if computed_hash != event.current_hash:
            return False
        
        # Then verify the Merkle proof
        return MerkleTree.verify_inclusion_proof(
            event.current_hash,
            proof,
            expected_root
        )


@dataclass
class FullVerificationResult:
    """
    Result of a complete verification (completeness + chain + optional Merkle).
    """
    is_valid: bool
    completeness: CompletenessResult
    chain: ChainVerificationResult
    merkle_root_valid: Optional[bool] = None
    error_message: Optional[str] = None
    
    def to_dict(self) -> dict:
        return {
            "is_valid": self.is_valid,
            "completeness": self.completeness.to_dict(),
            "chain": self.chain.to_dict(),
            "merkle_root_valid": self.merkle_root_valid,
            "error_message": self.error_message
        }


def full_verification(
    events: List[CAPEvent],
    public_key: Optional[str] = None,
    expected_merkle_root: Optional[str] = None
) -> FullVerificationResult:
    """
    Perform complete verification of a CAP-SRP event log.
    
    This combines:
    1. Completeness verification
    2. Hash chain verification
    3. Required signature verification (missing key is INDETERMINATE)
    4. Merkle root verification (if expected root provided)
    
    Args:
        events: List of events to verify
        public_key: Base64 public key from a separately trusted source; absence fails closed
        expected_merkle_root: Optional expected Merkle root to verify against
        
    Returns:
        FullVerificationResult: Complete verification results
    """
    # Completeness verification
    completeness_verifier = CompletenessVerifier()
    completeness_result = completeness_verifier.verify(events)
    
    # Chain verification
    chain_verifier = ChainVerifier(public_key)
    chain_result = chain_verifier.verify(events, verify_signatures=True)
    
    # Merkle root verification (if expected root provided)
    merkle_root_valid = None
    if expected_merkle_root is not None:
        tree = MerkleTree()
        for event in events:
            tree.add_leaf(event.current_hash)
        merkle_root_valid = (tree.root == expected_merkle_root)
    
    # Overall validity
    is_valid = completeness_result.is_valid and chain_result.is_valid
    if merkle_root_valid is not None:
        is_valid = is_valid and merkle_root_valid
    
    error_message = None
    if not is_valid:
        issues = []
        if not completeness_result.is_valid:
            issues.append(f"Completeness: {completeness_result.error_message}")
        if not chain_result.is_valid:
            issues.append(f"Chain: {chain_result.error_message}")
        if merkle_root_valid is False:
            issues.append("Merkle root mismatch")
        error_message = " | ".join(issues)
    
    return FullVerificationResult(
        is_valid=is_valid,
        completeness=completeness_result,
        chain=chain_result,
        merkle_root_valid=merkle_root_valid,
        error_message=error_message
    )
