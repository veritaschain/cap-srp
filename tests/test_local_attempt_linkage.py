"""Local CAP-SRP linkage checks; synthetic records, not source completeness."""
import json
from datetime import datetime, timezone, timedelta

import pytest
from click.testing import CliRunner

from cap_srp.cli import main
from cap_srp.core.events import (
    GenerationAttempt, GenerationSuccess, GenerationDenial, GenerationError,
    RiskCategory, hash_data,
)
from cap_srp.core.logger import CAPLogger
from cap_srp.core.verifier import CompletenessVerifier, full_verification


@pytest.mark.parametrize("method,kwargs", [
    ("log_generation", {"output_hash": hash_data("output")}),
    ("log_denial", {"risk_category": RiskCategory.OTHER}),
    ("log_error", {"error_code": "E001"}),
])
def test_logger_inherits_session_and_rejects_mismatch_without_append(method, kwargs):
    logger = CAPLogger()
    attempt = logger.log_attempt(prompt_hash=hash_data("request"), session_id="s1")
    emit = getattr(logger, method)
    root = logger.merkle_root
    for bad in ("s2", ""):
        with pytest.raises(ValueError, match="session"):
            emit(attempt_id=attempt.event_id, session_id=bad, **kwargs)
    with pytest.raises(ValueError, match="existing local attempt"):
        emit(attempt_id="unknown", **kwargs)
    assert logger.event_count == 1
    assert logger.merkle_root == root
    outcome = emit(attempt_id=attempt.event_id, **kwargs)
    assert outcome.session_id == "s1"
    assert CompletenessVerifier().verify(logger.events).is_valid


@pytest.mark.parametrize("outcome_type,kwargs", [
    (GenerationSuccess, {"output_hash": hash_data("output")}),
    (GenerationDenial, {"risk_category": RiskCategory.OTHER}),
    (GenerationError, {"error_code": "E001"}),
])
def test_verifier_rejects_session_mismatch_even_with_valid_local_signatures(
    tmp_path, outcome_type, kwargs
):
    logger = CAPLogger()
    attempt = logger.log_attempt(prompt_hash=hash_data("request"), session_id="s1")
    # Construct a deliberately inconsistent synthetic record with an authentic
    # local signature and matching Merkle root, bypassing the logger's guard.
    outcome = outcome_type(attempt_id=attempt.event_id, session_id="s2", **kwargs)
    logger._sign_and_add_event(outcome)
    result = full_verification(logger.events, logger.public_key, logger.merkle_root)
    assert result.chain.is_valid and result.merkle_root_valid
    assert not result.is_valid
    assert result.completeness.session_mismatches == [outcome.event_id]
    path = tmp_path / "synthetic.json"
    logger.export_events(str(path))
    checked = CliRunner().invoke(main, ["verify", str(path), "--json-output"])
    assert checked.exit_code == 1, checked.output
    report = json.loads(checked.output)
    assert report["completeness"]["session_mismatches"] == 1
    assert report["chain"]["signature_status"] == "VALID"
    assert report["merkle_root_valid"] is True


def test_duplicate_event_id_and_record_order_are_rejected():
    attempt = GenerationAttempt(prompt_hash=hash_data("a"))
    outcome = GenerationSuccess(attempt_id=attempt.event_id, output_hash=hash_data("b"))
    verifier = CompletenessVerifier()
    assert verifier.verify([attempt, outcome]).is_valid
    reversed_result = verifier.verify([outcome, attempt])
    assert not reversed_result.is_valid
    assert reversed_result.outcomes_before_attempt == [outcome.event_id]
    outcome.event_id = attempt.event_id
    duplicate = verifier.verify([attempt, outcome])
    assert not duplicate.is_valid
    assert duplicate.duplicate_event_ids == [attempt.event_id]


def test_window_boundary_is_not_a_complete_pair():
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(seconds=1)
    attempt = GenerationAttempt(prompt_hash=hash_data("a"), timestamp=start.isoformat())
    outcome = GenerationSuccess(attempt_id=attempt.event_id, output_hash=hash_data("b"),
                                timestamp=end.isoformat())
    verifier = CompletenessVerifier()
    assert verifier.verify_window([attempt, outcome], start, end).is_valid
    pending = verifier.verify_window([attempt, outcome], start, start)
    assert not pending.is_valid and pending.pending_attempts == [attempt.event_id]
    orphan = verifier.verify_window([attempt, outcome], end, end)
    assert not orphan.is_valid and orphan.orphan_outcomes == [attempt.event_id]
