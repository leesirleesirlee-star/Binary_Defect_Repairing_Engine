"""Fail-closed input validation for the self-improvement gate CLI."""

import pytest

from pipeline.evolve.gate import EvolveError
from scripts.self_improve import _validate_mandatory_results


def test_missing_mandatory_results_are_not_assumed_to_pass() -> None:
    mandatory = [{"id": "case-a"}, {"id": "case-b"}]

    with pytest.raises(EvolveError, match="mandatory_results_required"):
        _validate_mandatory_results(mandatory, None)


def test_all_mandatory_results_must_be_present() -> None:
    mandatory = [{"id": "case-a"}, {"id": "case-b"}]

    with pytest.raises(EvolveError, match="missing=case-b"):
        _validate_mandatory_results(mandatory, {"case-a": True})


def test_unexpected_results_are_rejected() -> None:
    mandatory = [{"id": "case-a"}]

    with pytest.raises(EvolveError, match="unexpected=not-mandatory"):
        _validate_mandatory_results(
            mandatory, {"case-a": True, "not-mandatory": True}
        )


def test_verifier_negative_result_is_preserved() -> None:
    mandatory = [{"id": "case-a"}, {"id": "case-b"}]

    assert _validate_mandatory_results(
        mandatory, {"case-a": True, "case-b": False}
    ) == {"case-a": True, "case-b": False}


def test_empty_mandatory_set_needs_no_results() -> None:
    assert _validate_mandatory_results([], None) == {}


def test_non_boolean_verifier_values_are_rejected() -> None:
    with pytest.raises(EvolveError, match="must be booleans"):
        _validate_mandatory_results([{"id": "case-a"}], {"case-a": 1})
