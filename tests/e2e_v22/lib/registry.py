"""Test registry and metadata contracts for HarnessFS v2.2 E2E tests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Set

VALID_TIERS: Set[int] = {1, 2, 3, 4}
VALID_HW_TIERS: Set[str] = {"T0", "T1", "T2", "T2+"}
VALID_FEATURES: Set[str] = {f"F{i}" for i in range(1, 10)}

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_BAD_ARGS = 2
EXIT_UNQUALIFIED_ENV = 77


@dataclass(frozen=True)
class E2ETestCase:
    """Single opaque-box E2E test case specification."""

    id: str
    tier: int
    hw_tier: str
    feature: str
    title: str
    fn: Callable[..., Optional[int]]
    module: str = ""

    def __post_init__(self) -> None:
        if not self.id or not isinstance(self.id, str):
            raise ValueError(f"Invalid test id: {self.id!r}")
        if self.tier not in VALID_TIERS:
            raise ValueError(f"Test {self.id}: tier {self.tier!r} not in {sorted(VALID_TIERS)}")
        if self.hw_tier not in VALID_HW_TIERS:
            raise ValueError(
                f"Test {self.id}: hw_tier {self.hw_tier!r} not in {sorted(VALID_HW_TIERS)}"
            )
        if self.feature not in VALID_FEATURES:
            raise ValueError(
                f"Test {self.id}: feature {self.feature!r} not in {sorted(VALID_FEATURES)}"
            )
        if not self.title or not isinstance(self.title, str):
            raise ValueError(f"Test {self.id}: title must be a non-empty string")
        if not callable(self.fn):
            raise ValueError(f"Test {self.id}: fn must be callable")


class TestRegistry:
    """Collection of E2E test cases with duplicate-ID enforcement and filtering."""

    def __init__(self) -> None:
        self._cases: List[E2ETestCase] = []
        self._ids: Set[str] = set()

    def register(self, case: E2ETestCase) -> None:
        if not isinstance(case, E2ETestCase):
            raise TypeError(f"Expected E2ETestCase, got {type(case).__name__}")
        if case.id in self._ids:
            raise ValueError(f"Duplicate E2E test id registered: {case.id}")
        self._ids.add(case.id)
        self._cases.append(case)

    def add(
        self,
        id: str,
        tier: int,
        hw_tier: str,
        feature: str,
        title: str,
        fn: Callable[..., Optional[int]],
        module: str = "",
    ) -> E2ETestCase:
        case = E2ETestCase(
            id=id,
            tier=tier,
            hw_tier=hw_tier,
            feature=feature,
            title=title,
            fn=fn,
            module=module,
        )
        self.register(case)
        return case

    def cases(self) -> List[E2ETestCase]:
        return list(self._cases)

    def ids(self) -> Set[str]:
        return set(self._ids)

    def count(self) -> int:
        return len(self._cases)

    def __len__(self) -> int:
        return len(self._cases)

    def filter(
        self,
        *,
        tier: Optional[int] = None,
        hw_tiers: Optional[Iterable[str]] = None,
        features: Optional[Iterable[str]] = None,
        t0_only: bool = False,
    ) -> List[E2ETestCase]:
        if tier is not None and tier not in VALID_TIERS:
            raise ValueError(f"Invalid tier filter: {tier!r}")
        hw_set: Optional[Set[str]] = None
        if hw_tiers is not None:
            hw_set = set(hw_tiers)
            invalid_hw = hw_set - VALID_HW_TIERS
            if invalid_hw:
                raise ValueError(f"Invalid hw_tiers filter: {sorted(invalid_hw)}")
        if t0_only:
            hw_set = {"T0"} if hw_set is None else (hw_set & {"T0"})

        feat_set: Optional[Set[str]] = None
        if features is not None:
            feat_set = set(features)
            invalid_f = feat_set - VALID_FEATURES
            if invalid_f:
                raise ValueError(f"Invalid features filter: {sorted(invalid_f)}")

        out: List[E2ETestCase] = []
        for c in self._cases:
            if tier is not None and c.tier != tier:
                continue
            if hw_set is not None and c.hw_tier not in hw_set:
                continue
            if feat_set is not None and c.feature not in feat_set:
                continue
            out.append(c)
        return out
