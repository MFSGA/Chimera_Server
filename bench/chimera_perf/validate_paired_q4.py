#!/usr/bin/env python3
"""Validate a completed five-pair HY2 Q4 Server A/B summary."""

from __future__ import annotations

import argparse
import copy
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any


EXPECTED_SERVER_ORDER = (
    "baseline",
    "candidate",
    "candidate",
    "baseline",
    "baseline",
    "candidate",
    "candidate",
    "baseline",
    "baseline",
    "candidate",
)
EXPECTED_ROUNDS = (1, 1, 2, 2, 3, 3, 4, 4, 5, 5)
EXPECTED_LOADED_SECONDS = 90
EXPECTED_API_RATE_RPS = 40
API_RATE_TOLERANCE = 0.03


class SummaryValidationError(ValueError):
    """Raised when a paired benchmark summary is incomplete or invalid."""


def validate_summary(summary: dict[str, Any]) -> None:
    if not isinstance(summary, dict):
        raise SummaryValidationError("summary root must be a JSON object")

    loaded_seconds = summary.get("loaded_seconds")
    if (
        isinstance(loaded_seconds, bool)
        or not isinstance(loaded_seconds, (int, float))
        or not math.isfinite(loaded_seconds)
        or not math.isclose(loaded_seconds, EXPECTED_LOADED_SECONDS)
    ):
        raise SummaryValidationError("loaded measurement duration does not match the 90-second plan")

    api_description = summary.get("api")
    if not isinstance(api_description, str):
        raise SummaryValidationError("missing API workload metadata")
    rate_match = re.search(r"\b([0-9]+(?:\.[0-9]+)?) requests/s\b", api_description or "")
    if rate_match is None or not math.isclose(float(rate_match.group(1)), EXPECTED_API_RATE_RPS):
        raise SummaryValidationError("API rate metadata does not match the 40 requests/s plan")

    cells = summary.get("cells")
    if not isinstance(cells, list) or len(cells) != len(EXPECTED_SERVER_ORDER):
        raise SummaryValidationError("expected exactly 10 completed cells")

    order = tuple(cell.get("server") for cell in cells)
    if order != EXPECTED_SERVER_ORDER:
        raise SummaryValidationError("cell order does not match the five-pair ABBA plan")

    rounds = tuple(cell.get("round") for cell in cells)
    if rounds != EXPECTED_ROUNDS:
        raise SummaryValidationError("cell round numbers do not match the five-pair plan")

    if Counter(order) != Counter({"baseline": 5, "candidate": 5}):
        raise SummaryValidationError("expected five baseline and five candidate cells")

    for index, cell in enumerate(cells, start=1):
        if cell.get("pool") != "Q4" or cell.get("flows") != 16:
            raise SummaryValidationError(f"cell {index} does not use the expected Q4, 16-flow workload")

        verification = cell.get("verification")
        if not isinstance(verification, dict) or verification.get("full_verify") is not True:
            raise SummaryValidationError(f"cell {index} did not pass full-content verification")

        api = cell.get("api_loaded")
        if not isinstance(api, dict):
            raise SummaryValidationError(f"cell {index} is missing loaded API results")
        if type(api.get("errors")) is not int or api["errors"] != 0:
            raise SummaryValidationError(f"cell {index} has API errors")
        if (
            type(api.get("completed")) is not int
            or type(api.get("scheduled")) is not int
            or api["completed"] <= 0
            or api["scheduled"] <= 0
        ):
            raise SummaryValidationError(f"cell {index} has invalid API request counts")
        if api.get("completed") != api.get("scheduled"):
            raise SummaryValidationError(f"cell {index} has incomplete API results")
        minimum_requests = math.ceil(
            EXPECTED_API_RATE_RPS * loaded_seconds * (1.0 - API_RATE_TOLERANCE)
        )
        if api["scheduled"] < minimum_requests:
            raise SummaryValidationError(f"cell {index} has too few scheduled API requests")

        offered_rps = api.get("offered_rps")
        if (
            isinstance(offered_rps, bool)
            or not isinstance(offered_rps, (int, float))
            or not math.isfinite(offered_rps)
            or not math.isclose(
                offered_rps,
                EXPECTED_API_RATE_RPS,
                rel_tol=API_RATE_TOLERANCE,
            )
        ):
            raise SummaryValidationError(f"cell {index} has an invalid API offered rate")

        latency = api.get("scheduled_to_result_ms")
        if not isinstance(latency, dict):
            raise SummaryValidationError(f"cell {index} is missing loaded API latency percentiles")
        p95 = latency.get("p95")
        p99 = latency.get("p99")
        if any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value <= 0
            for value in (p95, p99)
        ) or p95 > p99:
            raise SummaryValidationError(f"cell {index} has invalid API latency percentiles")

        bulk = cell.get("bulk")
        if not isinstance(bulk, dict):
            raise SummaryValidationError(f"cell {index} is missing bulk transfer results")
        for metric in ("upload_gbps", "download_gbps", "total_gbps"):
            value = bulk.get(metric)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise SummaryValidationError(f"cell {index} has invalid {metric}")
        if not math.isclose(
            bulk["total_gbps"],
            bulk["upload_gbps"] + bulk["download_gbps"],
            rel_tol=1e-9,
            abs_tol=1e-9,
        ):
            raise SummaryValidationError(f"cell {index} has inconsistent total goodput")

    results = summary.get("results")
    if not isinstance(results, dict):
        raise SummaryValidationError("missing aggregated results")
    for server in ("baseline", "candidate"):
        group = results.get(f"fixed/{server}/Q4")
        if not isinstance(group, dict) or group.get("n") != 5:
            raise SummaryValidationError(f"aggregated {server} group does not contain five cells")

    binaries = summary.get("server_binaries")
    if not isinstance(binaries, dict):
        raise SummaryValidationError("missing server binary hashes")
    for name in ("baseline_sha256", "candidate_sha256"):
        if not isinstance(binaries.get(name), str) or not re.fullmatch(r"[0-9a-f]{64}", binaries[name]):
            raise SummaryValidationError(f"missing or invalid {name}")


def _sample_cell(server: str, round_number: int) -> dict[str, Any]:
    return {
        "server": server,
        "round": round_number,
        "pool": "Q4",
        "flows": 16,
        "verification": {"full_verify": True},
        "api_loaded": {
            "errors": 0,
            "completed": 3600,
            "scheduled": 3600,
            "offered_rps": 40.0,
            "scheduled_to_result_ms": {"p95": 12.0, "p99": 20.0},
        },
        "bulk": {"upload_gbps": 6.7, "download_gbps": 7.1, "total_gbps": 13.8},
    }


def _sample_summary() -> dict[str, Any]:
    cells = [
        _sample_cell(server, round_number)
        for round_number, server_order in enumerate(
            (("baseline", "candidate"), ("candidate", "baseline"), ("baseline", "candidate"),
             ("candidate", "baseline"), ("baseline", "candidate")),
            start=1,
        )
        for server in server_order
    ]
    return {
        "cells": cells,
        "loaded_seconds": EXPECTED_LOADED_SECONDS,
        "api": "HTTP/1.1 fixed-arrival 40 requests/s through SOCKS5",
        "results": {f"fixed/{server}/Q4": {"n": 5} for server in ("baseline", "candidate")},
        "server_binaries": {f"{server}_sha256": "a" * 64 for server in ("baseline", "candidate")},
    }


def self_test() -> None:
    valid = _sample_summary()
    validate_summary(valid)

    cases = []

    incomplete = copy.deepcopy(valid)
    incomplete["cells"] = incomplete["cells"][:2]
    cases.append(incomplete)

    wrong_order = copy.deepcopy(valid)
    wrong_order["cells"][0] = _sample_cell("candidate", 1)
    cases.append(wrong_order)

    api_error = copy.deepcopy(valid)
    api_error["cells"][0]["api_loaded"]["errors"] = 1
    cases.append(api_error)

    zero_api = copy.deepcopy(valid)
    zero_api["cells"][0]["api_loaded"].update(
        {"completed": 0, "scheduled": 0, "offered_rps": 0.0}
    )
    cases.append(zero_api)

    bad_latency = copy.deepcopy(valid)
    bad_latency["cells"][0]["api_loaded"]["scheduled_to_result_ms"]["p95"] = math.nan
    cases.append(bad_latency)

    boolean_latency = copy.deepcopy(valid)
    boolean_latency["cells"][0]["api_loaded"]["scheduled_to_result_ms"]["p99"] = True
    cases.append(boolean_latency)

    nan_api_rate = copy.deepcopy(valid)
    nan_api_rate["cells"][0]["api_loaded"]["offered_rps"] = math.nan
    cases.append(nan_api_rate)

    boolean_api_rate = copy.deepcopy(valid)
    boolean_api_rate["cells"][0]["api_loaded"]["offered_rps"] = True
    cases.append(boolean_api_rate)

    nan_goodput = copy.deepcopy(valid)
    nan_goodput["cells"][0]["bulk"]["upload_gbps"] = math.nan
    cases.append(nan_goodput)

    boolean_goodput = copy.deepcopy(valid)
    boolean_goodput["cells"][0]["bulk"]["upload_gbps"] = True
    cases.append(boolean_goodput)

    inconsistent_total = copy.deepcopy(valid)
    inconsistent_total["cells"][0]["bulk"]["total_gbps"] = 14.0
    cases.append(inconsistent_total)

    for case in cases:
        try:
            validate_summary(case)
        except SummaryValidationError:
            continue
        raise AssertionError("invalid sample summary unexpectedly passed validation")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("summary", nargs="?", type=Path, help="paired benchmark summary JSON")
    parser.add_argument("--self-test", action="store_true", help="run validator regression checks")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        print("paired Q4 summary validator self-test passed")
        return 0
    if args.summary is None:
        parser.error("provide a summary JSON path or --self-test")

    try:
        validate_summary(json.loads(args.summary.read_text()))
    except (OSError, json.JSONDecodeError, SummaryValidationError) as error:
        print(f"invalid paired Q4 summary: {error}", file=sys.stderr)
        return 1

    print("valid paired Q4 summary: 10 cells, 5 per server, full-content checks passed, zero API errors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
