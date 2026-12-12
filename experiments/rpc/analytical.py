"""Calibrate a bottleneck estimate on development RPC inputs and freeze a dry choice."""

from hashlib import sha256
from itertools import groupby
import json

import numpy as np

from compiler.reassembly.cohort import fragments
from experiments.rpc.catalog import COMPILED_KIND, LOCALITY_FEATURES

COMPILED_CALIBRATION = "rpc-compiled-analytical-calibration-v1"


def _digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _rows(catalog):
    if catalog.get("kind") != COMPILED_KIND or tuple(catalog["feature_names"]) != LOCALITY_FEATURES:
        raise ValueError("expected the generated RPC feature schema")
    rows = {row["id"]: row for row in catalog["candidates"]}
    return rows[catalog["reference_id"]]["features"][6], rows


def _work(count, row):
    owners, _, _, retirement = row["layout"]
    features = row["features"]
    retirements = (features[6] + retirement) // retirement if owners else 0
    return count, features[5], features[6], features[7], retirements


def calibrate(scopes):
    """Use observed development wall per fragment group, with no holdout labels."""
    if len(scopes) < 2:
        raise ValueError("RPC calibration requires multiple development inputs")
    worker, cpus = (scopes[0]["catalog"][key] for key in ("worker_sha256", "cpu_allowance"))
    inputs = set()
    inline, queued = [], []
    for scope in scopes:
        catalog = scope["catalog"]
        input_sha = catalog["input_sha256"]
        if input_sha in inputs or (catalog["worker_sha256"], catalog["cpu_allowance"]) != (worker, cpus):
            raise ValueError("development inputs must be distinct and share the layout contract, worker and CPU allowance")
        inputs.add(input_sha)
        count, rows = _rows(catalog)
        for candidate, throughput in scope["rates"].items():
            if not np.isfinite(throughput) or throughput <= 0:
                raise ValueError("require positive development throughput")
            count, pushes, peak, byte_count, retires = _work(count, rows[candidate])
            elapsed = count * 1e9 / throughput
            if candidate == catalog["reference_id"]:
                inline.append((count, byte_count, elapsed))
            else:
                queued.append((count, pushes, peak, byte_count, retires, elapsed))
    if len(inline) != len(scopes) or not queued:
        raise ValueError("each development scope needs inline and the calibration needs queued measurements")
    count, byte_count, elapsed = np.asarray(inline).T
    byte_per_fragment = byte_count / count
    if np.ptp(byte_per_fragment) == 0:
        raise ValueError("calibration must vary offered payload per fragment")
    fragment_ns, byte_ns = np.linalg.lstsq(
        np.column_stack((np.ones(len(inline)), byte_per_fragment)), elapsed / count, rcond=None,
    )[0]
    if fragment_ns <= 0 or byte_ns <= 0:
        raise ValueError("inline costs are not identifiable as positive components")
    count, pushes, peak, byte_count, retires, elapsed = np.asarray(queued).T
    # search positive costs up to the measured standalone per-fragment cost
    # normalize the fit by elapsed time so each development layout contributes equally
    bound = float(max(row[2] / row[0] for row in inline))
    levels = bound * np.geomspace(1 / 1024, 1, 41)
    issue, publish, retire = np.meshgrid(levels, levels, levels, indexing="ij")
    owner = peak * fragment_ns + byte_count * byte_ns
    best = np.zeros_like(issue)
    for i in range(len(queued)):
        estimate = np.maximum(count[i] * issue + pushes[i] * publish, owner[i] + retires[i] * retire)
        best += np.square(np.log(estimate / elapsed[i]))
    index = np.unravel_index(np.argmin(best), best.shape)
    return dict(kind=COMPILED_CALIBRATION, development_inputs=sorted(inputs), worker_sha256=worker, cpu_allowance=cpus,
                fragment_ns=float(fragment_ns), byte_ns=float(byte_ns), issue_ns=float(issue[index]),
                publish_ns=float(publish[index]), retire_ns=float(retire[index]), preferred_depth=512,
                calibration_sha256=_digest(scopes), queued_rms_log_error=float(np.sqrt(best[index] / len(queued))))


def nominate(catalog, calibration):
    """Rank the entire catalog using only its offered input and the frozen calibration."""
    if (calibration.get("kind") != COMPILED_CALIBRATION or catalog["input_sha256"] in calibration["development_inputs"]
            or catalog["worker_sha256"] != calibration["worker_sha256"]
            or catalog["cpu_allowance"] != calibration["cpu_allowance"]):
        raise ValueError("analytical choice requires a distinct input with the calibrated worker and CPUs")
    estimated = []
    count, rows = _rows(catalog)
    for row in rows.values():
        count, pushes, peak, byte_count, retires = _work(count, row)
        owner = peak * calibration["fragment_ns"] + byte_count * calibration["byte_ns"]
        controller = count * calibration["issue_ns"] + pushes * calibration["publish_ns"]
        queued = row["layout"][0] > 0
        worker = owner + retires * calibration["retire_ns"]
        elapsed = max(controller, worker) if queued else owner
        estimated.append(dict(candidate_id=row["id"], elapsed_ns=elapsed, layout=row["layout"],
                              owner_major=row["owner_major"], controller_ns=controller if queued else 0, worker_ns=worker))
    estimated.sort(key=lambda row: (
        row["elapsed_ns"], abs(row["layout"][1] - calibration["preferred_depth"]),
        row["controller_ns"], row["worker_ns"], row["owner_major"], row["candidate_id"],
    ))
    return dict(kind="rpc-compiled-analytical-choice-v2", catalog_sha256=_digest(catalog),
                calibration_sha256=_digest(calibration), candidate_id=estimated[0]["candidate_id"],
                candidates=estimated)


def nominate_burst(data, catalog, calibration):
    """Choose a four-owner grouped queue from calibrated dry ranks and owner runs."""
    workload_sha256 = sha256(data).hexdigest()
    if workload_sha256 != catalog["input_sha256"]:
        raise ValueError("burst choice requires the exact input used to generate the catalog")
    analytical = nominate(catalog, calibration)
    owners = 4
    grouped = [row for row in analytical["candidates"]
               if row["layout"][0] == owners and row["owner_major"]]
    if not grouped:
        raise ValueError("burst choice requires admitted four-owner grouped layouts")
    runs = groupby(fragments(data), key=lambda fragment: fragment[0] % owners)
    peak_run = max(sum(1 for _ in run) for _, run in runs)
    depths = sorted({row["layout"][1] for row in grouped})
    required = max(peak_run, calibration["preferred_depth"])
    depth = next((value for value in depths if value >= required), depths[-1])
    candidate = next(row["candidate_id"] for row in grouped if row["layout"][1] == depth)
    return dict(kind="rpc-compiled-burst-choice-v1", candidate_id=candidate, depth=depth,
                peak_run=peak_run, workload_sha256=workload_sha256,
                analytical_candidate_id=analytical["candidate_id"],
                calibration_sha256=analytical["calibration_sha256"])
