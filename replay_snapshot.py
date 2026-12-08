"""Replay candidate admission and selected device jobs from local JSON.

Run python replay_snapshot.py scheduler.json. The scenario contains seeds,
previous_inventory, neighbor_advertisements, and a job_files object mapping
IP addresses to JSON paths relative to the scenario. Each admission carries
an address and reference. Neighbor entries also supply observer, line and
protocol. A seed or previous-inventory entry can be admitted without a saved
job. Only a supplied successful, logged-in observer expands its recorded
advertisements. The queue processes each canonical IP once, in FIFO order.

replay_snapshot(scenario, jobs) operates entirely in memory with a mapping
from IP to job objects. load_snapshot(path) reads those objects from disk.
"""

import argparse
from collections import defaultdict, deque
from ipaddress import ip_address
import json
from pathlib import Path

if __package__:
    from .device_discovery import replay_job
else:
    from device_discovery import replay_job


POLICY = (
    "Teaching reconstruction: process seeds then prior-inventory addresses in FIFO order. "
    "Expand the saved advertisements of each completed, logged-in observer. "
    "Process each address once and retain its admission evidence. "
    "The source material does not establish the historical queue order or enqueueing observer."
)


def _ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ip_address(value.strip()))
    except ValueError:
        return None


def _objects(scenario, key):
    records = scenario.get(key, [])
    if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
        raise ValueError(f"{key} must be an array of objects")
    return records


def _job_map(jobs, snapshot_id):
    if not isinstance(jobs, dict):
        raise ValueError("jobs must map IP addresses to job objects")
    by_ip = {}
    for key, job in jobs.items():
        address = _ip(key)
        if not address or not isinstance(job, dict) or _ip(job.get("target")) != address:
            raise ValueError(f"Saved job target does not match its key {key!r}")
        if address in by_ip:
            raise ValueError(f"Repeated job for address {address}")
        provenance = job.get("provenance", {})
        if not isinstance(provenance, dict):
            raise ValueError(f"Job provenance must be an object for {address}")
        job_snapshot = provenance.get("snapshot_id")
        if snapshot_id and job_snapshot and job_snapshot != snapshot_id:
            raise ValueError(f"Job for {address} belongs to a different snapshot")
        by_ip[address] = job
    return by_ip


def replay_snapshot(scenario, jobs):
    """Return candidates in replay order, their evidence, and invalid admissions."""
    if not isinstance(scenario, dict):
        raise ValueError("The snapshot scenario must be a JSON object")
    snapshot_id = scenario.get("snapshot_id")
    saved = _job_map(jobs, snapshot_id)
    files = scenario.get("job_files", {})
    if not isinstance(files, dict):
        raise ValueError("job_files must map IP addresses to relative filenames")
    references = {_ip(key): value for key, value in files.items()}
    pending = deque()
    candidates = {}
    skipped = []
    by_observer = defaultdict(list)

    def admit(source, row):
        receipt = {**row, "source": source}
        address = _ip(row.get("address"))
        if not address:
            skipped.append({"admission": receipt, "reason": "missing or invalid candidate IP"})
            return
        if address not in candidates:
            candidates[address] = {"address": address, "admission_sources": [], "admissions": []}
            pending.append(address)
        entry = candidates[address]
        if source not in entry["admission_sources"]:
            entry["admission_sources"].append(source)
        if receipt not in entry["admissions"]:
            entry["admissions"].append(receipt)

    for row in _objects(scenario, "seeds"):
        admit("seed", row)
    for row in _objects(scenario, "previous_inventory"):
        admit("previous_inventory", row)
    for row in _objects(scenario, "neighbor_advertisements"):
        observer = _ip(row.get("observer"))
        if not observer:
            skipped.append({"admission": {**row, "source": "neighbor"}, "reason": "missing or invalid observer IP"})
        else:
            by_observer[observer].append(row)

    while pending:
        address = pending.popleft()
        entry = candidates[address]
        job = saved.get(address)
        entry["job_reference"] = references.get(address) if job else None
        if job is None:
            entry.update(status="unobserved", identity=None, recorded_origin=None, job_id=None)
            continue
        result = replay_job(job)
        entry.update(status=result["status"], identity=result["identity"],
                     recorded_origin=job.get("origin"), job_id=job.get("id"))
        if job.get("job_status") == "ok" and job.get("logged_in") is True:
            for row in by_observer[address]:
                admit("neighbor", row)
    return {"snapshot_id": snapshot_id, "policy": POLICY, "candidates": list(candidates.values()), "skipped": skipped}


def load_snapshot(path):
    """Read a scenario and its explicitly listed JSON files under the scenario directory."""
    path = Path(path).resolve()
    scenario = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(scenario, dict) or not isinstance(scenario.get("job_files"), dict):
        raise ValueError("The scenario requires a job_files object")
    jobs = {}
    for key, filename in scenario["job_files"].items():
        if not isinstance(filename, str) or not filename:
            raise ValueError(f"Missing local job filename for {key}")
        relative = Path(filename)
        child = (path.parent / relative).resolve()
        if relative.is_absolute() or child.suffix.lower() != ".json" or path.parent not in child.parents:
            raise ValueError(f"Job reference for {key} must be a local JSON file under the scenario directory")
        jobs[key] = json.loads(child.read_text(encoding="utf-8"))
    return scenario, jobs


def main():
    parser = argparse.ArgumentParser(description="Replay a local snapshot scenario in FIFO order.")
    parser.add_argument("scenario", type=Path, help="JSON scenario and its relative saved job references")
    args = parser.parse_args()
    try:
        scenario, jobs = load_snapshot(args.scenario)
        result = replay_snapshot(scenario, jobs)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Cannot replay snapshot: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
