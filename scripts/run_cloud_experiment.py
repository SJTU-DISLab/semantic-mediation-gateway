from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from intent_gateway.cloud_experiment import CloudExperiment, CloudExperimentError


def print_json(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the gated Alibaba Cloud multi-host experiment lifecycle.")
    parser.add_argument(
        "stage",
        choices=(
            "audit",
            "plan",
            "provision",
            "diagnose",
            "stage",
            "smoke",
            "run-performance",
            "collect-performance",
            "run-faults",
            "collect-faults",
            "retry-faults",
            "recover-fault-race",
            "analyze",
            "cleanup",
        ),
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--owner", default=os.environ.get("USERNAME", "research"))
    parser.add_argument("--project-wide", action="store_true")
    parser.add_argument("--plan-sha")
    parser.add_argument("--admin-cidr")
    args = parser.parse_args()
    experiment = CloudExperiment(ROOT, args.run_id, region=args.region, owner=args.owner)
    try:
        if args.stage == "audit":
            result = experiment.audit(project_wide=args.project_wide)
        elif args.stage == "plan":
            result = experiment.plan()
        elif args.stage == "provision":
            if not args.plan_sha or not args.admin_cidr:
                parser.error("provision requires --plan-sha and --admin-cidr")
            result = experiment.provision(args.plan_sha, args.admin_cidr)
        elif args.stage == "diagnose":
            result = experiment.diagnose()
        elif args.stage == "stage":
            result = experiment.stage()
        elif args.stage in {
            "smoke",
            "run-performance",
            "collect-performance",
            "run-faults",
            "collect-faults",
            "retry-faults",
            "recover-fault-race",
            "analyze",
        }:
            method = getattr(experiment, args.stage.replace("-", "_"))
            result = method()
        else:
            result = experiment.cleanup()
    except CloudExperimentError as exc:
        raise SystemExit(str(exc)) from exc
    print_json(result)


if __name__ == "__main__":
    main()
