#!/usr/bin/env python3
"""Generate network inventories and infer initial-setup jumps from management links."""
import csv
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from tools import cli_args, exec_trace, inventory_subset as inv

def main():
    parser = cli_args.create_parser(description=__doc__)
    parser.add_argument("--input-file", type=Path, default=HERE / "activate-project" / inv.MASTER,
                        help="设备总表，默认使用活动项目的 02-devices_config.csv")
    parser.add_argument("--output-types", default=",".join(inv.NETWORK_TYPES),
                        help="逗号分隔，默认全部：" + ",".join(inv.NETWORK_TYPES))
    args = parser.parse_args()
    exec_trace.activate_for_script_cli(__file__, project_hint=args.input_file.parent)
    try:
        outputs = inv.refresh_classifications(args.input_file, args.output_types.split(","))
    except (OSError, ValueError, csv.Error) as exc:
        parser.error(f"{args.input_file}: {exc}")
    for path in outputs.values():
        print(f"[OK] {path}")


if __name__ == "__main__":
    main()
