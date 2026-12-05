import json
import sys
from pathlib import Path

from analyzer import analyze_log_text

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_FILE = BASE_DIR / "sample_attack.log"


def main() -> None:
    log_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_LOG_FILE
    if not log_path.exists():
        print(f"Error: Log file not found at {log_path}")
        sys.exit(1)

    log_text = log_path.read_text(encoding="utf-8", errors="replace")

    try:
        result = analyze_log_text(log_text)
    except Exception as exc:
        print(f"Error analyzing logs: {exc}")
        sys.exit(1)

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
