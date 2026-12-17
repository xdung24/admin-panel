#!/usr/bin/env python3
from pathlib import Path
import subprocess

TEST_DIR = Path(__file__).resolve().parent
TESTS = [
    "test_admin_panel_health.py",
    "test_admin_panel_projects.py",
    "test_admin_panel_auth.py",
    "test_admin_panel_secrets.py",
    "test_admin_panel_api.py",
    "test_admin_panel_storage.py",
]


def main() -> None:
    for test in TESTS:
        subprocess.run(["python3", str(TEST_DIR / test)], check=True)
    print("All Server integration tests passed.")


if __name__ == "__main__":
    main()
