import os
import shutil
import subprocess
import sys

def run_tests(test_dir="tests"):
    if not os.path.isdir(test_dir):
        print(f"Test directory '{test_dir}' not found.")
        return

    test_files = [
        f for f in os.listdir(test_dir)
        if f.endswith(".py")
    ]

    if not test_files:
        print("No test files found.")
        return

    print(f"Running taint analyzer on {len(test_files)} test files...\n")

    os.makedirs("tests/outputs", exist_ok=True)

    for filename in sorted(test_files):
        full_path = os.path.join(test_dir, filename)
        output_path = os.path.join(test_dir, "outputs", filename)
        shutil.copyfile(full_path, output_path)

        print("=" * 80)
        print(f"TEST FILE: {filename}")
        print("=" * 80)

        # Run your analyzer as a subprocess
        result = subprocess.run(
            [sys.executable, "taint_analyzer.py", output_path],
            capture_output=True,
            text=True
        )

        with open(output_path, "r", encoding="utf-8") as f:
            print(f.read())

        print("\n")

if __name__ == "__main__":
    run_tests()
