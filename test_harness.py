import os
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

    for filename in sorted(test_files):
        full_path = os.path.join(test_dir, filename)
        print("=" * 80)
        print(f"TEST FILE: {filename}")
        print("=" * 80)

        # Run your analyzer as a subprocess
        result = subprocess.run(
            [sys.executable, "detect_tainted_input.py", full_path],
            capture_output=True,
            text=True
        )

        output = result.stdout.strip()
        if output:
            print(output)
        else:
            print("(no taint detected)")

        print("\n")

if __name__ == "__main__":
    run_tests()
