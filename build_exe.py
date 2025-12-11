#!/usr/bin/env python3
"""
Build script to create a standalone executable for Printer IP Scanner.
Requires PyInstaller: pip install pyinstaller
"""

import subprocess
import sys
import os


def build():
    """Build the executable using PyInstaller."""

    # PyInstaller command with options
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile",                    # Single executable file
        "--windowed",                   # No console window (GUI app)
        "--name", "PrinterScanner",     # Output executable name
        "--clean",                      # Clean cache before building
        "printer_scanner.py"
    ]

    print("Building Printer Scanner executable...")
    print(f"Running: {' '.join(cmd)}\n")

    try:
        subprocess.run(cmd, check=True)
        print("\n" + "=" * 50)
        print("Build complete!")
        print("Executable location: dist/PrinterScanner.exe")
        print("=" * 50)
    except subprocess.CalledProcessError as e:
        print(f"Build failed with error: {e}")
        sys.exit(1)
    except FileNotFoundError:
        print("PyInstaller not found. Install it with:")
        print("  pip install pyinstaller")
        sys.exit(1)


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    build()
