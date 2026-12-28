"""CI-only tool (never imported by the installed enclave42 package or
run at customer install time): re-binds a wheel's bundled
native_manifest.json to whatever the dcap_runtime binary actually is
INSIDE THE FINAL WHEEL, after any platform repair/post-processing tool
(auditwheel on Linux, delocate on macOS, delvewheel on Windows) has had
a chance to touch it -- AND regenerates a standards-correct
.dist-info/RECORD for the whole wheel in the same operation, using the
real, standard `wheel` package's own `unpack`/`pack` commands rather
than a hand-rolled zip rewrite.

Why `wheel unpack`/`wheel pack`, not raw zipfile surgery: a wheel's
RECORD lists a secure hash and size for every other member. Rewriting
one member's bytes in place leaves every consumer that checks RECORD --
`wheel unpack` itself, security scanners, future stricter pip versions
-- looking at a self-inconsistent archive. Observed behavior on a
throwaway test wheel:
  - `pip install` on a wheel whose RECORD no longer matches its
    content installs it anyway, silently, so a clean-install test
    (which only proves "it imports") would not catch a stale RECORD;
  - `wheel unpack` on the same tampered wheel immediately reports
    "Hash mismatch for file '...'", so the standard tool enforces the
    property we need;
  - `wheel pack` on an edited unpacked directory recomputes RECORD
    from the actual on-disk bytes and preserves the original wheel's
    filename and WHEEL-metadata Tag line exactly, even for a non-pure
    (platform-tagged) wheel.
This tool therefore does no hashing or zip-writing of its own for
anything except the one manifest file's own sha256 field -- RECORD
itself is entirely `wheel pack`'s responsibility, not reimplemented
here.

Usage: python regenerate_manifest_after_repair.py <wheel_path> <target_name>
Exits non-zero (fails the CI job) if: the named target's binary or
manifest is missing from the wheel, the wheel's OWN pre-existing RECORD
is already inconsistent (caught by `wheel unpack` itself, before this
tool changes anything), or repacking fails for any reason. Never
silently skips, never leaves a stale RECORD in place.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

NATIVE_PREFIX = "confidential/providers/backend_01/native"


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: regenerate_manifest_after_repair.py <wheel_path> <target_name>", file=sys.stderr)
        return 2

    wheel_path = Path(sys.argv[1]).resolve()
    target_name = sys.argv[2]

    if not wheel_path.is_file():
        print(f"ERROR: {wheel_path} does not exist", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="enclave42-wheel-repack-") as tmp_str:
        tmp = Path(tmp_str)
        unpack_dir = tmp / "unpacked"

        # `wheel unpack` validates the wheel's OWN pre-existing RECORD
        # as a side effect of extracting it -- if the platform repair
        # tool (auditwheel/delocate/delvewheel) somehow produced a
        # self-inconsistent wheel, this fails right here, before this
        # tool's own manifest edit ever happens.
        unpack_result = subprocess.run(
            [sys.executable, "-m", "wheel", "unpack", str(wheel_path), "--dest", str(unpack_dir)],
            capture_output=True,
            text=True,
        )
        if unpack_result.returncode != 0:
            print(f"ERROR: `wheel unpack` failed (pre-existing RECORD invalid?): {unpack_result.stdout}{unpack_result.stderr}", file=sys.stderr)
            return 1

        extracted_dirs = [p for p in unpack_dir.iterdir() if p.is_dir()]
        if len(extracted_dirs) != 1:
            print(f"ERROR: expected exactly one extracted directory under {unpack_dir}, found {len(extracted_dirs)}", file=sys.stderr)
            return 1
        extracted_dir = extracted_dirs[0]

        manifest_path = extracted_dir / NATIVE_PREFIX / target_name / "native_manifest.json"
        if not manifest_path.is_file():
            print(f"ERROR: {manifest_path} not found in unpacked wheel", file=sys.stderr)
            return 1
        manifest = json.loads(manifest_path.read_text("utf-8"))

        binary_path = extracted_dir / NATIVE_PREFIX / target_name / manifest["binary_filename"]
        if not binary_path.is_file():
            print(f"ERROR: {binary_path} (named by its own manifest) not found in unpacked wheel", file=sys.stderr)
            return 1

        binary_bytes = binary_path.read_bytes()
        final_sha256 = hashlib.sha256(binary_bytes).hexdigest()
        changed = final_sha256 != manifest["sha256"]
        manifest["sha256"] = final_sha256
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        # `wheel pack` recomputes RECORD from the ACTUAL on-disk bytes
        # of every member, including the manifest file we just edited
        # -- this is the only place a hash gets written for the final
        # wheel, and it is `wheel`'s own, not reimplemented here.
        repack_dir = tmp / "repacked"
        repack_dir.mkdir()
        pack_result = subprocess.run(
            [sys.executable, "-m", "wheel", "pack", str(extracted_dir), "--dest-dir", str(repack_dir)],
            capture_output=True,
            text=True,
        )
        if pack_result.returncode != 0:
            print(f"ERROR: `wheel pack` failed: {pack_result.stdout}{pack_result.stderr}", file=sys.stderr)
            return 1

        repacked_wheels = list(repack_dir.glob("*.whl"))
        if len(repacked_wheels) != 1:
            print(f"ERROR: expected exactly one repacked wheel, found {len(repacked_wheels)}", file=sys.stderr)
            return 1

        # Overwrite the original path -- `wheel pack` preserves the
        # original filename exactly (same name/version/tag in and
        # out), so this is
        # the same file the caller already knows about, not a rename.
        shutil.move(str(repacked_wheels[0]), str(wheel_path))

    print(f"MANIFEST_BINARY_CHANGED_DURING_REPAIR={'YES' if changed else 'NO'}")
    print(f"FINAL_MANIFEST_SHA256={final_sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
