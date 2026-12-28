# nvattest patches

`0001-enclave42-bounded-http-and-caches.patch` (sha256
`d472ed6d889fc11643913efb95e4ea35a79d329b41bb951abb1a33108a20a667`) applies
cleanly (`git apply --check`) to NVIDIA/attestation-sdk
`9d12801cea8a198ea0f29640dfaf8a4017c841c5` and touches only
`nv-attestation-cli/src/attest.cpp` and `nvattest_types.h`. libnvat is unmodified.

# Linux x86_64 (`nvattest`)

Linux uses the same two patches, at the same pinned commit. As on macOS, 0002
only contributes its platform-neutral parts there.

The binary is produced by CI, from source, on every run (steps tagged
`Linux nvattest`):
1. `ci/windows_nvattest_source.py pins` / `apply`: the same pins and patches
   as Windows. `linux/vcpkg.json` must repeat the Windows `builtin-baseline`
   (`pins` refuses a mismatch).
2. `linux/build-nvattest.sh <src> <build>`: vcpkg triplet `x64-linux-nvat`
   (all libraries static), `-static-libstdc++ -static-libgcc`. curl is built
   without a compiled-in CA bundle or CA path, so TLS trust comes from
   OpenSSL's defaults under `/etc/ssl` instead of the build host's layout.
3. `ci/linux_nvattest_finalize.py <binary>`: parses the ELF headers; refuses
   any shared library outside a short glibc/libgcc list, an RPATH or RUNPATH,
   an unexpected interpreter, a glibc symbol version above 2.34, or a
   distribution-specific CA path; checks `nvattest version`; writes
   `native/linux_x86_64/nvattest` and `nvat_manifest.json`, seals
   `LINUX_NVATTEST_SHA256` in `packaged_nvattest.py` and prints the SHA-256
   in the job summary.
4. `ci/licenses/generate_native_library_notices.py` regenerates
   `NATIVE_LIBRARY_NOTICES.txt` from that build; CI fails if it differs from
   the committed file.
5. The final wheel (tagged `manylinux_2_34_x86_64`, nothing vendored) and the
   installed wheel (`nvattest version`) are checked against that seal.

# Windows x86_64 (`nvattest.exe`)

`0002-windows-port.patch` (sha256
`e5641cabdd37120d5651052d011c30050296e536f825701b6d4af73223842a81`) applies on
top of 0001, at the same pinned commit. It contains only the Windows port:
an MSVC build block, `platform_compat.h` for the POSIX calls, TLS trust from
the Windows certificate store (libcurl with OpenSSL has no default CA bundle
there; peer and host checks stay on), and two fixes that
matter on Windows: `encode_base64` output size (heap overflow, also fixed
upstream later) and `readFileIntoString` in binary mode (text mode stops at
byte 0x1A).

The Windows binary is produced by CI, from source, on every run
(`.github/workflows/enclave42-sdk-wheels.yml`, steps tagged `Windows nvattest`):
1. `ci/windows_nvattest_source.py pins`: NVIDIA commit from
   `EXPECTED["source_commit"]`, vcpkg commit from `windows/vcpkg.json`.
2. `ci/windows_nvattest_source.py apply`: clean checkout at the pinned commit,
   both patch hashes checked (LF line endings), then `git apply`.
3. `windows/build-nvattest.cmd`: static `/MT` build (vcpkg triplet
   `x64-windows-static`, Rust with `+crt-static`).
4. `ci/windows_nvattest_finalize.py`: refuses any non-system DLL import, checks
   `nvattest.exe version`, writes `native/windows_x86_64/nvattest.exe` and
   `nvat_manifest.json`, seals `WINDOWS_NVATTEST_SHA256` in
   `packaged_nvattest.py` and prints the SHA-256 in the job summary.
5. The final wheel (after delvewheel) and the installed wheel are checked
   against that seal.

The SHA-256 changes whenever the runner's compiler changes: the seal is per
build, not a constant pinned in the repository.

# macOS arm64 / x86_64 (`nvattest`)

macOS uses the same two patches, at the same pinned commit, with no third one.
On macOS, 0002 only contributes its platform-neutral parts: the
`encode_base64` fix, binary-mode `readFileIntoString`, and the CMake change
that skips `install(EXPORT nvatTargets)` when `BUILD_SHARED_LIBS` is off
(without it a static build fails at configure time). Its Windows parts are
behind `_WIN32` / `MSVC` and inert. Static builds with this recipe were checked
against NVIDIA's sample evidence: macOS verdicts and claims match Linux.

Like Windows, the binaries are produced by CI, from source, on every run
(steps tagged `macOS nvattest`):
1. `ci/windows_nvattest_source.py pins` / `apply`: the same pins and patches
   as Windows. `macos/vcpkg.json` must repeat the Windows `builtin-baseline`
   (`pins` refuses a mismatch), so both platforms build the same dependency
   versions.
2. `macos/build-nvattest.sh <src> <build> <macos_arm64|macos_x86_64>`: vcpkg
   triplets `arm64-osx-nvat` (minimum macOS 11.0) or `x64-osx-nvat`
   (minimum macOS 10.15), both static; one thin binary per architecture;
   ad-hoc code signature (`codesign --sign -`), required on Apple Silicon.
3. `ci/macos_nvattest_finalize.py <binary> <target>`: parses the Mach-O
   header; refuses a fat binary, the wrong architecture, any library outside
   `/usr/lib/` and `/System/Library/`, a minimum macOS above the target's
   floor, or a missing signature; on the runner, checks `codesign --verify
   --strict` and `nvattest version`; writes `native/<target>/nvattest` and
   `nvat_manifest.json`, seals `MACOS_NVATTEST_SHA256` in
   `packaged_nvattest.py` and prints the SHA-256 in the job summary.
4. The raw wheel (architecture gate), the final wheel (after delocate) and the
   installed wheel (`codesign --verify`, `nvattest version`) are checked
   against that seal.

The wheel's macOS platform tag follows the highest minimum version of its
binaries, so the `macos_x86_64` wheel is tagged at least `macosx_10_15`.
