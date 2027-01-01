@echo off
rem Builds nvattest.exe (NVIDIA attestation SDK CLI) for windows_x86_64.
rem
rem Fully static (/MT): the result depends only on Windows system DLLs, so the
rem wheel needs no Visual C++ redistributable and delvewheel has nothing to vendor.
rem
rem Usage: build-nvattest.cmd <nvidia-source-dir> <build-dir>
rem   <nvidia-source-dir>: NVIDIA/attestation-sdk at the pinned commit, with
rem   ..\patches\0001-*.patch and ..\patches\0002-windows-port.patch applied.
rem Requires: VCPKG_ROOT (vcpkg checkout at vcpkg.json's builtin-baseline),
rem Visual Studio 2022 C++ build tools, CMake, Ninja, and the pinned Rust
rem toolchain on PATH (regorus, a dependency of the NVIDIA SDK, is Rust).

setlocal
set "SRC=%~1"
set "OUT=%~2"
if "%SRC%"=="" goto usage
if "%OUT%"=="" goto usage
if "%VCPKG_ROOT%"=="" (
  echo VCPKG_ROOT is not set
  exit /b 1
)
set "HERE=%~dp0"
set TRIPLET=x64-windows-static

set VSDIR=
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if "%VSDIR%"=="" (
  echo Visual Studio C++ build tools not found
  exit /b 1
)
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1

set "VCPKG_INSTALLED=%OUT%\vcpkg_installed"
"%VCPKG_ROOT%\vcpkg.exe" install --triplet %TRIPLET% --x-manifest-root="%HERE%." --x-install-root="%VCPKG_INSTALLED%" || exit /b 1

rem The Rust part (regorus) must use the same static C runtime as the C/C++ code.
set "RUSTFLAGS=-C target-feature=+crt-static"
set "PKG_CONFIG_PATH=%VCPKG_INSTALLED%\%TRIPLET%\lib\pkgconfig"

rem NVIDIA's CMakeLists declare cmake_minimum_required(VERSION 3.11), which leaves
rem policy CMP0091 unset: CMake would then ignore CMAKE_MSVC_RUNTIME_LIBRARY and
rem compile with /MD. CMAKE_POLICY_DEFAULT_CMP0091=NEW makes /MT effective.
rem windows_nvattest_finalize.py refuses the binary if any /MD import remains.

cmake -S "%SRC%\nv-attestation-cli" -B "%OUT%" -G Ninja ^
  --compile-no-warning-as-error ^
  -DCMAKE_BUILD_TYPE=Release ^
  -DCMAKE_TOOLCHAIN_FILE="%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake" ^
  -DVCPKG_TARGET_TRIPLET=%TRIPLET% ^
  -DVCPKG_INSTALLED_DIR="%VCPKG_INSTALLED%" ^
  -DVCPKG_MANIFEST_MODE=OFF ^
  -DCMAKE_POLICY_DEFAULT_CMP0091=NEW ^
  -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded ^
  -DPKG_CONFIG_EXECUTABLE="%VCPKG_INSTALLED%\%TRIPLET%\tools\pkgconf\pkgconf.exe" ^
  -DUSE_SYSTEM_DEPS=ON ^
  -DBUILD_SHARED_LIBS=OFF ^
  -DBUILD_TESTING=OFF || exit /b 1
rem regorus ships no Cargo.lock: without this pinned one, cargo would link the
rem newest crate versions of the day instead of the reviewed set listed in
rem NATIVE_LIBRARY_NOTICES.txt. The build must not change it.
set "REGORUS_LOCK=%HERE%..\regorus\Cargo.lock"
set "REGORUS_FFI=%OUT%\_deps\regorus-src\bindings\ffi"
if not exist "%REGORUS_FFI%\Cargo.toml" (
  echo regorus FFI source not found: %REGORUS_FFI%
  exit /b 1
)
copy /Y "%REGORUS_LOCK%" "%REGORUS_FFI%\Cargo.lock" >nul || exit /b 1
cmake --build "%OUT%" --target nvattest || exit /b 1
fc /B "%REGORUS_LOCK%" "%REGORUS_FFI%\Cargo.lock" >nul || (
  echo regorus Cargo.lock changed during the build
  exit /b 1
)

"%OUT%\nvattest.exe" version || exit /b 1
exit /b 0

:usage
echo Usage: %~nx0 ^<nvidia-source-dir^> ^<build-dir^>
exit /b 2
