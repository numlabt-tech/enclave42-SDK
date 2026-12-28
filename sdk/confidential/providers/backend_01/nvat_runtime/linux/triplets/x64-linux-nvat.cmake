# Linux x86_64, static libraries, position-independent code.
set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_CMAKE_SYSTEM_NAME Linux)

# curl would otherwise compile in the CA bundle path of the build host
# (/etc/ssl/certs/ca-certificates.crt on Ubuntu), which other distributions
# do not have. With no compiled-in path, curl[openssl] (CURL_CA_FALLBACK)
# uses OpenSSL's default locations under OPENSSLDIR=/etc/ssl: cert.pem and
# the hashed certs/ directory, present on Debian, Ubuntu, RHEL, Fedora,
# Arch and openSUSE. linux_nvattest_finalize.py refuses a binary that still
# carries a distribution-specific CA path.
if(PORT STREQUAL "curl")
    set(VCPKG_CMAKE_CONFIGURE_OPTIONS -DCURL_CA_BUNDLE=none -DCURL_CA_PATH=none)
endif()
