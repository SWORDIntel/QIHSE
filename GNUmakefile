# QIHSE GNU Make security overlay
#
# GNU make prefers GNUmakefile over Makefile.  Keep the main build definition in
# Makefile, then replace the standalone UWP/TLS translation units with one
# wrapper translation unit.  The wrapper includes the existing implementations
# so the router and protocol logic remain single-source, while allowing the
# public qihse_start_uwp_server() entry point to enforce certificate TLS by
# default.

include Makefile

SRCS := $(filter-out src/spinnaker/qihse_uwp.c src/spinnaker/qihse_uwp_tls.c,$(SRCS))
SRCS += src/spinnaker/qihse_uwp_secure.c

# Makefile's libqihse.so prerequisite list is expanded while it is included,
# before this overlay rewrites SRCS.  Explicitly add the TLS-first wrapper as a
# library prerequisite so the later-expanded link recipe can never reference an
# object that make did not build.
$(LIB_TARGET): src/spinnaker/qihse_uwp_secure.o

# The wrapper includes these implementation files directly, so make must
# rebuild it when either source changes.
src/spinnaker/qihse_uwp_secure.o: src/spinnaker/qihse_uwp_secure.c \
                                  src/spinnaker/qihse_uwp.c \
                                  src/spinnaker/qihse_uwp_tls.c
	$(CC) $(CFLAGS) -c $< -o $@

.PHONY: test-uwp-secure-default

test-uwp-secure-default: tests/test_uwp_secure_default
	LD_LIBRARY_PATH=. ./tests/test_uwp_secure_default

tests/test_uwp_secure_default: tests/test_uwp_secure_default.c libqihse.so
	$(CC) $(CFLAGS) -I. -I./include tests/test_uwp_secure_default.c \
		-L. -lqihse -lssl -lcrypto -lpthread -lm -o $@

# Extend the normal regression suite with both the existing real TLS 1.3
# handshake test and the new fail-closed default-policy test.
test: test-uwp-tls test-uwp-secure-default

# QDISC1 Rust discovery is an explicitly opt-in, observe-only helper.
# Do not merge candidates into QIHSE membership or slot ownership from here.
.PHONY: mesh-discovery test-mesh-discovery
mesh-discovery:
	cargo build --manifest-path rust/qihse-mesh/Cargo.toml --release

test-mesh-discovery:
	cargo test --manifest-path rust/qihse-mesh/Cargo.toml --all-targets

# The repository's normal full test target must include this security adapter.
test: test-mesh-discovery

# Legacy Studio security hotfix regression: tests the actual ASP.NET middleware,
# including unauthenticated LAN/high-data reads and SignalR negotiations.
# Requires the same .NET 8 toolchain as the existing Studio backend. Deliberately
# fail rather than report a security test as passing when dotnet is unavailable.
.PHONY: test-studio-auth
test-studio-auth:
	dotnet run --project portal/tests/StudioSecurityRegression/StudioSecurityRegression.csproj --configuration Release

test: test-studio-auth

# Node.js built-in test runner exercises the exact TypeScript slot geometry
# (including negative cases) without a browser or new npm test dependencies.
.PHONY: test-studio-slotmap
test-studio-slotmap:
	node --experimental-strip-types --test portal/tests/slot-map-regression.mjs

test: test-studio-slotmap
