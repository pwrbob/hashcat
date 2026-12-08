## A Rust bridge is a crate, and the crate is the plugin.
##
## What hashcat loads is the cdylib cargo produces, named and placed like any other bridge, and the
## crate exports the callback table itself. There used to be a C bridge in front of it that owned the
## table and loaded the crate through a bridge parameter. Nothing sits in front of it now, so there is
## no second artifact to build, ship or find at runtime.
##
## The name is the crate's: `Rust/bridges/<name>/` is built into `bridges/bridge_<name>.so`, which is
## what a mode declaring `BRIDGE_NAME = "<name>"` resolves.

RUST_BRIDGE_BUILD_MODE ?= release

RUST_BRIDGE_SCAN_DIR   := Rust/bridges
RUST_BRIDGE_MODE_FLAG  := $(if $(filter $(RUST_BRIDGE_BUILD_MODE),release),--release,)

ifeq ($(shell uname),Darwin)
RUST_BRIDGE_LIB_EXT    := dylib
else
RUST_BRIDGE_LIB_EXT    := so
endif

ifeq ($(RUST_SKIP_REASON),)

RUST_BRIDGE_FLAGS_SO   := $(RUST_REPRO_FLAGS)
RUST_BRIDGE_FLAGS_DLL  := $(RUST_REPRO_FLAGS) -C link-arg=-fuse-ld=lld

ifeq ($(ENABLE_LTO),1)
RUST_BRIDGE_FLAGS_SO   += -C lto -C embed-bitcode=y
RUST_BRIDGE_FLAGS_DLL  += -C lto -C embed-bitcode=y
endif

# target-cpu=native describes the machine running the build, so it goes to whichever of the two file
# names belongs to that machine and not to the one built for a release, as it does for the feeds.

ifeq ($(MAINTAINER_MODE),0)
RUST_BRIDGE_TARGET_CPU := $(if $(MCPU),$(MCPU),native)

ifeq ($(PLUGIN_PLATFORM_so),NATIVE)
RUST_BRIDGE_FLAGS_SO   += -C target-cpu=$(RUST_BRIDGE_TARGET_CPU)
endif

ifeq ($(PLUGIN_PLATFORM_dll),NATIVE)
RUST_BRIDGE_FLAGS_DLL  += -C target-cpu=$(RUST_BRIDGE_TARGET_CPU)
endif
endif

# Two versions reach a bridge crate and they are not the same number: the interface the core checks a
# plugin against, which every plugin is built with, and the bridge interface recorded in the callback
# table. A C bridge gets both on its compile line. Here they arrive as the environment variables the
# build script reads.
#
# The bindings have to lay the core's structs out the way the C plugins of the same platform see them,
# so the build script is handed their flags too, and takes the -I, -D and -U out of them.

bridges/bridge_%.so: $(RUST_BRIDGE_SCAN_DIR)/%/Cargo.toml
	MAKEFLAGS= BRIDGE_INTERFACE_VERSION_CURRENT="$(BRIDGE_INTERFACE_VERSION)" HC_PLUGIN_ABI_VERSION="$(MODULE_INTERFACE_VERSION)" HC_BRIDGE_CLANG_ARGS="$(CFLAGS_PLUGIN_$(PLUGIN_PLATFORM_so)) $(CFLAGS_ABI)" RUSTFLAGS="$(RUST_BRIDGE_FLAGS_SO)" $(RUST_CARGO) build --quiet $(RUST_BRIDGE_MODE_FLAG) --target-dir $(RUST_BRIDGE_SCAN_DIR)/$*/target --manifest-path $<
	cp $(RUST_BRIDGE_SCAN_DIR)/$*/target/$(RUST_BRIDGE_BUILD_MODE)/lib$*.$(RUST_BRIDGE_LIB_EXT) $@

ifeq ($(RUSTUP_PRESENT),true)

bridges/bridge_%.dll: $(RUST_BRIDGE_SCAN_DIR)/%/Cargo.toml
	$(RUST_RUSTUP) --quiet target add x86_64-pc-windows-gnu
	MAKEFLAGS= BRIDGE_INTERFACE_VERSION_CURRENT="$(BRIDGE_INTERFACE_VERSION)" HC_PLUGIN_ABI_VERSION="$(MODULE_INTERFACE_VERSION)" HC_BRIDGE_CLANG_ARGS="$(CFLAGS_PLUGIN_$(PLUGIN_PLATFORM_dll)) $(CFLAGS_ABI)" RUSTFLAGS="$(RUST_BRIDGE_FLAGS_DLL)" $(RUST_CARGO) build --quiet $(RUST_BRIDGE_MODE_FLAG) --target-dir $(RUST_BRIDGE_SCAN_DIR)/$*/target --manifest-path $< --target x86_64-pc-windows-gnu
	cp $(RUST_BRIDGE_SCAN_DIR)/$*/target/x86_64-pc-windows-gnu/$(RUST_BRIDGE_BUILD_MODE)/$*.dll $@

else

# Without rustup there is no Windows target to build for. The target still exists so the rest of the
# build proceeds, and it says what is missing rather than failing.

bridges/bridge_%.dll: $(RUST_BRIDGE_SCAN_DIR)/%/Cargo.toml
	$(call RUST_SKIP_WARNING,bridge plugin $*,rustup not found)

endif

else

# Without cargo there is nothing to build. The targets still exist so the rest of the build proceeds,
# and each one says what is missing rather than failing.

bridges/bridge_%.so: $(RUST_BRIDGE_SCAN_DIR)/%/Cargo.toml
	$(call RUST_SKIP_WARNING,bridge plugin $*,$(RUST_SKIP_REASON))

bridges/bridge_%.dll: $(RUST_BRIDGE_SCAN_DIR)/%/Cargo.toml
	$(call RUST_SKIP_WARNING,bridge plugin $*,$(RUST_SKIP_REASON))

endif

RUST_BRIDGE_SRC := $(wildcard $(RUST_BRIDGE_SCAN_DIR)/*/Cargo.toml)

# A crate depends on its own sources, on the crate it links, on the headers its bindings are generated
# from, and on obj/arrangement for the reason the C plugins do. Cargo tracks none of the first three, so
# a change to any of them would never start it at all. These rules carry no recipe and only add prerequisites to the pattern rules above.

$(foreach D,$(patsubst %/Cargo.toml,%,$(RUST_BRIDGE_SRC)),$(eval bridges/bridge_$(notdir $(D)).so bridges/bridge_$(notdir $(D)).dll: $(call RUST_CRATE_SRC,$(D)) $(call RUST_CRATE_SRC,Rust/hashcat-sys) $(wildcard include/*.h) OpenCL/inc_types.h obj/arrangement))

# A Rust bridge is a bridge, so it hangs off the same phony as the C ones, once for every platform
# whose plugins this run is building.

$(foreach P,$(PLUGIN_PLATFORMS),$(eval bridges$(PHONY_SUFFIX_$(P)): \
  $(patsubst $(RUST_BRIDGE_SCAN_DIR)/%/Cargo.toml,bridges/bridge_%.$(PLUGIN_SUFFIX_$(P)),$(RUST_BRIDGE_SRC))))
