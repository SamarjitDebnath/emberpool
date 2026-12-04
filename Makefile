# emberpool developer tasks. Run on the Linux host (or the dev VM), from the repo root.
# `make` with no target lists them.
#
# On a non-Linux machine, set DEV_VM to a command that runs its arguments inside
# a Linux VM where this repository is mounted at the same path (put it in
# Makefile.local, which git ignores). Targets that need Linux then re-run there:
#   DEV_VM := <command that runs its arguments in the VM> --

SHELL := /bin/bash
.DEFAULT_GOAL := help
-include Makefile.local

# --- Paths and versions (override on the command line: make vm-test FC_DIR=/opt/fc) ---
FC_VERSION ?= v1.18.0
# Firecracker names its release builds x86_64 and aarch64; macOS reports arm64.
ARCH       := $(subst arm64,aarch64,$(shell uname -m))
OS         := $(shell uname -s)
FC_DIR     ?= $(HOME)/fc
KERNEL     ?= $(FC_DIR)/Image
ROOTFS     ?= $(FC_DIR)/ep-exec-rootfs.ext4
JAIL_BASE  ?= /srv/jailer
PREFIX     ?= ep
# Where `make setup` (emberpool setup) installs, and `make teardown` removes.
SETUP_DIR  ?= /var/lib/emberpool
TEST_PREFIX ?= ep-test

# A private venv per checkout, so tests never import another checkout's code.
VENV ?= $(or $(UV_PROJECT_ENVIRONMENT),$(CURDIR)/.venv)
UV   := UV_PROJECT_ENVIRONMENT=$(VENV) uv
# Root runs reuse the user's venv, never sync and never write bytecode as root.
SUDO_UV := sudo env PATH="$$PATH" UV_PROJECT_ENVIRONMENT=$(VENV) PYTHONDONTWRITEBYTECODE=1 uv run --no-sync

# Settings for the library (see docs/20-api.md).
EP_ENV := EMBERPOOL_FIRECRACKER=$(FC_DIR)/firecracker EMBERPOOL_JAILER=$(FC_DIR)/jailer \
          EMBERPOOL_KERNEL=$(KERNEL) EMBERPOOL_ROOTFS=$(ROOTFS) \
          EMBERPOOL_JAIL_BASE=$(JAIL_BASE) EMBERPOOL_PREFIX=$(PREFIX)
# Settings `make check` checks: the dev files in FC_DIR by default. Use
# `make check CHECK_ENV=` to check what `make setup` installed instead.
CHECK_ENV ?= $(EP_ENV)
# Inputs for the vm-marked tests.
TEST_ENV := EMBERPOOL_TEST_PREFIX=$(TEST_PREFIX) EMBERPOOL_FC_DIR=$(FC_DIR) EMBERPOOL_TEST_ROOTFS=$(ROOTFS)

PYTEST_ARGS ?=
CODE    ?= print(1 + 1)
NETWORK ?= deny
TIMEOUT ?= 30
# Benchmark: scenario (smoke or full), extra bench.run arguments, and the host lock
# that serialises every VM-booting command on a shared dev VM.
SCENARIO   ?= smoke
BENCH_ARGS ?=
VM_LOCK    ?= /tmp/ep-vm.lock

# Single-quote a value for the shell, escaping any single quotes inside it.
quote = '$(subst ','\'',$(1))'

# Targets that need Linux with KVM (directly or through a dependency).
LINUX_GOALS := setup check teardown firecracker rootfs vm-test test-all run firewall-show firewall-allow leftovers \
               bench bench-smoke
GOALS       := $(or $(MAKECMDGOALS),$(.DEFAULT_GOAL))
DELEGATE    := $(if $(filter-out Linux,$(OS)),$(if $(strip $(DEV_VM)),$(filter $(LINUX_GOALS),$(GOALS))))

ifneq ($(DELEGATE),)
# Re-run the whole invocation inside the dev VM, passing command-line variables
# through as separate, single-quoted arguments.
CLI_VARS := $(foreach v,$(.VARIABLES),$(if $(filter command line,$(origin $v)),$(if $(filter DEV_VM,$v),,$v)))
.PHONY: $(GOALS)
$(firstword $(GOALS)):
	@echo "-> running in the dev VM: make $(GOALS)"
	@$(DEV_VM) make -C "$(CURDIR)" $(GOALS) $(foreach v,$(CLI_VARS),$(call quote,$v=$($v)))
$(wordlist 2,100,$(GOALS)): ; @:
else

.PHONY: help setup check teardown install linux-only firecracker rootfs test vm-test test-all run \
        firewall-show firewall-allow leftovers bench bench-locked bench-smoke clean distclean

help: ## List targets
	@grep -hE '^[a-zA-Z_-]+:.*## ' $(firstword $(MAKEFILE_LIST)) | awk -F':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'
	@echo
	@echo "  Variables: FC_DIR=$(FC_DIR) ROOTFS=$(ROOTFS) PREFIX=$(PREFIX) TEST_PREFIX=$(TEST_PREFIX) VENV=$(VENV)"

# --- Setup -------------------------------------------------------------------

setup: linux-only install ## emberpool setup into SETUP_DIR: Firecracker, kernel, guest image, config (root)
	$(SUDO_UV) python -m emberpool.cli setup --dir $(SETUP_DIR)

check: linux-only install ## Check the host can run a pool, as root (read-only; emberpool check)
	$(SUDO_UV) env $(CHECK_ENV) python -m emberpool.cli check --prefix $(PREFIX)

teardown: linux-only install ## Recover PREFIX's leftovers, then remove SETUP_DIR (root; emberpool teardown)
	$(SUDO_UV) python -m emberpool.cli teardown --dir $(SETUP_DIR) --prefix $(PREFIX)

install: ## Create the venv and install emberpool with dev dependencies
	$(UV) sync

linux-only:
	@if [ "$(OS)" != Linux ]; then \
	  echo "This target needs Linux with KVM; this machine is $(OS)."; \
	  echo "Firecracker does not run here. Run make inside a Linux VM where this repository"; \
	  echo "is mounted at the same path, or set DEV_VM in Makefile.local (see the top of"; \
	  echo "this Makefile) and these targets will re-run there automatically."; \
	  exit 1; fi

firecracker: linux-only ## Put Firecracker and the jailer in FC_DIR (downloads only if needed; never overwrites)
	@set -euo pipefail; mkdir -p $(FC_DIR); \
	rel=$(FC_DIR)/release-$(FC_VERSION)-$(ARCH); tmp=""; \
	if [ ! -d $$rel ] && { [ ! -x $(FC_DIR)/firecracker ] || [ ! -x $(FC_DIR)/jailer ]; }; then \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  curl -fsSL -o $$tmp/fc.tgz https://github.com/firecracker-microvm/firecracker/releases/download/$(FC_VERSION)/firecracker-$(FC_VERSION)-$(ARCH).tgz; \
	  tar -xzf $$tmp/fc.tgz -C $$tmp; rel=$$tmp/release-$(FC_VERSION)-$(ARCH); fi; \
	for b in firecracker jailer; do \
	  if [ -x $(FC_DIR)/$$b ]; then echo "keep:    $(FC_DIR)/$$b"; \
	  else install -m 0755 $$rel/$$b-$(FC_VERSION)-$(ARCH) $(FC_DIR)/$$b; echo "install: $(FC_DIR)/$$b"; fi; done; \
	$(FC_DIR)/firecracker --version | head -1

rootfs: linux-only install ## Build the guest image with the agent at ROOTFS (root; no docker)
	$(SUDO_UV) python -m emberpool.cli build-rootfs $(ROOTFS)

# --- Tests -------------------------------------------------------------------

test: ## Unit tests (no root; vm tests skip)
	EMBERPOOL_TEST_PREFIX=$(TEST_PREFIX) $(UV) run pytest -q $(PYTEST_ARGS)

vm-test: linux-only ## Only the vm-marked tests, as root (boots real VMs)
	$(SUDO_UV) env $(TEST_ENV) pytest -q -p no:cacheprovider -m vm $(PYTEST_ARGS)
	@$(MAKE) --no-print-directory leftovers

test-all: linux-only ## Every test, as root
	$(SUDO_UV) env $(TEST_ENV) pytest -q -p no:cacheprovider $(PYTEST_ARGS)
	@$(MAKE) --no-print-directory leftovers

# --- Run ---------------------------------------------------------------------

run: linux-only ## Run CODE in a fresh sandbox, as root: make run CODE='print(2)' NETWORK=allow:pypi.org
	$(SUDO_UV) env $(EP_ENV) python scripts/run.py $(call quote,$(CODE)) $(call quote,$(NETWORK)) $(call quote,$(TIMEOUT))

# --- Benchmark ---------------------------------------------------------------

bench: linux-only install ## Benchmark as root under VM_LOCK: make bench SCENARIO=full (full: bare metal only)
	flock $(VM_LOCK) $(MAKE) --no-print-directory bench-locked

# The run and its leftover check, both inside the lock so another stream's VMs
# are neither started during the run nor reported as this run's leftovers.
bench-locked: linux-only
	$(SUDO_UV) env $(EP_ENV) python -m bench.run --scenario $(call quote,$(SCENARIO)) $(BENCH_ARGS)
	@$(MAKE) --no-print-directory leftovers

bench-smoke: ## Check the benchmark harness end to end (pool size 4, 50 runs; not a benchmark)
	@$(MAKE) --no-print-directory bench SCENARIO=smoke

# --- Host firewall (Docker hosts) --------------------------------------------

firewall-show: linux-only ## Show the DOCKER-USER chain
	sudo iptables -S DOCKER-USER

firewall-allow: linux-only ## Let PREFIX's sandbox uplinks through Docker's firewall (changes the host)
	@for d in -i -o; do \
	  sudo iptables -C DOCKER-USER $$d $(PREFIX)-h+ -j ACCEPT 2>/dev/null || \
	  sudo iptables -I DOCKER-USER $$d $(PREFIX)-h+ -j ACCEPT; done
	sudo iptables -S DOCKER-USER

# --- Cleanup -----------------------------------------------------------------

leftovers: ## List resources a run may have left behind (read-only)
	@ls /tmp/fc-*.sock 2>/dev/null || true
	@ip netns list 2>/dev/null | grep -E '^ep' || true
	@ip -br link 2>/dev/null | grep -E '^ep' || true
	@sudo nft list tables 2>/dev/null | grep -E ' (ep|emberpool)' || true
	@pgrep -a firecracker || true
	@echo "leftover check done (nothing listed above = clean)"

clean: ## Remove caches and build artifacts in the repo
	find . -path ./.git -prune -o -type d \( -name __pycache__ -o -name .pytest_cache \
	  -o -name .mypy_cache -o -name .ruff_cache -o -name '*.egg-info' \) -prune -exec rm -rf {} +
	rm -rf build dist

distclean: clean ## Also remove the venv
	rm -rf $(VENV)

endif
