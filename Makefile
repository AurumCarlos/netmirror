# netmirror — hand-written Makefile.
#
#   make              build build/default/netmirror
#   make check        unit tests + offline integration tests
#   make asan         the same under AddressSanitizer + UBSan
#   make valgrind     unit tests and an infer run under valgrind
#   make fuzz         libFuzzer targets (clang), FUZZ_SECONDS each
#   make check-netns  namespace test bench with ground truth (root)
#   make check-labs   deploy the labs exported from the bench (root, docker,
#                     containerlab; run check-netns first)
#   make install      PREFIX=/usr/local

CC        ?= gcc
PREFIX    ?= /usr/local
BUILD     ?= build/default
FUZZ_SECONDS ?= 60
FUZZ_CC   ?= clang

CFLAGS_REQ := -Wall -Wextra -Werror -std=c11 -g
CFLAGS    ?= -O2
CPPFLAGS  += -D_GNU_SOURCE -Isrc
WARN      := -Wshadow -Wpointer-arith -Wstrict-prototypes -Wmissing-prototypes \
             -Wformat=2 -Wvla
LDLIBS    += -lpcap -lm
ALL_CFLAGS = $(CFLAGS_REQ) $(WARN) $(CFLAGS) $(EXTRA_CFLAGS)
ALL_LDFLAGS = $(LDFLAGS) $(EXTRA_LDFLAGS)

DISSECT_SRC := $(sort $(wildcard src/dissect/*.c))
LIB_SRC   := $(filter-out src/main.c,$(sort $(wildcard src/*.c))) $(DISSECT_SRC)
LIB_OBJ   := $(LIB_SRC:%.c=$(BUILD)/%.o)
MAIN_OBJ  := $(BUILD)/src/main.o
TEST_SRC  := $(sort $(wildcard tests/unit/*.c))
TEST_OBJ  := $(TEST_SRC:%.c=$(BUILD)/%.o)
TOOLS     := nmscore nmgen vlanbr mkpcap
TOOL_BIN  := $(TOOLS:%=$(BUILD)/%)
FUZZ_SRC  := $(sort $(wildcard fuzz/fuzz_*.c))
FUZZ_NAMES := $(FUZZ_SRC:fuzz/%.c=%)

BIN       := $(BUILD)/netmirror
LIBA      := $(BUILD)/libnetmirror.a
UNIT      := $(BUILD)/unit_tests

.PHONY: all check asan valgrind fuzz fuzz-build check-netns check-labs clean install \
        tools unit integration symcheck

all: $(BIN) tools

tools: $(TOOL_BIN)

ifeq ($(V),1)
Q :=
else
Q := @
endif

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	@$(if $(Q),echo "  CC      $<")
	$(Q)$(CC) $(CPPFLAGS) $(ALL_CFLAGS) -MMD -MP -c -o $@ $<

$(LIBA): $(LIB_OBJ)
	@rm -f $@
	@$(if $(Q),echo "  AR      $@")
	$(Q)ar rcs $@ $^

$(BIN): $(MAIN_OBJ) $(LIBA)
	@$(if $(Q),echo "  LD      $@")
	$(Q)$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(LDLIBS)

$(UNIT): $(TEST_OBJ) $(LIBA)
	@$(if $(Q),echo "  LD      $@")
	$(Q)$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD)/%: $(BUILD)/tests/tools/%.o $(LIBA)
	@$(if $(Q),echo "  LD      $@")
	$(Q)$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(LDLIBS)

unit: $(UNIT)
	$(UNIT)

symcheck: $(BIN)
	tests/symcheck.sh $(BIN)

integration: $(BIN) $(TOOL_BIN)
	tests/integration.sh $(BUILD)

check: unit symcheck integration

asan:
	$(MAKE) BUILD=build/asan CC=$(CC) CFLAGS="-O1" \
	  EXTRA_CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all" \
	  EXTRA_LDFLAGS="-fsanitize=address,undefined" check

valgrind: $(UNIT) $(BIN) $(TOOL_BIN)
	valgrind --num-callers=50 --suppressions=tests/valgrind.supp --error-exitcode=3 \
	  --leak-check=full --errors-for-leak-kinds=all \
	  --show-leak-kinds=all -q $(UNIT)
	NM_VALGRIND=1 tests/integration.sh $(BUILD)

# libFuzzer: one binary per target, linked against the library compiled
# with clang and coverage instrumentation.
FUZZ_BUILD := build/fuzz
fuzz-build:
	$(MAKE) BUILD=$(FUZZ_BUILD) CC=$(FUZZ_CC) CFLAGS="-O1" \
	  EXTRA_CFLAGS="-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all -DNM_FUZZING" \
	  EXTRA_LDFLAGS="-fsanitize=address,undefined" $(FUZZ_BUILD)/libnetmirror.a
	@for f in $(FUZZ_NAMES); do \
	  echo "  FUZZ $$f"; \
	  $(FUZZ_CC) $(CPPFLAGS) $(CFLAGS_REQ) -O1 -fsanitize=fuzzer,address,undefined \
	    -fno-sanitize-recover=all -DNM_FUZZING -o $(FUZZ_BUILD)/$$f fuzz/$$f.c \
	    $(FUZZ_BUILD)/libnetmirror.a $(LDLIBS) || exit 1; \
	done

fuzz: fuzz-build
	FUZZ_SECONDS=$(FUZZ_SECONDS) fuzz/run.sh $(FUZZ_BUILD) $(FUZZ_NAMES)

check-netns: $(BIN) $(TOOL_BIN)
	tests/netns/run.sh $(BUILD) all

check-labs: $(BIN)
	tests/labs/run.sh $(BUILD)

install: $(BIN)
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/bin/netmirror
	install -Dm644 docs/netmirror.1 $(DESTDIR)$(PREFIX)/share/man/man1/netmirror.1

clean:
	rm -rf build

-include $(LIB_OBJ:.o=.d) $(MAIN_OBJ:.o=.d) $(TEST_OBJ:.o=.d)
