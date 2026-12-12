# Mini WAF build system
#
#   make              release build        -> build/miniwaf
#   make asan         ASan + UBSan build   -> build/miniwaf-asan
#   make test         C unit tests under ASan + UBSan
#   make fuzz         mutation fuzzing of parser/normalizer/engine under ASan
#   make integration  end-to-end tests (Python stdlib, real HTTP traffic)
#   make check        test + fuzz + integration
#   make clean

CC      ?= cc
BUILD   ?= build
PYTHON  ?= python3

SRC_ALL  := $(sort $(wildcard src/*/*.c))
MAIN_SRC := src/main.c
TEST_SRC := $(sort $(wildcard tests/unit/*.c))
FUZZ_SRC := tests/fuzz/fuzz_harness.c

WARN := -Wall -Wextra -Wpedantic -Werror -Wshadow -Wformat=2 \
        -Wstrict-prototypes -Wmissing-prototypes -Wvla -Wcast-align \
        -Wpointer-arith -Wundef -Wwrite-strings -Wimplicit-fallthrough
BASE := -std=c11 -D_GNU_SOURCE -Iinclude -pthread -MMD -MP
LIBS := -pthread

# TLS termination is enabled automatically when OpenSSL development files exist.
TLS ?= $(shell pkg-config --exists openssl 2>/dev/null && echo 1 || echo 0)
ifeq ($(TLS),1)
  BASE += -DWAF_HAVE_TLS=1 $(shell pkg-config --cflags openssl)
  LIBS += $(shell pkg-config --libs openssl)
endif

REL_FLAGS := -O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
SAN_FLAGS := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
             -fno-sanitize-recover=all

REL_OBJ := $(SRC_ALL:src/%.c=$(BUILD)/rel/%.o)
SAN_OBJ := $(SRC_ALL:src/%.c=$(BUILD)/san/%.o)

.PHONY: all asan test fuzz integration integration-asan check clean run

all: $(BUILD)/miniwaf

$(BUILD)/rel/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(BASE) $(WARN) $(REL_FLAGS) $(CFLAGS) -c $< -o $@

$(BUILD)/san/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(BASE) $(WARN) $(SAN_FLAGS) $(CFLAGS) -c $< -o $@

$(BUILD)/miniwaf: $(REL_OBJ) $(MAIN_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(BASE) $(WARN) $(REL_FLAGS) $(CFLAGS) -pie $(MAIN_SRC) $(REL_OBJ) -o $@ $(LIBS) $(LDFLAGS)

$(BUILD)/miniwaf-asan: $(SAN_OBJ) $(MAIN_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(BASE) $(WARN) $(SAN_FLAGS) $(CFLAGS) $(MAIN_SRC) $(SAN_OBJ) -o $@ $(LIBS) $(LDFLAGS)

$(BUILD)/unit_tests: $(SAN_OBJ) $(TEST_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(BASE) $(WARN) $(SAN_FLAGS) -Itests/unit $(TEST_SRC) $(SAN_OBJ) -o $@ $(LIBS)

$(BUILD)/fuzz_harness: $(SAN_OBJ) $(FUZZ_SRC)
	@mkdir -p $(BUILD)
	$(CC) $(BASE) $(WARN) $(SAN_FLAGS) $(FUZZ_SRC) $(SAN_OBJ) -o $@ $(LIBS)

asan: $(BUILD)/miniwaf-asan

test: $(BUILD)/unit_tests
	./$(BUILD)/unit_tests

fuzz: $(BUILD)/fuzz_harness
	./$(BUILD)/fuzz_harness $${FUZZ_ITERATIONS:-200000}

integration: $(BUILD)/miniwaf
	WAF_BIN=$(BUILD)/miniwaf $(PYTHON) -m unittest discover -s tests/integration -v

integration-asan: $(BUILD)/miniwaf-asan
	WAF_BIN=$(BUILD)/miniwaf-asan $(PYTHON) -m unittest discover -s tests/integration -v

check: test fuzz integration-asan

run: $(BUILD)/miniwaf
	./$(BUILD)/miniwaf -c config/miniwaf.conf

clean:
	rm -rf $(BUILD)

-include $(REL_OBJ:.o=.d) $(SAN_OBJ:.o=.d) $(wildcard $(BUILD)/*.d)
