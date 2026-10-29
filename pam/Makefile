CC ?= gcc
CFLAGS ?= -O2
WARN_CFLAGS := -Wall -Wextra -Werror -Wformat -Wformat-security
HARDEN_CFLAGS := -O2 -fPIC -fvisibility=hidden -fstack-protector-strong -fstack-clash-protection -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
ALL_CFLAGS = $(CFLAGS) $(WARN_CFLAGS) $(HARDEN_CFLAGS)
ALL_LDFLAGS = $(LDFLAGS) -shared -Wl,-z,relro,-z,now,-z,noexecstack
TEST_LDFLAGS = $(LDFLAGS) -Wl,-z,relro,-z,now,-z,noexecstack
LIBS = -lpam -pthread

.PHONY: all check test test-v3 v3 clean

all: v3

# IPC v3 (docs/protocol_v2.md).
ipc_v3.o: ipc_v3.c ipc_v3.h
	$(CC) $(ALL_CFLAGS) -c $< -o $@

tests/ipc_v3_test.o: ipc_v3.c ipc_v3.h
	$(CC) $(ALL_CFLAGS) -DPPAM3_TESTING -c $< -o $@

tests/test_ipc_v3: tests/test_ipc_v3.c tests/ipc_v3_vectors.h tests/ipc_v3_test.o ipc_v3.h
	$(CC) $(ALL_CFLAGS) -DPPAM3_TESTING -I. $< tests/ipc_v3_test.o $(TEST_LDFLAGS) -o $@ $(LIBS)

tests/test_ipc_v3_faults: tests/test_ipc_v3_faults.c tests/ipc_v3_vectors.h tests/ipc_v3_test.o ipc_v3.h
	$(CC) $(ALL_CFLAGS) -DPPAM3_TESTING -I. $< tests/ipc_v3_test.o $(TEST_LDFLAGS) -o $@ $(LIBS)

# The IPC v3 module (docs/protocol_v2.md §3.6-§3.7).
V3_TARGET = pam_pocketpam_v3.so

v3: $(V3_TARGET)

$(V3_TARGET): pam_pocketpam_v3.o ipc_v3.o pam_pocketpam_v3.map
	$(CC) $(ALL_LDFLAGS) -Wl,--version-script=pam_pocketpam_v3.map -o $@ pam_pocketpam_v3.o ipc_v3.o -lpam

pam_pocketpam_v3.o: pam_pocketpam_v3.c ipc_v3.h
	$(CC) $(ALL_CFLAGS) -c $< -o $@

tests/test_module_v3: tests/test_module_v3.c pam_pocketpam_v3.o ipc_v3.o
	$(CC) $(ALL_CFLAGS) -I. $< pam_pocketpam_v3.o ipc_v3.o $(TEST_LDFLAGS) -o $@ $(LIBS)

# Runs every v3 suite; each still runs if an earlier one fails.
test-v3: tests/test_ipc_v3 tests/test_ipc_v3_faults tests/test_module_v3 $(V3_TARGET)
	./tests/test_ipc_v3; a=$$?; ./tests/test_ipc_v3_faults; b=$$?; ./tests/test_module_v3; c=$$?; \
	[ $$a -eq 0 ] && [ $$b -eq 0 ] && [ $$c -eq 0 ]

check: test

test: test-v3

clean:
	rm -f $(V3_TARGET) pam_pocketpam_v3.o ipc_v3.o \
		tests/test_ipc_v3 tests/test_ipc_v3_faults tests/test_module_v3 tests/*.o
