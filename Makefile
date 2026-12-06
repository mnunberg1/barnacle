# Barnacle. Builds on Linux, in the controller container (dev/build.sh).
#
#   make          everything
#   make check    unit tests, no kernel or root
#   make test     check, plus a load test of the BPF objects (root)

CLANG    ?= clang
BPFTOOL  ?= bpftool
CXX      ?= g++
CC       ?= gcc
CXXFLAGS ?= -g -O2 -Wall -Wextra -std=c++20
CFLAGS   ?= -g -O2 -Wall

OUT     := build
UNAME_M := $(shell uname -m)
ARCH    := $(shell echo $(UNAME_M) | sed 's/x86_64/x86/; s/aarch64/arm64/')
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux

BPF_CFLAGS := -g -O2 -target bpf -mcpu=v3 -D__TARGET_ARCH_$(ARCH) -Wall -I$(OUT) -Isrc

LEMON    ?= lemon
LEMPAR   ?= /usr/share/lemon/lempar.c

FRIDA_DIR ?= /opt/frida
FRIDA_SYS := -lpthread -ldl -lm -lresolv

COMMON_HDR := $(wildcard src/common/*.h) $(wildcard src/mysql/*.h) src/config/config.h $(OUT)/sql.h
SHARED_SRC := src/common/defs.cpp src/common/proto.cpp src/common/alloc.cpp
SQL_SRC    := src/mysql/query.cpp src/mysql/lookup.cpp $(OUT)/sql.o
AGENT_SRC  := src/agent/agent.cpp $(SHARED_SRC) src/mysql/mysql.cpp $(SQL_SRC)
DAEMON_SRC := src/daemon/daemon.cpp src/daemon/admin.cpp src/daemon/status.cpp src/daemon/monitor.cpp \
              src/config/config.cpp $(SHARED_SRC) $(SQL_SRC)

.PHONY: all clean check test

all: $(OUT)/barnacle $(OUT)/bncl-daemon $(OUT)/libbnclagent.so $(OUT)/libbnclattach.so

$(OUT):
	mkdir -p $(OUT)

$(OUT)/vmlinux.h: | $(OUT)
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

# --- SQL grammar ------------------------------------------------------------

$(OUT)/sql.c: src/mysql/sql.y | $(OUT)
	$(LEMON) -q -T$(LEMPAR) -d$(OUT) $<

$(OUT)/sql.h: $(OUT)/sql.c

# Generated code; its warnings are lemon's.
$(OUT)/sql.o: $(OUT)/sql.c $(OUT)/sql.h src/mysql/query.h
	$(CXX) $(CXXFLAGS) -fPIC -w -Isrc -I$(OUT) -x c++ -c $< -o $@

# --- BPF ------------------------------------------------------------------

$(OUT)/kagent.bpf.o: src/kagent/kagent.bpf.c src/kagent/kagent.h $(COMMON_HDR) $(OUT)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(OUT)/monitor.bpf.o: src/daemon/monitor.bpf.c src/daemon/monitor.h $(OUT)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(OUT)/%.skel.h: $(OUT)/%.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# --- agent ----------------------------------------------------------------
#
# Static except libc: it is loaded into another container's mount namespace.
# frida-gum.h and libbpf's bpf.h disagree on bpf_insn, so gum stays in frida.c.

$(OUT)/agent_frida.o: src/ertl/frida.c src/ertl/hook.h | $(OUT)
	$(CC) $(CFLAGS) -Wextra -fPIC -Isrc -I$(FRIDA_DIR) -c $< -o $@

$(OUT)/libbnclagent.so: $(AGENT_SRC) $(OUT)/agent_frida.o $(COMMON_HDR) src/agent/agent.h | $(OUT)
	$(CXX) $(CXXFLAGS) -fPIC -shared -Isrc -I$(OUT) $(AGENT_SRC) $(OUT)/agent_frida.o -o $@ \
	  -Wl,--no-undefined $(FRIDA_DIR)/libfrida-gum.a \
	  -static-libstdc++ -static-libgcc $(FRIDA_SYS)

$(OUT)/libbnclattach.so: src/ertl/attach.c src/ertl/attach.h | $(OUT)
	$(CC) $(CFLAGS) -Wextra -fPIC -shared -Isrc -I$(FRIDA_DIR) $< -o $@ \
	  -Wl,--no-undefined $(FRIDA_DIR)/libfrida-core.a $(FRIDA_SYS)

# --- daemon ---------------------------------------------------------------

$(OUT)/bncl-daemon: $(DAEMON_SRC) $(COMMON_HDR) src/daemon/daemon.h \
                    src/daemon/monitor.h src/daemon/status.h $(OUT)/kagent.skel.h $(OUT)/monitor.skel.h
	$(CXX) $(CXXFLAGS) -I$(OUT) -Isrc $(DAEMON_SRC) -o $@ \
	  -lbpf -lelf -lz -lvalkey -levent -lyaml-cpp -ldl -lpthread -Wl,-rpath,/usr/local/lib

$(OUT)/barnacle: bin/barnacle | $(OUT)
	cp $< $@
	chmod +x $@

# --- tests ----------------------------------------------------------------

GTEST_LIBS := -lgtest -lgtest_main -lpthread

$(OUT)/test_proto: tests/test_proto.cpp $(SHARED_SRC) $(COMMON_HDR) | $(OUT)
	$(CXX) $(CXXFLAGS) -Isrc tests/test_proto.cpp $(SHARED_SRC) -o $@ $(GTEST_LIBS)

$(OUT)/test_mysql: tests/test_mysql.cpp src/mysql/mysql.cpp src/mysql/query.cpp src/mysql/lookup.cpp \
                   src/common/alloc.cpp $(OUT)/sql.o $(COMMON_HDR) | $(OUT)
	$(CXX) $(CXXFLAGS) -Isrc -I$(OUT) tests/test_mysql.cpp src/mysql/mysql.cpp src/mysql/query.cpp \
	  src/mysql/lookup.cpp src/common/alloc.cpp $(OUT)/sql.o -o $@ $(GTEST_LIBS)

$(OUT)/test_match: tests/test_match.cpp src/mysql/mysql.cpp src/mysql/query.cpp src/mysql/lookup.cpp \
		$(OUT)/sql.o src/common/alloc.cpp $(COMMON_HDR) | $(OUT)
	$(CXX) $(CXXFLAGS) -Isrc -I$(OUT) tests/test_match.cpp src/mysql/mysql.cpp src/mysql/query.cpp \
		src/mysql/lookup.cpp $(OUT)/sql.o src/common/alloc.cpp -o $@ $(GTEST_LIBS)

$(OUT)/test_config: tests/test_config.cpp src/config/config.cpp src/config/config.h | $(OUT)
	$(CXX) $(CXXFLAGS) -Isrc tests/test_config.cpp src/config/config.cpp -o $@ -lyaml-cpp $(GTEST_LIBS)

$(OUT)/test_alloc: tests/test_alloc.cpp src/common/alloc.cpp src/common/alloc.h | $(OUT)
	$(CXX) $(CXXFLAGS) -Isrc tests/test_alloc.cpp src/common/alloc.cpp -o $@ $(GTEST_LIBS)

TESTS := test_proto test_mysql test_match test_config test_alloc

check: $(addprefix $(OUT)/,$(TESTS))
	for t in $(TESTS); do ./$(OUT)/$$t || exit 1; done

# Loads both BPF objects into the kernel without attaching anything.
test: check $(OUT)/kagent.bpf.o $(OUT)/monitor.bpf.o
	$(BPFTOOL) prog loadall $(OUT)/kagent.bpf.o /sys/fs/bpf/bncl-test-k
	$(BPFTOOL) prog loadall $(OUT)/monitor.bpf.o /sys/fs/bpf/bncl-test-m
	rm -rf /sys/fs/bpf/bncl-test-k /sys/fs/bpf/bncl-test-m /sys/fs/bpf/bncl_*

clean:
	rm -rf $(OUT)
