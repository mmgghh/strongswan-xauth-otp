# SPDX-License-Identifier: GPL-2.0-or-later
# Build the xauth-otp plugin out of tree, against the headers of the exact
# strongSwan version installed on this machine. Run ./bootstrap-src.sh once to
# fetch and configure that source tree.

# Upstream version of the installed strongSwan, e.g. 5.9.8 from 5.9.8-5+deb12u5
SS_VERSION ?= $(shell dpkg-query -W -f='$${Version}' libstrongswan 2>/dev/null \
                      | cut -d- -f1)
SS_SRC  ?= $(HOME)/.cache/xauth-otp/strongswan-$(SS_VERSION)
PLUGIN  := libstrongswan-xauth-otp.so
OBJS    := xauth_otp.o xauth_otp_plugin.o

CFLAGS  += -O2 -Wall -Wextra -Wno-unused-parameter -fPIC -std=gnu99 \
           -include $(SS_SRC)/config.h \
           -I$(SS_SRC)/src/libcharon \
           -I$(SS_SRC)/src/libstrongswan

all: $(PLUGIN)

$(PLUGIN): $(OBJS)
	$(CC) -shared -Wl,-soname,$(PLUGIN) -o $@ $(OBJS)
	@echo "$(SS_VERSION)" > .built-for

%.o: %.c xauth_otp.h xauth_otp_plugin.h | check-src
	$(CC) $(CFLAGS) -c $< -o $@

check-src:
	@test -f "$(SS_SRC)/config.h" || { \
		echo "strongSwan sources not prepared at $(SS_SRC)"; \
		echo "run ./bootstrap-src.sh first"; exit 1; }

# Smoke test: links against the strongSwan libraries actually installed on
# this machine, so it exercises the real ABI, not the source tree.
SS_LIBS := /usr/lib/ipsec

test: test_xauth_otp
	./test_xauth_otp

test_xauth_otp: test_xauth_otp.c $(PLUGIN)
	$(CC) $(CFLAGS) -o $@ test_xauth_otp.c \
		$(SS_LIBS)/libstrongswan.so.0 $(SS_LIBS)/libcharon.so.0 \
		-Wl,-rpath,$(SS_LIBS) -ldl

clean:
	rm -f $(OBJS) $(PLUGIN) test_xauth_otp .built-for
	rm -f /tmp/xauth-otp-test-code /tmp/xauth-otp-test-prompt

.PHONY: all clean check-src test
