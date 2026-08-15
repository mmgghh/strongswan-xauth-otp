/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Copyright (C) 2026 mohammad
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

/*
 * Smoke test for the xauth-otp plugin: loads the built .so against the
 * *installed* strongSwan libraries (so it also proves ABI compatibility),
 * feeds it the CFG_REQUEST a FortiGate sends for its second factor
 * (X_TYPE / X_CODE / X_MSG), writes a code into the FIFO from a helper, and
 * checks that the CFG_REPLY carries that code back as XAUTH_PASSCODE.
 *
 * Build and run:  make test
 */
#include <daemon.h>
#include <library.h>

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define TEST_FIFO "/tmp/xauth-otp-test-code"
#define TEST_PROMPT "/tmp/xauth-otp-test-prompt"
#define TEST_CODE "824193"

static int failures;

static void check(bool ok, const char *what)
{
	printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
	{
		failures++;
	}
}

int main(int argc, char *argv[])
{
	xauth_method_t *(*create_peer)(identification_t*, identification_t*, char*);
	plugin_t *(*plugin_create)(void);
	identification_t *server, *peer;
	cp_payload_t *in, *out = NULL;
	configuration_attribute_t *attr;
	enumerator_t *enumerator;
	xauth_method_t *method;
	plugin_feature_t *features;
	plugin_t *plugin;
	status_t status;
	char cmd[256];
	bool got_code = FALSE;
	void *handle;
	int count;

	library_init(NULL, "charon");
	libcharon_init();

	handle = dlopen("./libstrongswan-xauth-otp.so", RTLD_NOW);
	if (!handle)
	{
		printf("  [FAIL] dlopen: %s\n", dlerror());
		return 1;
	}
	check(TRUE, "plugin loads against installed strongSwan libraries");

	plugin_create = dlsym(handle, "xauth_otp_plugin_create");
	create_peer = dlsym(handle, "xauth_otp_create_peer");
	if (!plugin_create || !create_peer)
	{
		printf("  [FAIL] dlsym: %s\n", dlerror());
		return 1;
	}

	plugin = plugin_create();
	check(streq(plugin->get_name(plugin), "xauth-otp"), "plugin name");
	count = plugin->get_features(plugin, &features);
	check(count == 4, "registers two XAUTH_PEER methods (otp, generic)");

	/* paths a normal user can write, and a short wait */
	lib->settings->set_str(lib->settings, "charon.plugins.xauth-otp.fifo",
						   TEST_FIFO);
	lib->settings->set_str(lib->settings, "charon.plugins.xauth-otp.prompt",
						   TEST_PROMPT);
	lib->settings->set_int(lib->settings, "charon.plugins.xauth-otp.timeout",
						   10);

	server = identification_create_from_string("vpn.example.com");
	peer = identification_create_from_string("tester");
	method = create_peer(server, peer, NULL);
	check(method != NULL, "peer method created");

	/* the code arrives while process() is blocked, like a real user typing */
	snprintf(cmd, sizeof(cmd),
			 "(sleep 1; printf '%s\\n' > %s) >/dev/null 2>&1 &",
			 TEST_CODE, TEST_FIFO);
	if (system(cmd) == -1)
	{
		printf("  [FAIL] could not spawn code writer\n");
		return 1;
	}

	/* exactly what the gateway sent: CPRQ(X_TYPE X_CODE X_MSG) */
	in = cp_payload_create_type(PLV1_CONFIGURATION, CFG_REQUEST);
	in->add_attribute(in, configuration_attribute_create_chunk(
			PLV1_CONFIGURATION_ATTRIBUTE, XAUTH_TYPE, chunk_empty));
	in->add_attribute(in, configuration_attribute_create_chunk(
			PLV1_CONFIGURATION_ATTRIBUTE, XAUTH_PASSCODE, chunk_empty));
	in->add_attribute(in, configuration_attribute_create_chunk(
			PLV1_CONFIGURATION_ATTRIBUTE, XAUTH_MESSAGE,
			chunk_from_str("Email Code")));

	status = method->process(method, in, &out);
	check(status == NEED_MORE, "process() returns NEED_MORE");
	check(out != NULL, "a CFG_REPLY was produced");

	if (out)
	{
		enumerator = out->create_attribute_enumerator(out);
		while (enumerator->enumerate(enumerator, &attr))
		{
			if (attr->get_type(attr) == XAUTH_PASSCODE)
			{
				chunk_t value = attr->get_chunk(attr);

				got_code = chunk_equals(value, chunk_from_str(TEST_CODE));
				printf("       reply X_CODE = '%.*s'\n", (int)value.len,
					   value.ptr);
			}
		}
		enumerator->destroy(enumerator);
		out->destroy(out);
	}
	check(got_code, "reply carries the passcode typed into the FIFO");

	/* nobody answers: the method must give up instead of blocking forever.
	 * Settings are read when the method is built, so build a fresh one. */
	method->destroy(method);
	lib->settings->set_int(lib->settings, "charon.plugins.xauth-otp.timeout", 2);
	method = create_peer(server, peer, NULL);
	out = NULL;
	status = method->process(method, in, &out);
	check(status == FAILED, "times out with FAILED when no code is supplied");
	check(out == NULL, "no reply payload on timeout");

	in->destroy(in);
	method->destroy(method);
	server->destroy(server);
	peer->destroy(peer);
	plugin->destroy(plugin);

	printf("\n%s\n", failures ? "FAILURES" : "all checks passed");
	return failures ? 1 : 0;
}
