/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Copyright (C) 2026 mohammad
 *
 * Derived from strongSwan's xauth_generic plugin:
 *   Copyright (C) 2011 Tobias Brunner
 *   Copyright (C) secunet Security Networks AG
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
 * xauth-otp: XAuth client method with interactive one-time passcode support.
 *
 * Behaves like xauth-generic for the username/password stage, and additionally
 * answers XAUTH_PASSCODE/XAUTH_CHALLENGE/XAUTH_ANSWER requests by reading the
 * code from a FIFO at run time.
 */
#include "xauth_otp.h"

#include <daemon.h>
#include <library.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/**
 * Maximum length of a passcode we accept, including the terminating newline.
 */
#define MAX_CODE_LEN 128

typedef struct private_xauth_otp_t private_xauth_otp_t;

/**
 * Private data of an xauth_otp_t object.
 */
struct private_xauth_otp_t {

	/**
	 * Public interface.
	 */
	xauth_otp_t public;

	/**
	 * ID of the server
	 */
	identification_t *server;

	/**
	 * ID of the peer
	 */
	identification_t *peer;

	/**
	 * FIFO the one-time code is read from
	 */
	char *fifo;

	/**
	 * File the gateway's prompt is published to
	 */
	char *prompt;

	/**
	 * Seconds to wait for a passcode before giving up
	 */
	int timeout;
};

/**
 * Publish the gateway's prompt so a front-end can display it. Written to a
 * temporary file and renamed, so a reader never sees a partial prompt.
 */
static void publish_prompt(private_xauth_otp_t *this, char *msg)
{
	char tmp[PATH_MAX];
	FILE *file;

	snprintf(tmp, sizeof(tmp), "%s.tmp", this->prompt);
	file = fopen(tmp, "w");
	if (!file)
	{
		DBG1(DBG_IKE, "xauth-otp: unable to write prompt to '%s': %s",
			 tmp, strerror(errno));
		return;
	}
	fprintf(file, "%s\n", msg);
	fclose(file);
	if (rename(tmp, this->prompt))
	{
		DBG1(DBG_IKE, "xauth-otp: unable to publish prompt '%s': %s",
			 this->prompt, strerror(errno));
		unlink(tmp);
	}
}

/**
 * Open the code FIFO, creating it if necessary.
 *
 * Opened O_RDWR so that we keep a writer reference ourselves: on Linux this
 * makes the descriptor readable without blocking on open() and prevents
 * spurious EOF between two writers.
 */
static int open_fifo(private_xauth_otp_t *this, char *path)
{
	struct stat st;
	int fd;

	if (stat(path, &st) == 0 && !S_ISFIFO(st.st_mode))
	{	/* something else is in the way, replace it */
		unlink(path);
	}
	if (mkfifo(path, 0600) && errno != EEXIST)
	{
		DBG1(DBG_IKE, "xauth-otp: unable to create FIFO '%s': %s",
			 path, strerror(errno));
		return -1;
	}
	fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (fd == -1)
	{
		DBG1(DBG_IKE, "xauth-otp: unable to open FIFO '%s': %s",
			 path, strerror(errno));
	}
	return fd;
}

/**
 * Milliseconds remaining until the deadline, negative if it has passed.
 */
static int time_left(struct timespec *deadline)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (deadline->tv_sec - now.tv_sec) * 1000 +
		   (deadline->tv_nsec - now.tv_nsec) / 1000000;
}

/**
 * Block until a passcode is written to the FIFO, the deadline expires, or an
 * error occurs. Returns TRUE and a cloned chunk holding the trimmed code.
 */
static bool read_code(private_xauth_otp_t *this, char *msg, chunk_t *out)
{
	u_char buf[MAX_CODE_LEN];
	struct timespec deadline;
	size_t len = 0, start;
	bool found = FALSE;
	int fd, ms;

	fd = open_fifo(this, this->fifo);
	if (fd == -1)
	{
		return FALSE;
	}
	/* discard anything left over from an earlier, abandoned attempt */
	while (read(fd, buf, sizeof(buf)) > 0)
	{
		/* drain */
	}

	publish_prompt(this, msg);
	DBG1(DBG_IKE, "xauth-otp: waiting up to %ds for '%s' "
		 "(feed it with: echo CODE > %s)", this->timeout, msg, this->fifo);

	clock_gettime(CLOCK_MONOTONIC, &deadline);
	deadline.tv_sec += this->timeout;

	while (len < sizeof(buf))
	{
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		ssize_t got;

		ms = time_left(&deadline);
		if (ms <= 0)
		{
			break;
		}
		if (poll(&pfd, 1, ms) == -1)
		{
			if (errno == EINTR)
			{
				continue;
			}
			DBG1(DBG_IKE, "xauth-otp: poll() failed: %s", strerror(errno));
			break;
		}
		if (!(pfd.revents & POLLIN))
		{	/* timed out */
			break;
		}
		got = read(fd, buf + len, sizeof(buf) - len);
		if (got == -1)
		{
			if (errno == EINTR || errno == EAGAIN)
			{
				continue;
			}
			DBG1(DBG_IKE, "xauth-otp: read() failed: %s", strerror(errno));
			break;
		}
		if (got == 0)
		{
			continue;
		}
		len += got;
		if (memchr(buf, '\n', len))
		{
			found = TRUE;
			break;
		}
	}
	close(fd);
	unlink(this->prompt);

	if (!len)
	{
		DBG1(DBG_IKE, "xauth-otp: no passcode received within %ds",
			 this->timeout);
		return FALSE;
	}
	if (!found)
	{	/* accept an unterminated code that filled the buffer or timed out */
		DBG1(DBG_IKE, "xauth-otp: passcode not newline terminated, using "
			 "what was received");
	}
	/* trim surrounding whitespace */
	start = 0;
	while (start < len && (buf[start] == ' ' || buf[start] == '\t'))
	{
		start++;
	}
	while (len > start && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
						   buf[len - 1] == ' ' || buf[len - 1] == '\t'))
	{
		len--;
	}
	if (len == start)
	{
		DBG1(DBG_IKE, "xauth-otp: received an empty passcode");
		memwipe(buf, sizeof(buf));
		return FALSE;
	}
	*out = chunk_clone(chunk_create(buf + start, len - start));
	memwipe(buf, sizeof(buf));
	DBG1(DBG_IKE, "xauth-otp: sending %d digit/character passcode",
		 (int)out->len);
	return TRUE;
}

METHOD(xauth_method_t, initiate_peer, status_t,
	private_xauth_otp_t *this, cp_payload_t **out)
{
	/* peer never initiates */
	return FAILED;
}

METHOD(xauth_method_t, process_peer, status_t,
	private_xauth_otp_t *this, cp_payload_t *in, cp_payload_t **out)
{
	configuration_attribute_t *attr;
	enumerator_t *enumerator;
	shared_key_t *shared;
	cp_payload_t *cp;
	chunk_t msg, code;
	char prompt[128];

	snprintf(prompt, sizeof(prompt), "Passcode");

	enumerator = in->create_attribute_enumerator(in);
	while (enumerator->enumerate(enumerator, &attr))
	{
		if (attr->get_type(attr) == XAUTH_MESSAGE)
		{
			chunk_printable(attr->get_chunk(attr), &msg, '?');
			DBG1(DBG_CFG, "XAuth message: %.*s", (int)msg.len, msg.ptr);
			snprintf(prompt, sizeof(prompt), "%.*s", (int)msg.len, msg.ptr);
			free(msg.ptr);
		}
	}
	enumerator->destroy(enumerator);

	cp = cp_payload_create_type(PLV1_CONFIGURATION, CFG_REPLY);

	enumerator = in->create_attribute_enumerator(in);
	while (enumerator->enumerate(enumerator, &attr))
	{
		shared_key_type_t type = SHARED_EAP;

		switch (attr->get_type(attr))
		{
			case XAUTH_USER_NAME:
				cp->add_attribute(cp, configuration_attribute_create_chunk(
							PLV1_CONFIGURATION_ATTRIBUTE, XAUTH_USER_NAME,
							this->peer->get_encoding(this->peer)));
				break;
			case XAUTH_NEXT_PIN:
				type = SHARED_PIN;
				__attribute__((fallthrough));
			case XAUTH_USER_PASSWORD:
				shared = lib->credmgr->get_shared(lib->credmgr, type,
												  this->peer, this->server);
				if (shared)
				{
					cp->add_attribute(cp, configuration_attribute_create_chunk(
								PLV1_CONFIGURATION_ATTRIBUTE,
								attr->get_type(attr), shared->get_key(shared)));
					shared->destroy(shared);
					break;
				}
				/* no stored secret: ask interactively, same as for a passcode */
				DBG1(DBG_IKE, "no XAuth %s found for '%Y' - '%Y', prompting",
					 type == SHARED_EAP ? "password" : "PIN",
					 this->peer, this->server);
				__attribute__((fallthrough));
			case XAUTH_PASSCODE:
			case XAUTH_CHALLENGE:
			case XAUTH_ANSWER:
				if (!read_code(this, prompt, &code))
				{
					enumerator->destroy(enumerator);
					cp->destroy(cp);
					return FAILED;
				}
				cp->add_attribute(cp, configuration_attribute_create_chunk(
							PLV1_CONFIGURATION_ATTRIBUTE, attr->get_type(attr),
							code));
				chunk_clear(&code);
				break;
			default:
				break;
		}
	}
	enumerator->destroy(enumerator);

	*out = cp;
	return NEED_MORE;
}

METHOD(xauth_method_t, get_identity, identification_t*,
	private_xauth_otp_t *this)
{
	return this->peer;
}

METHOD(xauth_method_t, destroy, void,
	private_xauth_otp_t *this)
{
	this->server->destroy(this->server);
	this->peer->destroy(this->peer);
	free(this);
}

/*
 * Described in header.
 */
xauth_otp_t *xauth_otp_create_peer(identification_t *server,
								   identification_t *peer,
								   char *profile)
{
	private_xauth_otp_t *this;

	INIT(this,
		.public = {
			.xauth_method = {
				.initiate = _initiate_peer,
				.process = _process_peer,
				.get_identity = _get_identity,
				.destroy = _destroy,
			},
		},
		.server = server->clone(server),
		.peer = peer->clone(peer),
		/* Defaults live in /run under a charon.* name on purpose: Debian's
		 * AppArmor profile for charon grants "/run/charon.* rw" and nothing
		 * else below /run, so these work without touching the policy. */
		.fifo = lib->settings->get_str(lib->settings,
					"%s.plugins.xauth-otp.fifo", "/run/charon.otp-code",
					lib->ns),
		.prompt = lib->settings->get_str(lib->settings,
					"%s.plugins.xauth-otp.prompt", "/run/charon.otp-prompt",
					lib->ns),
		.timeout = lib->settings->get_int(lib->settings,
					"%s.plugins.xauth-otp.timeout", 90, lib->ns),
	);

	return &this->public;
}
