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
 * XAuth client method with support for interactive one-time passcodes.
 */
#ifndef XAUTH_OTP_H_
#define XAUTH_OTP_H_

typedef struct xauth_otp_t xauth_otp_t;

#include <sa/xauth/xauth_method.h>

/**
 * Implementation of the xauth_method_t interface reading cleartext secrets
 * from any credential set, and one-time passcodes from a FIFO.
 */
struct xauth_otp_t {

	/**
	 * Implemented xauth_method_t interface.
	 */
	xauth_method_t xauth_method;
};

/**
 * Creates the OTP XAuth method, acting as peer (client).
 *
 * @param server	ID of the XAuth server
 * @param peer		ID of the XAuth client
 * @param profile	configuration string
 * @return			xauth_otp_t object
 */
xauth_otp_t *xauth_otp_create_peer(identification_t *server,
								   identification_t *peer,
								   char *profile);

#endif /** XAUTH_OTP_H_ @}*/
