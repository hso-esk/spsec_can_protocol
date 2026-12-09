/*
 * Copyright (c) 2026
 *
 * Hochschule Offenburg, University of Applied Sciences
 * Institute for reliable Embedded Systems
 * and Communications Electronic (ivESK)
 *
 * This file is licensed as described in the "LICENSE" file
 * included within the root folder of this work.
 */

#ifndef CAN_BITRATE_H
#define CAN_BITRATE_H

#include <stdbool.h>

#include "spsec_registers.h"

// Applies CAN FD bitrate from register 7Bh (SPsec302 V40 2.3.5.5) on power cycle, before secured
// traffic; the CAN driver does it (can_port_set_bitrate): MCAN reprogram on LPC55S16, log only on Linux.
signed char can_bitrate_apply(const char *interface_name_ptr,
                              spsec_can_fd_bitrate_t bitrate_config);

// True if register 7Bh value @p bitrate_config names rates this platform's
// CAN driver can run (checked when the register is written).
bool can_bitrate_supported(spsec_can_fd_bitrate_t bitrate_config);

// Port hooks, implemented by port/<platform>/can_interface.c.
bool can_port_bitrate_supported(uint32_t nominal_bps, uint32_t data_bps);
signed char can_port_set_bitrate(const char *interface_name_ptr, uint32_t nominal_bps,
                                 uint32_t data_bps);

// Nominal bitrate enum -> bps (0 if invalid).
uint32_t can_bitrate_nominal_to_bps(uint8_t nominal_enum);

// Data-phase bitrate enum -> bps (0 if invalid).
uint32_t can_bitrate_data_to_bps(uint8_t data_enum);

#endif // CAN_BITRATE_H
