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

#include "can_bitrate.h"
#include "spsec_common.h"
#include "spsec_registers.h"

static const char *logger_name_ptr = "can_bitrate";

uint32_t can_bitrate_nominal_to_bps(uint8_t nominal_enum) {
  switch (nominal_enum) {
  case SPSEC_CAN_NOMINAL_1000KBPS:
    return 1000000;
  case SPSEC_CAN_NOMINAL_800KBPS:
    return 800000;
  case SPSEC_CAN_NOMINAL_500KBPS:
    return 500000;
  case SPSEC_CAN_NOMINAL_250KBPS:
    return 250000;
  default:
    if (nominal_enum >= SPSEC_CAN_NOMINAL_MANUFACTURER_MIN) {
      // Manufacturer specific - return as-is (caller should handle)
      return nominal_enum * 1000; // Placeholder conversion
    }
    return 0;
  }
}

uint32_t can_bitrate_data_to_bps(uint8_t data_enum) {
  switch (data_enum) {
  case SPSEC_CAN_DATA_1MBPS:
    return 1000000;
  case SPSEC_CAN_DATA_2MBPS:
    return 2000000;
  case SPSEC_CAN_DATA_4MBPS:
    return 4000000;
  case SPSEC_CAN_DATA_5MBPS:
    return 5000000;
  default:
    if (data_enum >= SPSEC_CAN_DATA_MANUFACTURER_MIN) {
      // Manufacturer specific - return as-is (caller should handle)
      return data_enum * 1000000; // Placeholder conversion
    }
    return 0;
  }
}

bool can_bitrate_supported(spsec_can_fd_bitrate_t bitrate_config) {
  uint32_t nominal_bps = can_bitrate_nominal_to_bps(bitrate_config.rates.nominal_bitrate);
  uint32_t data_bps = can_bitrate_data_to_bps(bitrate_config.rates.data_bitrate);
  return nominal_bps != 0 && data_bps != 0 && can_port_bitrate_supported(nominal_bps, data_bps);
}

signed char can_bitrate_apply(const char *interface_name_ptr,
                              spsec_can_fd_bitrate_t bitrate_config) {
  if (!interface_name_ptr) {
    LOG_ERROR(logger_name_ptr, "Invalid interface name");
    return -1;
  }
  uint32_t nominal_bps = can_bitrate_nominal_to_bps(bitrate_config.rates.nominal_bitrate);
  uint32_t data_bps = can_bitrate_data_to_bps(bitrate_config.rates.data_bitrate);
  if (!can_bitrate_supported(bitrate_config)) {
    LOG_ERROR(logger_name_ptr,
              SPSEC_MSG("CAN FD bit rate 0x%02X / 0x%02X (%lu / %lu bit/s) not supported here: keeping the current rates", "CAN FD rate 0x%02X/0x%02X (%lu/%lu bit/s) unsupported, rates kept"),
              bitrate_config.rates.nominal_bitrate, bitrate_config.rates.data_bitrate,
              (unsigned long)nominal_bps, (unsigned long)data_bps);
    return -1;
  }
  return can_port_set_bitrate(interface_name_ptr, nominal_bps, data_bps);
}
