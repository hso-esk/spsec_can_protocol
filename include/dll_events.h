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

#ifndef DLL_EVENTS_H
#define DLL_EVENTS_H

#include "spsec_registers.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Optional DLL security events (SPsec302 V40 Section 8.2).

// DLL event detection context.
typedef struct {
  uint32_t last_received_can_id; // Last received CAN ID for duplicate detection
  uint64_t last_received_timestamp; // Timestamp of last received frame
  uint32_t last_content_sig;     // Signature of CAN ID, length and data of the last frame
  uint32_t pending_content_sig;  // Signature of the frame being checked (0: none)
  // Own used CAN IDs for the address guard: all control-plane IDs (13 cpmt x 2 modes = 26), sized 32;
  // an undersized array silently drops IDs from the guard set.
  uint32_t own_can_ids[32];
  uint8_t own_can_id_count;         // Number of own CAN IDs tracked
  bool rx_overrun_detected;         // Receive buffer overrun flag
  bool tx_overrun_detected;         // Transmit buffer overrun flag
} DLLEventContext;

signed char dll_events_init(DLLEventContext *ctx_ptr,
                            uint8_t own_participant_id);

void dll_events_cleanup(DLLEventContext *ctx_ptr);

// DLL_RX_OVERRUN (0xDE01). Returns 0 or the event code.
uint16_t dll_events_check_rx_overrun(DLLEventContext *ctx_ptr);

// DLL_TX_OVERRUN (0xDE02). Returns 0 or the event code.
uint16_t dll_events_check_tx_overrun(DLLEventContext *ctx_ptr);

// DLL_ADRID_GUARD (0xDE03): flags a frame using our own registered CAN ID.
uint16_t dll_events_check_address_guard(DLLEventContext *ctx_ptr,
                                        uint32_t can_id);

// Signature of a frame's length and data field (never 0); set the signature of
// the frame before dll_events_process_received_frame(), 0 skips the duplicate check.
uint32_t dll_events_content_signature(const uint8_t *data_ptr, size_t len);
void dll_events_set_frame_content(DLLEventContext *ctx_ptr, uint32_t sig);

// DLL_DUP_FRAME_IGNORED (0xDE04): flags a frame whose CAN ID, length and data
// equal those of the frame received immediately before it (SPsec302 v1.42 §8.2).
uint16_t dll_events_check_duplicate_frame(DLLEventContext *ctx_ptr,
                                          uint32_t can_id,
                                          uint64_t current_timestamp);

// Register a CAN ID as ours, for the address guard check above.
void dll_events_register_own_can_id(DLLEventContext *ctx_ptr, uint32_t can_id);

// Runs all DLL checks on a received frame; returns the first event code hit, or 0.
uint16_t dll_events_process_received_frame(DLLEventContext *ctx_ptr,
                                           uint32_t can_id,
                                           uint64_t current_timestamp);

#endif // DLL_EVENTS_H
