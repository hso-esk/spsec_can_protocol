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

/* Insecure side of a single-CAN LPC55S16 participant: the firmware application itself (interface
   name "app"); its frames are protected and sent on the secure bus, decrypted frames handed back. */

#ifndef CAN_APP_ENDPOINT_H
#define CAN_APP_ENDPOINT_H

#include "spsec_protocol_can.h" // CanFrame

// Return 1 and fill *frame_ptr when the application has a frame to send
// protected, 0 otherwise. Called from the participant loop; must not block.
signed char can_app_endpoint_poll(CanFrame *frame_ptr);

// A frame decrypted from the secure bus, addressed to this participant's
// insecure side.
void can_app_endpoint_deliver(const CanFrame *frame_ptr);

#endif // CAN_APP_ENDPOINT_H
