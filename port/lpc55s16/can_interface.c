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

/* CommChannel driver for the NXP LPC55S16: CAN FD on the on-chip MCAN ("mcan0") and the application
   endpoint ("app", can_app_endpoint.h) as insecure channel; Rx FIFO 0 drained by IRQ into a ring buffer. */

#include "communication_interface.h"
#include "can_app_endpoint.h"
#include "can_bitrate.h"
#include "spsec_common.h"
#include "spsec_protocol_can.h"
#include "timer.h"

#include <stdlib.h>
#include <string.h>

#include "fsl_mcan.h"

#ifndef SPSEC_MCAN_CLOCK_HZ
#define SPSEC_MCAN_CLOCK_HZ 50000000U
#endif

// Message RAM in SRAMX (the MCAN base address must be 64 KiB aligned); the
// linker script keeps this region free.
#define MCAN_MSG_RAM_BASE 0x04000000U
#define MCAN_ELEMENT_SIZE (8U + 64U)
#define MCAN_RX_FIFO0_OFS 0x0U
#define MCAN_RX_FIFO0_COUNT 32U
#define MCAN_TX_FIFO_OFS (MCAN_RX_FIFO0_OFS + MCAN_RX_FIFO0_COUNT * MCAN_ELEMENT_SIZE)
#define MCAN_TX_FIFO_COUNT 8U
#define MCAN_MSG_RAM_SIZE (MCAN_TX_FIFO_OFS + MCAN_TX_FIFO_COUNT * MCAN_ELEMENT_SIZE)

// Bit timing per rate at 50 MHz; segment values are register values (minus
// one), MCAN_Init derives the prescaler from rate and time quanta.
typedef struct {
  uint32_t bps;
  uint8_t seg1, seg2, sjw;
} mcan_phase_timing_t;

static const mcan_phase_timing_t k_nominal_timing[] = {
    {1000000U, 38U, 9U, 9U},   // prescaler 1: 1 + 39 + 10 = 50 tq, sample point 80 %
    {500000U, 83U, 14U, 14U},  // prescaler 1: 1 + 84 + 15 = 100 tq, 85 %
    {250000U, 83U, 14U, 14U},  // prescaler 2: 100 tq, 85 %
};
static const mcan_phase_timing_t k_data_timing[] = {
    {1000000U, 19U, 3U, 3U},   // prescaler 2: 1 + 20 + 4 = 25 tq, 84 %
    {2000000U, 19U, 3U, 3U},   // prescaler 1: 25 tq, 84 %
    {5000000U, 6U, 1U, 1U},    // prescaler 1: 1 + 7 + 2 = 10 tq, 80 %
};
static uint32_t s_nominal_bps = 500000U, s_data_bps = 2000000U;

static const mcan_phase_timing_t *find_timing(const mcan_phase_timing_t *table, size_t n, uint32_t bps) {
  for (size_t i = 0; i < n; i++)
    if (table[i].bps == bps)
      return &table[i];
  return NULL;
}

#define RX_RING_SIZE 64U // power of two
#define TX_WAIT_US 5000U

#define CHANNEL_MCAN 0
#define CHANNEL_APP 1

typedef struct {
  uint32_t can_id;
  uint8_t len;
  uint8_t data[64];
} RxSlot;

static const char *logger_name_ptr = "can_interface";
static const uint8_t s_dlc_to_len[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64};

static RxSlot s_rx_ring[RX_RING_SIZE];
static volatile uint32_t s_rx_head; // written by the ISR
static volatile uint32_t s_rx_tail; // written by the loop
static volatile uint32_t s_rx_dropped;
static bool s_mcan_open;

static uint8_t len_to_dlc(size_t len) {
  for (uint8_t dlc = 0; dlc < 16U; dlc++) {
    if (s_dlc_to_len[dlc] >= len)
      return dlc;
  }
  return 15U;
}

// Drain Rx FIFO 0 into the ring; element layout per the MCAN user manual
// (R0: ID/XTD, R1: DLC/FDF/BRS, then the data field).
static void mcan_drain_rx_fifo(void) {
  while ((CAN0->RXF0S & CAN_RXF0S_F0FL_MASK) != 0U) {
    uint32_t get_idx = (CAN0->RXF0S & CAN_RXF0S_F0GI_MASK) >> CAN_RXF0S_F0GI_SHIFT;
    const volatile uint32_t *elem_ptr =
        (const volatile uint32_t *)(MCAN_MSG_RAM_BASE + MCAN_RX_FIFO0_OFS + get_idx * MCAN_ELEMENT_SIZE);
    uint32_t r0 = elem_ptr[0];
    uint32_t r1 = elem_ptr[1];
    uint32_t head = s_rx_head;
    if (head - s_rx_tail < RX_RING_SIZE) {
      RxSlot *slot_ptr = &s_rx_ring[head % RX_RING_SIZE];
      bool xtd = (r0 & (1UL << 30)) != 0U;
      slot_ptr->can_id = xtd ? (r0 & 0x1FFFFFFFUL) : ((r0 >> 18) & 0x7FFUL);
      slot_ptr->len = s_dlc_to_len[(r1 >> 16) & 0xFU];
      const volatile uint8_t *data_ptr = (const volatile uint8_t *)&elem_ptr[2];
      for (uint8_t i = 0; i < slot_ptr->len; i++)
        slot_ptr->data[i] = data_ptr[i];
      s_rx_head = head + 1U;
    } else {
      s_rx_dropped++;
    }
    CAN0->RXF0A = get_idx;
  }
}

void CAN0_IRQ0_IRQHandler(void) {
  uint32_t ir = CAN0->IR;
  CAN0->IR = ir & (CAN_IR_RF0N_MASK | CAN_IR_RF0L_MASK | CAN_IR_RF0F_MASK | CAN_IR_BO_MASK);
  if ((ir & CAN_IR_RF0L_MASK) != 0U)
    s_rx_dropped++;
  mcan_drain_rx_fifo();
  SDK_ISR_EXIT_BARRIER;
}

static signed char mcan_open(void) {
  const mcan_phase_timing_t *nom = find_timing(k_nominal_timing, sizeof(k_nominal_timing) / sizeof(k_nominal_timing[0]), s_nominal_bps);
  const mcan_phase_timing_t *dat = find_timing(k_data_timing, sizeof(k_data_timing) / sizeof(k_data_timing[0]), s_data_bps);
  if (!nom || !dat)
    return -1;
  DisableIRQ(CAN0_IRQ0_IRQn);
  mcan_config_t config;
  MCAN_GetDefaultConfig(&config);
  config.baudRateA = s_nominal_bps;
  config.baudRateD = s_data_bps;
  config.enableCanfdNormal = true;
  config.enableCanfdSwitch = true;
  config.timingConfig.seg1 = nom->seg1;
  config.timingConfig.seg2 = nom->seg2;
  config.timingConfig.rJumpwidth = nom->sjw;
  config.timingConfig.dataseg1 = dat->seg1;
  config.timingConfig.dataseg2 = dat->seg2;
  config.timingConfig.datarJumpwidth = dat->sjw;
  MCAN_Init(CAN0, &config, SPSEC_MCAN_CLOCK_HZ);

  // Transmitter delay compensation at the data sample point, for the
  // prescaler-1 data rates (2 and 5 Mbit/s); TDCO in minimum time quanta.
  uint32_t data_tq = 1U + (dat->seg1 + 1U) + (dat->seg2 + 1U);
  if ((uint32_t)SPSEC_MCAN_CLOCK_HZ == s_data_bps * data_tq) {
    CAN0->DBTP |= CAN_DBTP_TDC_MASK;
    CAN0->TDCR = CAN_TDCR_TDCO(1U + dat->seg1 + 1U) | CAN_TDCR_TDCF(0U);
  } else {
    CAN0->DBTP &= ~CAN_DBTP_TDC_MASK;
  }

  mcan_frame_filter_config_t std_filter = {0};
  std_filter.idFormat = kMCAN_FrameIDStandard;
  std_filter.listSize = 0U;
  std_filter.nmFrame = kMCAN_acceptinFifo0;
  std_filter.remFrame = kMCAN_rejectFrame;
  mcan_frame_filter_config_t ext_filter = std_filter;
  ext_filter.idFormat = kMCAN_FrameIDExtend; // both lists empty: non-matching 11-bit and 29-bit frames go to Rx FIFO 0

  mcan_rx_fifo_config_t rx_fifo0 = {0};
  rx_fifo0.address = MCAN_RX_FIFO0_OFS;
  rx_fifo0.elementSize = MCAN_RX_FIFO0_COUNT;
  rx_fifo0.watermark = 0U;
  rx_fifo0.opmode = kMCAN_FifoBlocking;
  rx_fifo0.datafieldSize = kMCAN_64ByteDatafield;

  mcan_tx_buffer_config_t tx_buffer = {0};
  tx_buffer.address = MCAN_TX_FIFO_OFS;
  tx_buffer.dedicatedSize = 0U;
  tx_buffer.fqSize = MCAN_TX_FIFO_COUNT;
  tx_buffer.mode = kMCAN_txFifo;
  tx_buffer.datafieldSize = kMCAN_64ByteDatafield;

  mcan_memory_config_t memory = {0};
  memory.baseAddr = MCAN_MSG_RAM_BASE;
  memory.stdFilterCfg = &std_filter;
  memory.extFilterCfg = &ext_filter;
  memory.rxFifo0Cfg = &rx_fifo0;
  memory.txBufferCfg = &tx_buffer;
  memset((void *)MCAN_MSG_RAM_BASE, 0, MCAN_MSG_RAM_SIZE);
  if (MCAN_SetMessageRamConfig(CAN0, &memory) != kStatus_Success) {
    LOG_ERROR(logger_name_ptr, "MCAN message RAM configuration failed");
    return -1;
  }

  s_rx_head = s_rx_tail = s_rx_dropped = 0;
  MCAN_EnableInterrupts(CAN0, 0U, CAN_IE_RF0NE_MASK | CAN_IE_RF0LE_MASK | CAN_IE_BOE_MASK);
  NVIC_SetPriority(CAN0_IRQ0_IRQn, 1);
  EnableIRQ(CAN0_IRQ0_IRQn);
  MCAN_EnterNormalMode(CAN0);
  s_mcan_open = true;
  LOG_WARNING(logger_name_ptr, "MCAN CAN0 up: %lu kbit/s / %lu kbit/s CAN FD (ISO), BRS",
              (unsigned long)(s_nominal_bps / 1000U), (unsigned long)(s_data_bps / 1000U));
  return 0;
}

bool can_port_bitrate_supported(uint32_t nominal_bps, uint32_t data_bps) {
  return find_timing(k_nominal_timing, sizeof(k_nominal_timing) / sizeof(k_nominal_timing[0]), nominal_bps) &&
         find_timing(k_data_timing, sizeof(k_data_timing) / sizeof(k_data_timing[0]), data_bps);
}

// Register 7Bh at power-up: reopen the controller with the new rates.
signed char can_port_set_bitrate(const char *interface_name_ptr, uint32_t nominal_bps,
                                 uint32_t data_bps) {
  (void)interface_name_ptr;
  if (!can_port_bitrate_supported(nominal_bps, data_bps))
    return -1;
  if (nominal_bps == s_nominal_bps && data_bps == s_data_bps) {
    LOG_WARNING(logger_name_ptr, SPSEC_MSG("MCAN CAN0 at %lu kbit/s / %lu kbit/s CAN FD (register 7Bh, unchanged)", "MCAN %lu/%lu kbit/s (7Bh unchanged)"),
                (unsigned long)(nominal_bps / 1000U), (unsigned long)(data_bps / 1000U));
    return 0;
  }
  uint32_t old_nominal = s_nominal_bps, old_data = s_data_bps;
  s_nominal_bps = nominal_bps;
  s_data_bps = data_bps;
  if (s_mcan_open && mcan_open() != 0) {
    s_nominal_bps = old_nominal;
    s_data_bps = old_data;
    (void)mcan_open();
    return -1;
  }
  return 0;
}

signed char can_channel_init(CommChannel *channel_ptr, const char *interface_name_ptr,
                             int bitrate, int data_bitrate) {
  if (!channel_ptr || !interface_name_ptr)
    return -1;
  channel_ptr->bitrate = bitrate;
  channel_ptr->data_bitrate = data_bitrate;
  channel_ptr->interface_name_ptr = strdup(interface_name_ptr);
  if (strcmp(interface_name_ptr, "app") == 0) {
    channel_ptr->socket = CHANNEL_APP;
    LOG_INFO(logger_name_ptr, "Insecure channel: application endpoint");
    return 0;
  }
  if (strcmp(interface_name_ptr, "mcan0") != 0) {
    LOG_ERROR(logger_name_ptr, "Unknown interface '%s' (use mcan0 or app)", interface_name_ptr);
    channel_ptr->socket = -1;
    return -1;
  }
  if (!s_mcan_open && mcan_open() != 0) {
    channel_ptr->socket = -1;
    return -1;
  }
  channel_ptr->socket = CHANNEL_MCAN;
  return 0;
}

void can_channel_destroy(CommChannel *channel_ptr) {
  if (!channel_ptr)
    return;
  if (channel_ptr->socket == CHANNEL_MCAN && s_mcan_open) {
    DisableIRQ(CAN0_IRQ0_IRQn);
    MCAN_Deinit(CAN0);
    s_mcan_open = false;
  }
  channel_ptr->socket = -1;
  free(channel_ptr->interface_name_ptr);
  channel_ptr->interface_name_ptr = NULL;
}

static bool rx_ring_pop(CanFrame *out_frame_ptr) {
  if (s_rx_tail == s_rx_head)
    return false;
  const RxSlot *slot_ptr = &s_rx_ring[s_rx_tail % RX_RING_SIZE];
  memset(out_frame_ptr->data, 0, sizeof(out_frame_ptr->data));
  out_frame_ptr->can_id = slot_ptr->can_id;
  out_frame_ptr->len = slot_ptr->len;
  memcpy(out_frame_ptr->data, slot_ptr->data, slot_ptr->len);
  s_rx_tail = s_rx_tail + 1U;
  return true;
}

// Same contract as the Linux driver: 1 = frame, 0 = timeout, -1 = error.
// timeout_ms 0 waits without limit, as select() with no timeout does.
signed char can_channel_receive_frame(CommChannel *channel_ptr, CanFrame *out_frame_ptr,
                                      int timeout_ms) {
  if (!channel_ptr || !out_frame_ptr || channel_ptr->socket < 0)
    return -1;
  if (channel_ptr->socket == CHANNEL_APP)
    return can_app_endpoint_poll(out_frame_ptr) > 0 ? 1 : 0;
  uint64_t deadline_us = platform_monotonic_us() + (uint64_t)timeout_ms * 1000ULL;
  do {
    if (rx_ring_pop(out_frame_ptr))
      return 1;
    if ((CAN0->PSR & CAN_PSR_BO_MASK) != 0U)
      return -1;
  } while (timeout_ms == 0 || platform_monotonic_us() < deadline_us);
  return 0;
}

SPsecMessage *can_channel_receive(CommChannel *channel_ptr, int timeout) {
  CanFrame frame = {0};
  if (can_channel_receive_frame(channel_ptr, &frame, timeout) != 1)
    return NULL;
  AppData *ad_ptr = appdata_new(frame.can_id, frame.data, frame.len);
  if (!ad_ptr)
    return NULL;
  SPsecMessage *msg_ptr = spsecmessage_new(MSGTYPE_APP_DATA, ad_ptr);
  if (!msg_ptr) {
    appdata_free(ad_ptr);
    return NULL;
  }
  return msg_ptr;
}

SPsecMessage *participant_receive_insecure_channel_message(CommChannel *channel_ptr,
                                                           int timeout) {
  return can_channel_receive(channel_ptr, timeout);
}

static signed char mcan_send(uint32_t can_id, const uint8_t *data_ptr, size_t len) {
  uint64_t deadline_us = platform_monotonic_us() + TX_WAIT_US;
  while ((CAN0->TXFQS & CAN_TXFQS_TFQF_MASK) != 0U) {
    if (platform_monotonic_us() > deadline_us) {
      LOG_WARNING(logger_name_ptr, "TX FIFO full (bus idle or no ACK?)");
      return -1;
    }
  }
  uint32_t put_idx = (CAN0->TXFQS & CAN_TXFQS_TFQPI_MASK) >> CAN_TXFQS_TFQPI_SHIFT;
  volatile uint32_t *elem_ptr =
      (volatile uint32_t *)(MCAN_MSG_RAM_BASE + MCAN_TX_FIFO_OFS + put_idx * MCAN_ELEMENT_SIZE);
  uint8_t dlc = len_to_dlc(len);
  uint8_t padded[64] = {0};
  memcpy(padded, data_ptr, len);
  // T0: ID (11-bit standard in bits 28:18, or XTD + 29-bit). T1: DLC, BRS, FDF. SPsec302 v1.42:
  // IDs <= 0x7FF (CANopen data plane) go out as 11-bit frames, larger (control plane) as 29-bit.
  can_id &= 0x1FFFFFFFUL;
  elem_ptr[0] = (can_id > 0x7FFUL) ? ((1UL << 30) | can_id) : (can_id << 18);
  elem_ptr[1] = ((uint32_t)dlc << 16) | (1UL << 20) | (1UL << 21);
  for (uint32_t w = 0; w < (uint32_t)(s_dlc_to_len[dlc] + 3U) / 4U; w++) {
    elem_ptr[2 + w] = (uint32_t)padded[4 * w] | ((uint32_t)padded[4 * w + 1] << 8) |
                      ((uint32_t)padded[4 * w + 2] << 16) | ((uint32_t)padded[4 * w + 3] << 24);
  }
  CAN0->TXBAR = 1UL << put_idx;
  return 0;
}

// Send message_ptr; caller keeps ownership of it. FD, BRS; 11-bit ID when
// <= 0x7FF, else 29-bit, as the Linux driver sends on SocketCAN.
signed char channel_send_appdata(CommChannel *channel_ptr, AppData *message_ptr) {
  if (!channel_ptr || channel_ptr->socket < 0 || !message_ptr)
    return -1;
  if (message_ptr->data_len > 64U) {
    LOG_ERROR(logger_name_ptr, "AppData length %u exceeds CAN FD max 64",
              (unsigned)message_ptr->data_len);
    return -1;
  }
  if (channel_ptr->socket == CHANNEL_APP) {
    CanFrame frame = {0};
    frame.can_id = message_ptr->address;
    frame.len = (uint8_t)message_ptr->data_len;
    memcpy(frame.data, message_ptr->data_ptr, message_ptr->data_len);
    can_app_endpoint_deliver(&frame);
    return 0;
  }
  LOG_DEBUG(logger_name_ptr, "Sending frame: ID=%08x, Len=%u", (unsigned)message_ptr->address,
            (unsigned)message_ptr->data_len);
  return mcan_send(message_ptr->address, message_ptr->data_ptr, message_ptr->data_len);
}

// 0 while the controller is error active or passive, -1 when bus-off.
signed char can_channel_check_link_alive(CommChannel *channel_ptr) {
  if (!channel_ptr || channel_ptr->socket < 0)
    return -1;
  if (channel_ptr->socket == CHANNEL_APP)
    return 0;
  if (s_rx_dropped) {
    LOG_WARNING(logger_name_ptr, "%u received frame(s) dropped (ring or FIFO full)",
                (unsigned)s_rx_dropped);
    s_rx_dropped = 0;
  }
  return (CAN0->PSR & CAN_PSR_BO_MASK) != 0U ? -1 : 0;
}

// Bus-off recovery: MCAN sets INIT on bus-off; clearing it restarts the
// recovery sequence (128 x 11 recessive bits).
signed char can_channel_recover(CommChannel *channel_ptr) {
  if (!channel_ptr || channel_ptr->socket != CHANNEL_MCAN)
    return -1;
  LOG_WARNING(logger_name_ptr, "CAN0 bus-off, restarting the controller");
  MCAN_EnterNormalMode(CAN0);
  return 0;
}

__attribute__((weak)) signed char can_app_endpoint_poll(CanFrame *frame_ptr) {
  (void)frame_ptr;
  return 0;
}

__attribute__((weak)) void can_app_endpoint_deliver(const CanFrame *frame_ptr) {
  LOG_INFO(logger_name_ptr, "Insecure RX: id=%08x len=%u", (unsigned)frame_ptr->can_id,
           (unsigned)frame_ptr->len);
}
