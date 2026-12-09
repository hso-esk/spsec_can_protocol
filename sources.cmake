# spsec_can_protocol: everything CAN-specific (SPsec302 CAN FD mapping); another transport replaces
# this repository. SPSEC_CAN_PORT selects the driver under port/ (linux: SocketCAN, lpc55s16: NXP MCAN).
if(NOT SPSEC_CAN_PORT)
    message(FATAL_ERROR "spsec_can_protocol: set SPSEC_CAN_PORT (linux|lpc55s16)")
endif()
set(SPSEC_CAN_PROTOCOL_SOURCES
    ${SPSEC_CAN_PROTOCOL_DIR}/spsec_protocol_can.c
    ${SPSEC_CAN_PROTOCOL_DIR}/protocol_handshake.c
    ${SPSEC_CAN_PROTOCOL_DIR}/protocol_session.c
    ${SPSEC_CAN_PROTOCOL_DIR}/protocol_register.c
    ${SPSEC_CAN_PROTOCOL_DIR}/participant_channel_can.c
    ${SPSEC_CAN_PROTOCOL_DIR}/participant_can.c
    ${SPSEC_CAN_PROTOCOL_DIR}/can_bitrate.c
    ${SPSEC_CAN_PROTOCOL_DIR}/dll_events.c
    ${SPSEC_CAN_PROTOCOL_DIR}/port/${SPSEC_CAN_PORT}/can_interface.c
)
set(SPSEC_CAN_PROTOCOL_INCLUDE_DIRS
    ${SPSEC_CAN_PROTOCOL_DIR}/include
    ${SPSEC_CAN_PROTOCOL_DIR}/port/${SPSEC_CAN_PORT})
