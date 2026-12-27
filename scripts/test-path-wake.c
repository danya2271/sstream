/* Exercise the private timer helper from the actual patched source without
 * exporting test hooks from the QUIC library. No network or clock needed. */
#include "slipstream-loss_recovery.c"

int main(void) {
    picoquic_quic_t quic = {0};
    picoquic_cnx_t cnx = {0};
    picoquic_packet_t placeholder = {0};
    cnx.quic = &quic;
    cnx.is_multipath_enabled = 1;
    placeholder.pc = picoquic_packet_context_application;
    placeholder.ptype = picoquic_packet_1rtt_protected;
    placeholder.is_ack_trap = 1;
    uint64_t wake = UINT64_MAX;
    picoquic_set_wake_up_from_packet_retransmit(&cnx, &placeholder, 1000, &wake);
    return wake != 1000 || placeholder.send_path != NULL;
}
