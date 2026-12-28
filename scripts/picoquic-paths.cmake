# Local compatibility fix for slipstream-picoquic 2ee2ecd1. When several
# routes disappear together, the upstream loop checks the departing path
# instead of its candidate replacement. Its sender requires a CID on path 0.
# Build a corrected copy, never edit the checkout or the pinned submodule.
# Four translation units in the pinned fork use the private
# packet ACK array or path admission bound. Compile all four against the
# same generated header. Leave the unrelated per-path CID default alone.
function(slipstream_path_capacity)
  file(READ "${CMAKE_CURRENT_SOURCE_DIR}/picoquic/picoquic_internal.h" header)
  string(FIND "${header}" "#define PICOQUIC_NB_PATH_TARGET 8" offset)
  if(offset EQUAL -1)
    message(FATAL_ERROR "Review the picoquic path and ACK table sizes")
  endif()
  string(REPLACE "#define PICOQUIC_NB_PATH_TARGET 8"
    "#include \"${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../include/slipstream_limits.h\"\n#define PICOQUIC_NB_PATH_TARGET SLIPSTREAM_MAX_RESOLVER_PATHS"
    header "${header}")
  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/slipstream-internal.h" "${header}")
  get_target_property(sources picoquic-core SOURCES)
  foreach(unit packet frames loss_recovery)
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/picoquic/${unit}.c" code)
    if(unit STREQUAL "packet")
      # Record only successfully decoded 1-RTT packets, never unverified
      # UDP lengths, skipped packet numbers or empty DNS replies.
      set(old [=[path_x->received += (uint64_t)ph->offset + ph->payload_length +
                    picoquic_get_checksum_length(cnx, picoquic_epoch_1rtt);]=])
      set(new [=[uint64_t received_size = (uint64_t)ph->offset + ph->payload_length +
                    picoquic_get_checksum_length(cnx, picoquic_epoch_1rtt);
                path_x->received += received_size;
                if (cnx->client_mode && path_x->app_path_ctx) {
                    slipstream_share_t* share = path_x->app_path_ctx;
                    slipstream_rx_note(&share->rx, received_size);
                    share->quiet_until = 0;
                }]=])
      string(FIND "${code}" "${old}" offset)
      if(offset EQUAL -1)
        message(FATAL_ERROR "Review the authenticated receive counter")
      endif()
      string(REPLACE "${old}" "${new}" code "${code}")
      set(code "#include \"${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../include/slipstream_schedule.h\"\n${code}")
    elseif(unit STREQUAL "loss_recovery")
      # An ACK trap is a sequence placeholder, not a transmitted packet.
      # With a retransmission already selected on another path we only
      # update this queue's timer. Match the regular dequeue loop: request
      # an immediate pass for a pathless entry, without reading its RTT.
      set(old "int is_probably_lost = picoquic_is_packet_probably_lost(cnx, old_p, current_time, &next_retransmit_time,")
      set(new "int is_probably_lost = old_p->send_path == NULL || picoquic_is_packet_probably_lost(cnx, old_p, current_time, &next_retransmit_time,")
      string(FIND "${code}" "${old}" offset)
      if(offset EQUAL -1)
        message(FATAL_ERROR "Review the multipath retransmit wake-up calculation")
      endif()
      string(REPLACE "${old}" "${new}" code "${code}")
    elseif(unit STREQUAL "frames")
      string(REPLACE "if (path_i > PICOQUIC_NB_PATH_TARGET)" "if (path_i >= PICOQUIC_NB_PATH_TARGET)" code "${code}")
      # A DNS query may not fit ACKs for all paths. Repeating every old ACK
      # from index zero leaves later ACKs pending forever. Start with the
      # oldest outstanding path, skipping already reported ranges. Preserve
      # the normal ACK-of-ACK refresh every 8 packets and deferred flags.
      set(old [=[        for (int path_id = 0; path_id < cnx->nb_paths; path_id++) {
            if (bytes != NULL) {
                ack_ctx = &cnx->path[path_id]->ack_ctx;
                bytes = picoquic_format_ack_frame_in_context]=])
      set(new [=[        int first = 0;
        uint64_t oldest = UINT64_MAX;
        for (int i = 0; i < cnx->nb_paths; i++) {
            picoquic_ack_context_track_t* a = &cnx->path[i]->ack_ctx.act[is_opportunistic];
            if (a->ack_needed && a->time_oldest_unack_packet_received < oldest) {
                oldest = a->time_oldest_unack_packet_received;
                first = i;
            }
        }
        for (int n = 0; n < cnx->nb_paths; n++) {
            int path_id = (first + n) % cnx->nb_paths;
            if (bytes != NULL) {
                ack_ctx = &cnx->path[path_id]->ack_ctx;
                picoquic_ack_context_track_t* a = &ack_ctx->act[is_opportunistic];
                uint64_t largest = picoquic_sack_list_last(&ack_ctx->sack_list);
                if (!a->ack_needed && !a->ack_after_fin &&
                    (largest == UINT64_MAX || largest < a->highest_ack_sent + 8)) continue;
                if (bytes_max - bytes < 24) {
                    ack_still_needed |= a->ack_needed;
                    ack_after_fin |= a->ack_after_fin;
                    if (a->ack_needed) *more_data = 1;
                    continue;
                }
                bytes = picoquic_format_ack_frame_in_context]=])
      string(FIND "${code}" "${old}" offset)
      if(offset EQUAL -1)
        message(FATAL_ERROR "Review the multipath ACK formatter")
      endif()
      string(REPLACE "${old}" "${new}" code "${code}")
    endif()
    set(output "${CMAKE_CURRENT_BINARY_DIR}/slipstream-${unit}.c")
    file(WRITE "${output}" "#include \"slipstream-internal.h\"\n${code}")
    list(REMOVE_ITEM sources "picoquic/${unit}.c")
    list(APPEND sources "${output}")
  endforeach()
  set_property(TARGET picoquic-core PROPERTY SOURCES "${sources}")
endfunction()
cmake_language(DEFER CALL slipstream_path_capacity)

function(slipstream_path_fix)
  set(source "${CMAKE_CURRENT_SOURCE_DIR}/picoquic/quicctx.c")
  set(output "${CMAKE_CURRENT_BINARY_DIR}/slipstream-quicctx.c")
  file(READ "${source}" code)
  set(old "if (cnx->path[path_index]->p_remote_cnxid != NULL) {\n                        alt_path0 = i;")
  set(new "if (cnx->path[i]->p_remote_cnxid != NULL && !cnx->path[i]->path_is_demoted && !cnx->path[i]->challenge_failed) {\n                        alt_path0 = i;")
  string(FIND "${code}" "${old}" offset)
  if(offset EQUAL -1)
    message(FATAL_ERROR "Review the Slipstream path promotion fix for this picoquic revision")
  endif()
  string(REPLACE "${old}" "${new}" code "${code}")
  string(REPLACE "tp->active_connection_id_limit = PICOQUIC_NB_PATH_TARGET;" "tp->active_connection_id_limit = 8;" code "${code}")
  file(WRITE "${output}" "#include \"slipstream-internal.h\"\n${code}")
  get_target_property(sources picoquic-core SOURCES)
  list(REMOVE_ITEM sources picoquic/quicctx.c)
  list(APPEND sources "${output}")
  set_property(TARGET picoquic-core PROPERTY SOURCES "${sources}")
endfunction()
cmake_language(DEFER CALL slipstream_path_fix)

# Weight eligible data paths and space new bulk traffic on overloaded routes.
function(slipstream_weighted_sender)
  file(READ "${CMAKE_CURRENT_SOURCE_DIR}/picoquic/sender.c" code)
  set(old "if (cnx->path[i]->last_sent_time < last_sent_cwin) {\n                                last_sent_cwin = cnx->path[i]->last_sent_time;")
  set(new "uint64_t rank = slipstream_route_rank(cnx->path[i]->app_path_ctx, current_time, cnx->path[i]->bytes_sent, cnx->path[i]->last_sent_time, next_stream != NULL && next_stream->stream_priority <= 2, next_stream == NULL);\n                            if (rank < last_sent_cwin) {\n                                last_sent_cwin = rank;")
  string(FIND "${code}" "${old}" offset)
  if(offset EQUAL -1)
    message(FATAL_ERROR "Review the Slipstream data path scheduler for this picoquic revision")
  endif()
  string(REPLACE "${old}" "${new}" code "${code}")
  # Prefer another eligible path while this one cools down, and enforce
  # the same interval on the fallback path. Already formatted frames
  # (including ACKs and retransmissions) and PTO probes must go through.
  set(old "if (cnx->path[i]->bytes_in_transit < cnx->path[i]->cwin &&")
  set(new [=[if (slipstream_upload_ready(cnx->path[i]->app_path_ctx, current_time,
                                cnx->path[i]->last_sent_time, next_wake_time) &&
                            cnx->path[i]->bytes_in_transit < cnx->path[i]->cwin &&]=])
  string(FIND "${code}" "${old}" offset)
  if(offset EQUAL -1)
    message(FATAL_ERROR "Review the Slipstream upload path selector for this picoquic revision")
  endif()
  string(REPLACE "${old}" "${new}" code "${code}")
  set(old "if ((path_x->cwin < path_x->bytes_in_transit || cnx->quic->cwin_max < path_x->bytes_in_transit)")
  set(new [=[const slipstream_share_t* share = path_x->app_path_ctx;
                if (length <= header_length && !path_x->is_pto_required &&
                    !slipstream_upload_ready(share, current_time, path_x->last_sent_time, next_wake_time)) {
                    /* Timed wake-up scheduled; no new bulk data on this path yet. */
                } else if ((path_x->cwin < path_x->bytes_in_transit || cnx->quic->cwin_max < path_x->bytes_in_transit)]=])
  string(FIND "${code}" "${old}" offset)
  if(offset EQUAL -1)
    message(FATAL_ERROR "Review the Slipstream upload wake-up for this picoquic revision")
  endif()
  string(REPLACE "${old}" "${new}" code "${code}")
  # Limit only the optional poll frame. Do not retain a deferred request:
  # incoming packets and the independent app timer arm the next opportunity.
  set(old [=[if (ret == 0 && cnx->is_poll_requested && length <= header_length) {
                        if (bytes_next < bytes_max) {
                            *bytes_next++ = picoquic_frame_type_poll;
                            length++;
                            cnx->is_poll_requested = 0;
                        }
                    }]=])
  set(new [=[if (ret == 0 && cnx->is_poll_requested && length <= header_length && bytes_next < bytes_max) {
                        cnx->is_poll_requested = 0;
                        if (slipstream_poll_ready(share, current_time, path_x->last_sent_time)) {
                            uint8_t* fresh = bytes_next;
                            if (share && share->download && cnx->client_mode && cnx->is_multipath_enabled &&
                                !path_x->is_pto_required && length == header_length && bytes_next == bytes + length)
                                bytes_next = slipstream_short_repeat(cnx, path_x, current_time, fresh, bytes_max);
                            if (bytes_next == fresh) *bytes_next++ = picoquic_frame_type_poll;
                            else is_pure_ack = 0;
                            length = bytes_next - bytes;
                        }
                    }]=])
  string(FIND "${code}" "${old}" offset)
  if(offset EQUAL -1)
    message(FATAL_ERROR "Review the Slipstream optional poll frame")
  endif()
  string(REPLACE "${old}" "${new}" code "${code}")
  # Only consider newly formatted stream frames. Do not copy previously
  # repeated frames or create a separate transmission for a short request.
  set(old [=[                bytes_next = picoquic_format_available_stream_frames(cnx, path_x, bytes_next, bytes_max, UINT64_MAX,
                    &more_data_this_round, is_pure_ack, &stream_tried_and_failed, ret);]=])
  set(new [=[                if (current_priority == 4 && cnx->client_mode && cnx->is_multipath_enabled)
                    bytes_next = slipstream_short_repeat(cnx, path_x, current_time, bytes_next, bytes_max);
                uint8_t* fresh = bytes_next;
                bytes_next = picoquic_format_available_stream_frames(cnx, path_x, bytes_next, bytes_max, UINT64_MAX,
                    &more_data_this_round, is_pure_ack, &stream_tried_and_failed, ret);
                bytes_next = slipstream_short_finish(bytes_first, fresh, bytes_next, is_pure_ack);
                if (*ret == 0 && current_priority <= 2 && cnx->client_mode && cnx->is_multipath_enabled && bytes_next > fresh)
                    slipstream_short_note(cnx, path_x, current_time, fresh, bytes_next);]=])
  string(FIND "${code}" "${old}" offset)
  if(offset EQUAL -1)
    message(FATAL_ERROR "Review the Slipstream stream scheduler")
  endif()
  string(REPLACE "${old}" "${new}" code "${code}")
  set(output "${CMAKE_CURRENT_BINARY_DIR}/slipstream-sender.c")
  file(WRITE "${output}" "#include \"slipstream-internal.h\"\n#include \"${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../include/slipstream_schedule.h\"\n#include \"${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../include/slipstream_short.h\"\n${code}")
  get_target_property(sources picoquic-core SOURCES)
  list(REMOVE_ITEM sources picoquic/sender.c)
  list(APPEND sources "${output}")
  set_property(TARGET picoquic-core PROPERTY SOURCES "${sources}")
endfunction()
cmake_language(DEFER CALL slipstream_weighted_sender)
