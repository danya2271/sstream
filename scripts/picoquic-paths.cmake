# Local compatibility fix for slipstream-picoquic 2ee2ecd1. When several
# routes disappear together, the upstream loop checks the departing path
# instead of its candidate replacement. Its sender requires a CID on path 0.
# Build a corrected copy, never edit the checkout or the pinned submodule.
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
  file(WRITE "${output}" "${code}")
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
  set(new "uint64_t rank = slipstream_send_rank(cnx->path[i]->app_path_ctx, current_time, cnx->path[i]->bytes_sent, cnx->path[i]->last_sent_time);\n                            if (rank < last_sent_cwin) {\n                                last_sent_cwin = rank;")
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
  set(output "${CMAKE_CURRENT_BINARY_DIR}/slipstream-sender.c")
  file(WRITE "${output}" "#include \"${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../include/slipstream_schedule.h\"\n${code}")
  get_target_property(sources picoquic-core SOURCES)
  list(REMOVE_ITEM sources picoquic/sender.c)
  list(APPEND sources "${output}")
  set_property(TARGET picoquic-core PROPERTY SOURCES "${sources}")
endfunction()
cmake_language(DEFER CALL slipstream_weighted_sender)
