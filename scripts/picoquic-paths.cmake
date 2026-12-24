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
