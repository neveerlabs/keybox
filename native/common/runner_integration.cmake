#
# Include after declaring the Flutter runner target. The target's own CMake
# file uses this helper so both Linux and Windows receive the native library.
#
function(keybox_link_vault_crypto runner_target)
  if(NOT TARGET "${runner_target}")
    message(FATAL_ERROR "keybox_link_vault_crypto: target '${runner_target}' does not exist")
  endif()

  add_subdirectory(
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}"
    "${CMAKE_CURRENT_BINARY_DIR}/keybox_vault_crypto"
  )

  add_custom_command(TARGET "${runner_target}" POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
      "$<TARGET_FILE:keybox_vault_crypto>"
      "$<TARGET_FILE_DIR:${runner_target}>"
    VERBATIM
  )

  if(WIN32)
    add_custom_command(TARGET "${runner_target}" POST_BUILD
      COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "$<TARGET_RUNTIME_DLLS:keybox_vault_crypto>"
        "$<TARGET_FILE_DIR:${runner_target}>"
      COMMAND_EXPAND_LISTS
      VERBATIM
    )
  endif()

  if(UNIX AND NOT APPLE)
    set_property(TARGET "${runner_target}" APPEND PROPERTY BUILD_RPATH "$ORIGIN")
    set_property(TARGET "${runner_target}" APPEND PROPERTY INSTALL_RPATH "$ORIGIN")
  endif()
endfunction()
