# CPack runs this script once per component in component-install mode (DEB/RPM).
# License and README belong in every package, while the example app is only
# meaningful for the single TGZ archive.
file(INSTALL ${CPACK_ADDITIONAL_INSTALL_RESOURCES} DESTINATION "${CMAKE_CURRENT_BINARY_DIR}")
if(NOT CMAKE_INSTALL_COMPONENT)
  file(INSTALL ${CPACK_ADDITIONAL_EXAMPLE_APP} DESTINATION "${CMAKE_CURRENT_BINARY_DIR}/example-app")
endif()
