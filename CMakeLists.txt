# Copyright (c) 2019, MariaDB corporation. All rights reserved.
# Copyright (c) 2026, lefred (Frédéric Descamps). All rights reserved.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; version 2 of the License.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1335  USA

cmake_minimum_required(VERSION 3.12)

project(crypto_extra CXX)

set(PLUGIN_NAME "crypto_extra")
set(PLUGIN_AUTHOR "lefred")
set(PLUGIN_VERSION "0.3.0")
set(PLUGIN_HEX_VERSION "0x0300")
set(PLUGIN_DESCRIPTION "MariaDB plugin adding cryptographic SQL functions (digest, HMAC, PBKDF2, Argon2id, AES-GCM)")

set(TYPE_PLUGIN_SOURCES crypto_extra.cc)

#
# Dependencies: OpenSSL and libargon2 (headers + library).
#
include(CheckIncludeFiles)

find_path(ARGON2_INCLUDE_DIR argon2.h)
find_library(ARGON2_LIBRARY argon2)

if(NOT ARGON2_INCLUDE_DIR OR NOT ARGON2_LIBRARY)
  message(STATUS
    "${PLUGIN_NAME} disabled: libargon2 development files are required "
    "(libargon2-dev / libargon2-devel)")
  return()
endif()

#
# New MariaDB external plugin infrastructure (Foundry).
# QUIET is important so older MariaDB versions / in-tree builds can fall
# back to MYSQL_ADD_PLUGIN().
#
find_package(mariadb-plugin QUIET)

if(COMMAND MARIADB_ADD_PLUGIN)

  message(STATUS "Building ${PLUGIN_NAME} using MARIADB_ADD_PLUGIN")

  find_package(OpenSSL REQUIRED COMPONENTS Crypto)

  MARIADB_ADD_PLUGIN(${PLUGIN_NAME}
    ${TYPE_PLUGIN_SOURCES}
    MODULE_ONLY
    RECOMPILE_FOR_EMBEDDED
    AUTHOR "${PLUGIN_AUTHOR}"
    VERSION "${PLUGIN_VERSION}"
    DESCRIPTION "${PLUGIN_DESCRIPTION}"
    LINK_LIBRARIES OpenSSL::Crypto ${ARGON2_LIBRARY}
  )

  target_include_directories(${PLUGIN_NAME} PRIVATE ${ARGON2_INCLUDE_DIR})
  target_compile_definitions(${PLUGIN_NAME} PRIVATE
    PLUGIN_AUTHOR="${PLUGIN_AUTHOR}"
    PLUGIN_VERSION="${PLUGIN_VERSION}"
    PLUGIN_HEX_VERSION=${PLUGIN_HEX_VERSION}
  )

  include(CPack)

elseif(COMMAND MYSQL_ADD_PLUGIN)

  #
  # Legacy in-tree build (plugin directory dropped into a server source
  # tree). Use the server's SSL configuration.
  #
  if(WITH_SSL STREQUAL "no")
    message(STATUS "${PLUGIN_NAME} disabled: SSL support is required")
    return()
  endif()

  message(STATUS "Building ${PLUGIN_NAME} using legacy MYSQL_ADD_PLUGIN")

  add_definitions(${SSL_DEFINES})
  include_directories(${ARGON2_INCLUDE_DIR})

  if(WITH_SSL STREQUAL "bundled")
    MYSQL_ADD_PLUGIN(${PLUGIN_NAME} ${TYPE_PLUGIN_SOURCES} STATIC_ONLY
                     LINK_LIBRARIES ${ARGON2_LIBRARY})
  else()
    MYSQL_ADD_PLUGIN(${PLUGIN_NAME} ${TYPE_PLUGIN_SOURCES} MODULE_ONLY
                     RECOMPILE_FOR_EMBEDDED
                     LINK_LIBRARIES ${SSL_LIBRARIES} ${ARGON2_LIBRARY})
  endif()

  if(TARGET ${PLUGIN_NAME})
    target_compile_definitions(${PLUGIN_NAME} PRIVATE
      PLUGIN_AUTHOR="${PLUGIN_AUTHOR}"
      PLUGIN_VERSION="${PLUGIN_VERSION}"
      PLUGIN_HEX_VERSION=${PLUGIN_HEX_VERSION}
    )
  endif()

else()

  message(FATAL_ERROR
    "Cannot build ${PLUGIN_NAME}: neither MARIADB_ADD_PLUGIN nor "
    "MYSQL_ADD_PLUGIN is available.")

endif()
