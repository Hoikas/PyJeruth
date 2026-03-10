#    PyJeruth
#    Copyright (C) 2026  Adam 'Hoikas' Johnson <AdamJohnso AT gmail DOT com>
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU Affero General Public License as published by
#    the Free Software Foundation, either version 3 of the License, or
#    (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU Affero General Public License for more details.
#
#    You should have received a copy of the GNU Affero General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.

cmake_minimum_required(VERSION 3.24)
project(_pyjeruth LANGUAGES CXX)

# ============================================================================

include(FetchContent)
FetchContent_Declare(
    nanobind
    GIT_REPOSITORY "https://github.com/wjakob/nanobind.git"
    GIT_TAG v2.11.0
    OVERRIDE_FIND_PACKAGE
)

find_package(nanobind REQUIRED)
find_package(Python REQUIRED COMPONENTS Development.Module)

# ============================================================================

set(_pyjeruth_HEADERS
    src/crypt.h
)

set(_pyjeruth_SOURCES
    src/module.cpp
    src/rc4.cpp
    src/sha.cpp
)

nanobind_add_module(
    ${PROJECT_NAME}
    ${_pyjeruth_HEADERS}
    ${_pyjeruth_SOURCES}
)

target_compile_features(${PROJECT_NAME} PUBLIC cxx_std_23)

if(DEFINED PY_BUILD_CMAKE_IMPORT_NAME)
    install(TARGETS ${PROJECT_NAME} DESTINATION ${PY_BUILD_CMAKE_IMPORT_NAME})
endif()
