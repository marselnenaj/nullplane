cmake_minimum_required(VERSION 3.22)

project(nullplane-desktop
    VERSION 0.9.0
    DESCRIPTION "Nullplane Desktop - Local Agent Egress Firewall"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)

option(NULLPLANE_MACOS_LSUIELEMENT "Run macOS app bundle as menubar-only LSUIElement" OFF)

# Qt6::Network is linked strictly for QHostAddress IP-literal rejection and
# our fail-closed QQmlNetworkAccessManagerFactory that blocks all QML network egress.
find_package(Qt6 6.4 REQUIRED COMPONENTS
    Core
    Gui
    Quick
    QuickControls2
    Widgets
    Network
)

# macOS 26+ SDK removed the deprecated Carbon AGL.framework stub referenced by Qt 6.8.x FindWrapOpenGL.
if(APPLE)
    foreach(_np_qt_tgt IN ITEMS WrapOpenGL::WrapOpenGL Qt6::Gui Qt6::GuiPrivate Qt6::OpenGL)
        if(TARGET ${_np_qt_tgt})
            get_target_property(_np_qt_libs ${_np_qt_tgt} INTERFACE_LINK_LIBRARIES)
            if(_np_qt_libs)
                string(REGEX REPLACE "\\$<LINK_ONLY:-framework[ ;]+AGL>" "" _np_qt_libs "${_np_qt_libs}")
                string(REPLACE "-framework;AGL" "" _np_qt_libs "${_np_qt_libs}")
                string(REPLACE "-framework AGL" "" _np_qt_libs "${_np_qt_libs}")
                list(FILTER _np_qt_libs EXCLUDE REGEX "^$|(^|/)AGL(\\.framework)?$")
                set_target_properties(${_np_qt_tgt} PROPERTIES INTERFACE_LINK_LIBRARIES "${_np_qt_libs}")
            endif()
        endif()
    endforeach()
endif()

# Guard LGPLv3 dynamic-linking compliance (LGPLv3 Section 4(d)(1))
get_target_property(_nullplane_qt_core_type Qt6::Core TYPE)
if(_nullplane_qt_core_type STREQUAL "STATIC_LIBRARY")
    message(WARNING
        "Qt6::Core is a STATIC_LIBRARY. Nullplane Desktop is designed to dynamically link "
        "Qt 6 under LGPLv3 Section 4(d)(1). Distributing a static Qt 6 build requires a "
        "commercial Qt license or full LGPLv3 object/relinking compliance.")
endif()

qt_standard_project_setup()
if(COMMAND qt_policy)
    if(Qt6_VERSION VERSION_GREATER_EQUAL 6.5.0)
        qt_policy(SET QTP0001 NEW)
    endif()
    if(Qt6_VERSION VERSION_GREATER_EQUAL 6.8.0)
        qt_policy(SET QTP0004 NEW)
    endif()
endif()

qt_add_executable(nullplane-desktop
    src/main.cpp
    src/NullplaneBridge.h
    src/NullplaneBridge.cpp
)

target_compile_definitions(nullplane-desktop PRIVATE
    NULLPLANE_DESKTOP_VERSION="${PROJECT_VERSION}"
)

set_source_files_properties(qml/Theme.qml PROPERTIES
    QT_QML_SINGLETON_TYPE TRUE
    QT_RESOURCE_ALIAS Theme.qml
)
set_source_files_properties(qml/Main.qml PROPERTIES QT_RESOURCE_ALIAS Main.qml)
set_source_files_properties(qml/ShieldView.qml PROPERTIES QT_RESOURCE_ALIAS ShieldView.qml)
set_source_files_properties(qml/AgentsView.qml PROPERTIES QT_RESOURCE_ALIAS AgentsView.qml)
set_source_files_properties(qml/RecorderView.qml PROPERTIES QT_RESOURCE_ALIAS RecorderView.qml)
set_source_files_properties(qml/SettingsView.qml PROPERTIES QT_RESOURCE_ALIAS SettingsView.qml)

qt_add_qml_module(nullplane-desktop
    URI Nullplane.Desktop
    VERSION 1.0
    QML_FILES
        qml/Theme.qml
        qml/Main.qml
        qml/ShieldView.qml
        qml/AgentsView.qml
        qml/RecorderView.qml
        qml/SettingsView.qml
    RESOURCES
        assets/fonts/Geist-Variable.ttf
        assets/fonts/GeistMono-Variable.ttf
        assets/fonts/NullplaneDisplay-Regular.ttf
)

target_link_libraries(nullplane-desktop PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Quick
    Qt6::QuickControls2
    Qt6::Widgets
    Qt6::Network
)

if(MSVC)
    target_compile_options(nullplane-desktop PRIVATE /W4)
else()
    target_compile_options(nullplane-desktop PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(APPLE)
    if(NULLPLANE_MACOS_LSUIELEMENT)
        set(NULLPLANE_LSUIELEMENT_XML "<true/>")
    else()
        set(NULLPLANE_LSUIELEMENT_XML "<false/>")
    endif()
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/packaging/Info.plist.in"
        "${CMAKE_CURRENT_BINARY_DIR}/Info.plist"
        @ONLY
    )
    set_target_properties(nullplane-desktop PROPERTIES
        MACOSX_BUNDLE TRUE
        MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_BINARY_DIR}/Info.plist"
        MACOSX_BUNDLE_BUNDLE_NAME "Nullplane Desktop"
        MACOSX_BUNDLE_GUI_IDENTIFIER "dev.nullplane.desktop"
        MACOSX_BUNDLE_BUNDLE_VERSION "${PROJECT_VERSION}"
        MACOSX_BUNDLE_SHORT_VERSION_STRING "${PROJECT_VERSION}"
    )
elseif(WIN32)
    set_target_properties(nullplane-desktop PROPERTIES
        WIN32_EXECUTABLE TRUE
    )
endif()

include(GNUInstallDirs)

install(TARGETS nullplane-desktop
    BUNDLE DESTINATION .
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)

if(UNIX AND NOT APPLE)
    install(FILES packaging/nullplane-desktop.desktop
        DESTINATION "${CMAKE_INSTALL_DATADIR}/applications"
    )
    install(FILES assets/nullplane-mark.svg
        DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps"
        RENAME nullplane-desktop.svg
    )
endif()

# Install attribution notices and full verbatim license texts alongside the app
set(_nullplane_notice_file "${CMAKE_CURRENT_SOURCE_DIR}/../NOTICE")
set(_nullplane_notices_file "${CMAKE_CURRENT_SOURCE_DIR}/../THIRD_PARTY_NOTICES.md")
set(_nullplane_licenses_dir "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSES")
set(_nullplane_license_files
    "${_nullplane_licenses_dir}/Apache-2.0.txt"
    "${_nullplane_licenses_dir}/OFL-1.1.txt"
    "${_nullplane_licenses_dir}/LGPL-3.0-only.txt"
    "${_nullplane_licenses_dir}/GPL-3.0-only.txt"
)

if(APPLE)
    set(_nullplane_doc_dest "nullplane-desktop.app/Contents/Resources")
    set(_nullplane_lic_dest "nullplane-desktop.app/Contents/Resources/LICENSES")
elseif(WIN32)
    set(_nullplane_doc_dest ".")
    set(_nullplane_lic_dest "LICENSES")
else()
    set(_nullplane_doc_dest "${CMAKE_INSTALL_DATADIR}/doc/nullplane-desktop")
    set(_nullplane_lic_dest "${CMAKE_INSTALL_DATADIR}/licenses/nullplane-desktop")
endif()

if(EXISTS "${_nullplane_notice_file}")
    install(FILES "${_nullplane_notice_file}" DESTINATION "${_nullplane_doc_dest}")
endif()
if(EXISTS "${_nullplane_notices_file}")
    install(FILES "${_nullplane_notices_file}" DESTINATION "${_nullplane_doc_dest}")
endif()

foreach(_lic_file IN LISTS _nullplane_license_files)
    if(EXISTS "${_lic_file}")
        install(FILES "${_lic_file}" DESTINATION "${_nullplane_lic_dest}")
    endif()
endforeach()
