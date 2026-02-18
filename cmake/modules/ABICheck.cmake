# ABICheck.cmake
#
# Add targets for ABI compliance checking using libabigail
#
# Provides two targets:
#   abi-dump:  Generate ABI dumps for all libraries (for creating baselines)
#   abi-check: Check current libraries against baseline ABI dumps
#
# Usage:
#   cmake -DENABLE_ABI_CHECK=ON ..
#   ninja abi-dump    # Generate new baseline
#   ninja abi-check   # Check against baseline
#
# SPDX-License-Identifier: GPL-2.0-or-later

option(ENABLE_ABI_CHECK "Enable ABI compliance checking targets" OFF)

if(ENABLE_ABI_CHECK)
	find_program(ABIDW_EXECUTABLE abidw
		DOC "Path to abidw from libabigail"
	)
	find_program(ABIDIFF_EXECUTABLE abidiff
		DOC "Path to abidiff from libabigail"
	)

	if(NOT ABIDW_EXECUTABLE)
		message(WARNING "abidw not found - ABI checking disabled. Install libabigail.")
		set(ENABLE_ABI_CHECK OFF)
	elseif(NOT ABIDIFF_EXECUTABLE)
		message(WARNING "abidiff not found - ABI checking disabled. Install libabigail.")
		set(ENABLE_ABI_CHECK OFF)
	else()
		message(STATUS "ABI checking enabled using libabigail")
		message(STATUS "  abidw: ${ABIDW_EXECUTABLE}")
		message(STATUS "  abidiff: ${ABIDIFF_EXECUTABLE}")
	endif()
endif()

# ABI check is only supported on amd64/arm64 architectures
if(NOT MANIFEST_PROCESSOR_ARCHITECTURE STREQUAL "amd64" AND NOT MANIFEST_PROCESSOR_ARCHITECTURE STREQUAL "arm64")
	message(WARNING "ABI checking is only supported on amd64 and arm64 architectures.")
	set(ENABLE_ABI_CHECK OFF)
endif()

set(ABI_BASEVERSION "v${PROJECT_VERSION}_${MANIFEST_PROCESSOR_ARCHITECTURE}")
set(ABI_BASELINE_BASE_URL "https://dev-libs.wireshark.org/abi")

if(ENABLE_ABI_CHECK)
	set(ABI_BASELINE_READY FALSE)
	set(ABI_BASELINE_URL "${ABI_BASELINE_BASE_URL}/${ABI_BASEVERSION}")
	set(ABI_LOCAL_BASELINE_DIR "${CMAKE_SOURCE_DIR}/abi/${ABI_BASEVERSION}")
	set(ABI_DOWNLOADED_BASELINE_DIR "${CMAKE_BINARY_DIR}/abi/baseline/${ABI_BASEVERSION}")
	set(ABI_BASELINE_FILES
		libwsutil.abi
		libwiretap.abi
		libwireshark.abi
	)

if(EXISTS "${ABI_LOCAL_BASELINE_DIR}")
	set(ABI_MISSING_BASELINE_FILES)
	foreach(baseline_file IN LISTS ABI_BASELINE_FILES)
		if(NOT EXISTS "${ABI_LOCAL_BASELINE_DIR}/${baseline_file}")
			list(APPEND ABI_MISSING_BASELINE_FILES "${baseline_file}")
		endif()
	endforeach()
	if(ABI_MISSING_BASELINE_FILES)
		message(WARNING "Local ABI baseline directory ${ABI_LOCAL_BASELINE_DIR} is missing file(s): ${ABI_MISSING_BASELINE_FILES}")
	else()
		set(ABI_BASELINE_DIR "${ABI_LOCAL_BASELINE_DIR}")
		set(ABI_BASELINE_READY TRUE)
		message(STATUS "Using local ABI baseline: ${ABI_BASELINE_DIR}")
	endif()
endif()

if(NOT ABI_BASELINE_READY)
	set(ABI_BASELINE_DIR "${ABI_DOWNLOADED_BASELINE_DIR}")
	set(ABI_BASELINE_READY TRUE)
	file(MAKE_DIRECTORY "${ABI_BASELINE_DIR}")
	foreach(baseline_file IN LISTS ABI_BASELINE_FILES)
		set(local_baseline_file "${ABI_BASELINE_DIR}/${baseline_file}")
		if(NOT EXISTS "${local_baseline_file}")
			set(remote_url "${ABI_BASELINE_URL}/${baseline_file}")
			message(STATUS "Downloading ABI baseline ${baseline_file} from ${remote_url}")
			file(DOWNLOAD
				"${remote_url}"
				"${local_baseline_file}"
				STATUS download_status
			)
			list(POP_FRONT download_status download_result)
			if(NOT download_result EQUAL 0)
				list(LENGTH download_status download_status_len)
				if(download_status_len GREATER 0)
					list(GET download_status 0 download_message)
				else()
					set(download_message "Unknown error")
				endif()
				set(ABI_BASELINE_READY FALSE)
				message(WARNING "Unable to download ${remote_url}: ${download_message}")
				file(REMOVE "${local_baseline_file}")
				break()
			endif()
		endif()
	endforeach()
endif()

	# Output directory for generated dumps
	set(ABI_OUTPUT_DIR "${CMAKE_BINARY_DIR}/abi")

	# Common abidw flags to ensure portable ABI dumps
	set(ABIDW_FLAGS
		--no-corpus-path
		--no-comp-dir-path
		--exported-interfaces-only
	)

	# Create output directory
	file(MAKE_DIRECTORY ${ABI_OUTPUT_DIR})

	#
	# abi-dump target: Generate ABI dumps for all libraries
	#
	# Individual library dump targets
	add_custom_target(abi-dump-wsutil
		COMMAND ${ABIDW_EXECUTABLE} ${ABIDW_FLAGS}
			$<TARGET_FILE:wsutil> > ${ABI_OUTPUT_DIR}/libwsutil.abi
		DEPENDS wsutil
		COMMENT "Generating ABI dump for libwsutil"
		VERBATIM
	)

	add_custom_target(abi-dump-wiretap
		COMMAND ${ABIDW_EXECUTABLE} ${ABIDW_FLAGS}
			$<TARGET_FILE:wiretap> > ${ABI_OUTPUT_DIR}/libwiretap.abi
		DEPENDS wiretap
		COMMENT "Generating ABI dump for libwiretap"
		VERBATIM
	)

	add_custom_target(abi-dump-epan
		COMMAND ${ABIDW_EXECUTABLE} ${ABIDW_FLAGS}
			$<TARGET_FILE:epan> > ${ABI_OUTPUT_DIR}/libwireshark.abi
		DEPENDS epan
		COMMENT "Generating ABI dump for libwireshark (epan)"
		VERBATIM
	)

	# Combined dump target
	add_custom_target(abi-dump
		DEPENDS abi-dump-wsutil abi-dump-wiretap abi-dump-epan
		COMMENT "ABI dumps generated in ${ABI_OUTPUT_DIR}/"
	)

	set_target_properties(abi-dump abi-dump-wsutil abi-dump-wiretap abi-dump-epan
		PROPERTIES
			FOLDER "Auxiliary/ABI"
			EXCLUDE_FROM_ALL True
			EXCLUDE_FROM_DEFAULT_BUILD True
	)

	#
	# abi-check target: Check libraries against baseline
	#
	if(ABI_BASELINE_READY)
		message(STATUS "ABI baseline found: ${ABI_BASELINE_DIR}")

		# Individual library check targets
		add_custom_target(abi-check-wsutil
			COMMAND ${ABIDIFF_EXECUTABLE}
				${ABI_BASELINE_DIR}/libwsutil.abi
				$<TARGET_FILE:wsutil>
			DEPENDS wsutil
			COMMENT "Checking ABI compatibility for libwsutil"
			VERBATIM
		)

		add_custom_target(abi-check-wiretap
			COMMAND ${ABIDIFF_EXECUTABLE}
				${ABI_BASELINE_DIR}/libwiretap.abi
				$<TARGET_FILE:wiretap>
			DEPENDS wiretap
			COMMENT "Checking ABI compatibility for libwiretap"
			VERBATIM
		)

		add_custom_target(abi-check-epan
			COMMAND ${ABIDIFF_EXECUTABLE}
				${ABI_BASELINE_DIR}/libwireshark.abi
				$<TARGET_FILE:epan>
			DEPENDS epan
			COMMENT "Checking ABI compatibility for libwireshark (epan)"
			VERBATIM
		)

		# Combined check target
		add_custom_target(abi-check
			DEPENDS abi-check-wsutil abi-check-wiretap abi-check-epan
			COMMENT "ABI compatibility check complete"
		)

		set_target_properties(abi-check abi-check-wsutil abi-check-wiretap abi-check-epan
			PROPERTIES
				FOLDER "Auxiliary/ABI"
				EXCLUDE_FROM_ALL True
				EXCLUDE_FROM_DEFAULT_BUILD True
		)
	else()
		message(STATUS "No ABI baseline for ${ABI_BASEVERSION}")
		message(STATUS "  Attempted download from ${ABI_BASELINE_URL}")
		message(STATUS "  Run 'ninja abi-dump' to generate baseline and publish it to ${ABI_BASELINE_URL}")

		# Create a placeholder target that explains the situation
		add_custom_target(abi-check
			COMMAND ${CMAKE_COMMAND} -E echo "No ABI baseline found for version ${ABI_BASEVERSION}"
			COMMAND ${CMAKE_COMMAND} -E echo "Attempted download from ${ABI_BASELINE_URL}"
			COMMAND ${CMAKE_COMMAND} -E echo "Generate baseline with: tools/abi/create_abi_dump.sh v${PROJECT_VERSION} ${MANIFEST_PROCESSOR_ARCHITECTURE}"
			COMMAND ${CMAKE_COMMAND} -E echo "Then upload ${ABI_OUTPUT_DIR}/*.abi to ${ABI_BASELINE_URL}"
			COMMAND ${CMAKE_COMMAND} -E false
			COMMENT "ABI check failed - no baseline"
		)

		set_target_properties(abi-check
			PROPERTIES
				FOLDER "Auxiliary/ABI"
				EXCLUDE_FROM_ALL True
				EXCLUDE_FROM_DEFAULT_BUILD True
		)
	endif()
endif()
