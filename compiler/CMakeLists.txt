cmake_minimum_required(VERSION 3.20)
project(AlkaliReplayTools LANGUAGES C CXX)

find_package(MLIR REQUIRED CONFIG)
list(APPEND CMAKE_MODULE_PATH "${LLVM_CMAKE_DIR}")
include(AddLLVM)

set(ALKALI_SOURCE_DIR "" CACHE PATH "Pinned Alkali source tree")
set(ALKALI_BUILD_DIR "" CACHE PATH "Matching Alkali build tree")
set(ALKALI_LIBRARY "" CACHE FILEPATH "Matching libMLIREP2.a")
foreach(input IN ITEMS "${ALKALI_SOURCE_DIR}/include/ep2/passes/Mapping.h"
                       "${ALKALI_SOURCE_DIR}/include/ep2/dialect/Dialect.h"
                       "${ALKALI_BUILD_DIR}/include/ep2/dialect/EP2Ops.h.inc"
                       "${ALKALI_LIBRARY}")
    if(NOT EXISTS "${input}")
        message(FATAL_ERROR "Missing Alkali SDK input ${input}")
    endif()
endforeach()

add_executable(alkali-map-arm alkali_arm/map.cpp)
add_executable(alkali-verify-rpc reassembly/verify.cpp)
add_executable(alkali-verify-steering steering/verify.cpp)
add_executable(alkali-ordered-split schedules/ordered_split.cpp)
add_executable(nfchain-describe nfchain/features/describe.cpp)
add_executable(nfchain-check-graph-buffers nfchain/graph/check_buffers.cpp)

foreach(tool IN ITEMS alkali-map-arm alkali-verify-rpc alkali-ordered-split
                      nfchain-describe nfchain-check-graph-buffers)
    target_compile_features(${tool} PRIVATE cxx_std_17)
    llvm_update_compile_flags(${tool})
    target_include_directories(${tool} PRIVATE "${ALKALI_SOURCE_DIR}/include"
        "${ALKALI_BUILD_DIR}/include" "${ALKALI_BUILD_DIR}/lib/ep2"
        ${LLVM_INCLUDE_DIRS} ${MLIR_INCLUDE_DIRS})
    target_link_libraries(${tool} PRIVATE "${ALKALI_LIBRARY}" MLIRParser MLIRIR
        MLIRTransforms MLIRAnalysis MLIRFuncDialect MLIRArithDialect
        MLIRControlFlowDialect MLIRAffineDialect MLIRMemRefDialect MLIRLLVMDialect
        MLIRSCFDialect MLIRTranslateLib MLIREmitCDialect MLIRTargetCpp)
endforeach()

target_link_libraries(alkali-verify-rpc PRIVATE LLVMCore LLVMIRReader)
target_compile_features(alkali-verify-steering PRIVATE cxx_std_17)
llvm_update_compile_flags(alkali-verify-steering)
target_include_directories(alkali-verify-steering SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_link_libraries(alkali-verify-steering PRIVATE LLVMCore LLVMIRReader LLVMAnalysis)
