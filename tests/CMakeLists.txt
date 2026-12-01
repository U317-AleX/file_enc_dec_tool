function(fenc_add_test name)
    cmake_parse_arguments(T "" "" "LIBS;ENV" ${ARGN})
    add_executable(${name} ${name}.cpp TestUtil.h)
    target_link_libraries(${name} PRIVATE fenc_core Qt6::Test ${T_LIBS})
    target_compile_options(${name} PRIVATE -Wall -Wextra)
    add_test(NAME ${name} COMMAND ${name})
    # 让 CTest 无论从哪个终端启动都能找到 Qt 与 MinGW 运行库
    get_target_property(_qmake Qt6::qmake IMPORTED_LOCATION)
    get_filename_component(_qtbin "${_qmake}" DIRECTORY)
    get_filename_component(_ccbin "${CMAKE_CXX_COMPILER}" DIRECTORY)
    set_tests_properties(${name} PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:${_qtbin};PATH=path_list_prepend:${_ccbin}"
        ENVIRONMENT "${T_ENV}"
        TIMEOUT 600)
endfunction()

fenc_add_test(test_crypto)
fenc_add_test(test_format)
fenc_add_test(test_der LIBS crypt32)
fenc_add_test(test_keystore LIBS fenc_ui)
fenc_add_test(test_roundtrip)
fenc_add_test(test_tamper)
fenc_add_test(test_fileops)
fenc_add_test(test_ui LIBS fenc_ui ENV "QT_QPA_PLATFORM=offscreen")
