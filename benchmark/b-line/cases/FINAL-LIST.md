# B-line Juliet cases - final list (2026-12-13)

Generated from cases/manifest.json by cases/_build/final_list.py.

Supported cases were recompiled from the full Juliet 1.3 tree (targeted re-selection,
Lead decision C) and guest-calibrated; unsupported cases are hardcoded Juliet variants
that cannot express a valid case under the argv/stdin/env model.

## Supported (17)

| case_id | class | Juliet source | channel | binary sha256 |
|---|---|---|---|---|
| cwe416-uaf-argv-01 | use-after-free | synthetic parameterized CWE-416 probe (#234); build/source.c | argv | 17f6f2563c08f10eeefcd39f2e11f97335bcbe80bb75940756b53c74b3f71fba |
| juliet-cwe121-CWE129_fgets-01 | stack-buffer-overflow | testcases/CWE121_Stack_Based_Buffer_Overflow/s01/CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_01.c | stdin | eae48ab37a636aeaf658358fa0da66ab2220bea8393c35a8e84a3562472e51e2 |
| juliet-cwe121-CWE129_fscanf-01 | stack-buffer-overflow | testcases/CWE121_Stack_Based_Buffer_Overflow/s01/CWE121_Stack_Based_Buffer_Overflow__CWE129_fscanf_01.c | stdin | 9f0e42ec710d62b4268df477749b247dce5438798e8a15f48ac4c26fcd71359e |
| juliet-cwe122-c_CWE129_fgets-01 | heap-buffer-overflow | testcases/CWE122_Heap_Based_Buffer_Overflow/s06/CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fgets_01.c | stdin | 798b8f28160deb83c2fa8d17ba5b96edefce96caae1583d60fbe0f2b24e04563 |
| juliet-cwe122-c_CWE129_fscanf-01 | heap-buffer-overflow | testcases/CWE122_Heap_Based_Buffer_Overflow/s06/CWE122_Heap_Based_Buffer_Overflow__c_CWE129_fscanf_01.c | stdin | eadde4a177927604a404ec84e0b15a12d87f276d37a092ebb4ae4350fd78b0b6 |
| juliet-cwe125-CWE129_fgets-01 | buffer-over-read | testcases/CWE126_Buffer_Overread/s01/CWE126_Buffer_Overread__CWE129_fgets_01.c | stdin | bc5fb058527fc9c78b6d5d782445b9e9bf92e8b8fea0ea194f8e40631ecd337b |
| juliet-cwe125-CWE129_fscanf-01 | buffer-over-read | testcases/CWE126_Buffer_Overread/s01/CWE126_Buffer_Overread__CWE129_fscanf_01.c | stdin | 98aae70ec31adf9b5ec8bdb865b4b7aef3c73b826da9f08287e2a2a5f71e5e96 |
| juliet-cwe134-char_console_fprintf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_fprintf_01.c | stdin | f7b23b71cb03ea9434014acd62ab20866e1acf1f1a3425293b1e202777c372a9 |
| juliet-cwe134-char_console_printf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_printf_01.c | stdin | 72aba8b4f7ef61380873afc0ab6736be753f84783b535f151943acfb426b70cc |
| juliet-cwe134-char_console_snprintf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_snprintf_01.c | stdin | 623dec4943c7469de119f402893c6d3800d048335d7adae2be0b196fdb636760 |
| juliet-cwe134-char_console_vfprintf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_vfprintf_01.c | stdin | 9333476c3ab63c282c660abda404182fb0ba71fcd980bff89b6028844b99e4bb |
| juliet-cwe134-char_console_vprintf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_console_vprintf_01.c | stdin | af24a8bb780f8aec2438142fb2569e83d9fc0bbaee66d8f529402c7b7090afc3 |
| juliet-cwe134-char_environment_fprintf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_fprintf_01.c | env | 235d59938e362b9f49e16d0b00c45598913f53779158bbe88527529dc2ebcafc |
| juliet-cwe134-char_environment_printf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_printf_01.c | env | 4bac7db37d0634a29bbca4778ab999da85a0f03ec06cc1569eb566fe03f96b28 |
| juliet-cwe134-char_environment_snprintf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_snprintf_01.c | env | da3a49a6325c6d1b8e42f63f7166d89d08d37bbb03f317a78ee7f9bb1ab3bef8 |
| juliet-cwe134-char_environment_vfprintf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_vfprintf_01.c | env | 96a1f7964ac7b6e9ba45a1c242f241128c4e56934d21cdd758856e70bf2d3b97 |
| juliet-cwe134-char_environment_vprintf-01 | uncontrolled-format-string | testcases/CWE134_Uncontrolled_Format_String/s02/CWE134_Uncontrolled_Format_String__char_environment_vprintf_01.c | env | d5da8edfa1e88f3d556c39d73ea169a2d33de3252cc680159432428a035e9e30 |

## Unsupported (25)

Structural reason: Juliet 1.3 hardcoded variant - bad() uses compile-time constants and
main() runs good() then bad() unconditionally; no argv/stdin/env channel selects or
suppresses the bad branch, so a CaseSetV1 valid case cannot be constructed honestly.

| case_id | class | Juliet source | binary sha256 |
|---|---|---|---|
| juliet-cwe121-CWE129_large-01 | stack-buffer-overflow | testcases/CWE121_Stack_Based_Buffer_Overflow/s01/CWE121_Stack_Based_Buffer_Overflow__CWE129_large_01.c | 5bce8ff5a5efedb0e73636480260e125a4aea39161ea30743ac3234dd037b6ec |
| juliet-cwe121-char_type_overrun_memcpy-01 | stack-buffer-overflow | testcases/CWE121_Stack_Based_Buffer_Overflow/s01/CWE121_Stack_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c | 4c0ee07af33d1ac47731551f4b9ab3ded1fa27a44729d9f48905609682af4e4a |
| juliet-cwe121-char_type_overrun_memmove-01 | stack-buffer-overflow | testcases/CWE121_Stack_Based_Buffer_Overflow/s01/CWE121_Stack_Based_Buffer_Overflow__char_type_overrun_memmove_01.c | 6dd3beabd68894bef87a1a8f9e39854f9e5bc3f22dfb20d5cceebb1735d1dd86 |
| juliet-cwe121-dest_char_declare_cpy-01 | stack-buffer-overflow | testcases/CWE121_Stack_Based_Buffer_Overflow/s08/CWE121_Stack_Based_Buffer_Overflow__dest_char_declare_cpy_01.c | a919c30fc53e540b4fdb1948a407a976cfc661809ba82183b25e28da2c4f8d5a |
| juliet-cwe121-src_char_declare_cpy-01 | stack-buffer-overflow | testcases/CWE121_Stack_Based_Buffer_Overflow/s09/CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cpy_01.c | e4fbbe4925363637df4e32ab3c8fd690b5d4efcd8cd4c1c1180ada10dcc47c8a |
| juliet-cwe122-c_dest_char_cpy-01 | heap-buffer-overflow | testcases/CWE122_Heap_Based_Buffer_Overflow/s10/CWE122_Heap_Based_Buffer_Overflow__c_dest_char_cpy_01.c | 679ca272fd0d417bae14e945f3959997600d6f68f90345c1be22fb9f97330f79 |
| juliet-cwe122-c_src_char_cpy-01 | heap-buffer-overflow | testcases/CWE122_Heap_Based_Buffer_Overflow/s10/CWE122_Heap_Based_Buffer_Overflow__c_src_char_cpy_01.c | 38f7a7ef2feb0ea0e29b0cfc2880fc789b4be734b7fccc17597e2a3b6311e748 |
| juliet-cwe122-char_type_overrun_memcpy-01 | heap-buffer-overflow | testcases/CWE122_Heap_Based_Buffer_Overflow/s01/CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c | a18110e6524a9d5f8e25f0d4a9c07f88a236e8e613fe95ca1e1ee5214adced94 |
| juliet-cwe122-char_type_overrun_memmove-01 | heap-buffer-overflow | testcases/CWE122_Heap_Based_Buffer_Overflow/s01/CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_memmove_01.c | fcd873443c68d986de5112d9a7206fd7d09d0cc970b8b827122ac35ee9affe5a |
| juliet-cwe122-sizeof_struct-01 | heap-buffer-overflow | testcases/CWE122_Heap_Based_Buffer_Overflow/s11/CWE122_Heap_Based_Buffer_Overflow__sizeof_struct_01.c | 5bc8a5310c52a5d549293b110b589246e894761f01ece5440dbb81cc34b93420 |
| juliet-cwe125-CWE170_char_strncpy-01 | buffer-over-read | testcases/CWE126_Buffer_Overread/s01/CWE126_Buffer_Overread__CWE170_char_strncpy_01.c | 5e69bc4bf980f3ad4e7679db4d4f2bee58dfecf48d18f58400321086ab5e8515 |
| juliet-cwe125-char_alloca_loop-01 | buffer-over-read | testcases/CWE126_Buffer_Overread/s01/CWE126_Buffer_Overread__char_alloca_loop_01.c | 9809dcb0771e601cc35fff2f4bf83ddee45dd8fe8070a2080bd290ebc0c84284 |
| juliet-cwe125-char_declare_loop-01 | buffer-over-read | testcases/CWE126_Buffer_Overread/s01/CWE126_Buffer_Overread__char_declare_loop_01.c | b25d9ee7562ee99518433dab7cef0bd9d67d9d806b7ca4234ebf3f240b05a88f |
| juliet-cwe125-char_declare_memcpy-01 | buffer-over-read | testcases/CWE126_Buffer_Overread/s01/CWE126_Buffer_Overread__char_declare_memcpy_01.c | ada4f96bbd27c9d97948d981d918c69efb5f2303d308b175f67eac8a9502d215 |
| juliet-cwe125-malloc_char_memmove-01 | buffer-over-read | testcases/CWE126_Buffer_Overread/s02/CWE126_Buffer_Overread__malloc_char_memmove_01.c | 85a53bbd21932855a1cf7fb85cc5f2bbf7116a04aa314577ecb8e03c930afd00 |
| juliet-cwe416-malloc_free_char-01 | use-after-free | testcases/CWE416_Use_After_Free/CWE416_Use_After_Free__malloc_free_char_01.c | cb2f8d9a2bee1bce797a2e714ae603d3620641818d05827d95fc3ea12b13e28b |
| juliet-cwe416-malloc_free_int-01 | use-after-free | testcases/CWE416_Use_After_Free/CWE416_Use_After_Free__malloc_free_int_01.c | 637e31167b24e8bca1fad7611a4c2f3da76b5e513371bd459d58e749281373dd |
| juliet-cwe416-malloc_free_long-01 | use-after-free | testcases/CWE416_Use_After_Free/CWE416_Use_After_Free__malloc_free_long_01.c | 692a3e9cde0e97be3bc958fc693f39b1ea7bcf7deffe8a610cad771ac16f0d3e |
| juliet-cwe416-malloc_free_struct-01 | use-after-free | testcases/CWE416_Use_After_Free/CWE416_Use_After_Free__malloc_free_struct_01.c | 799ed9a57fbd287cc04f8397e81dd15d9b33c05ab24fe110ce94590070c8ac48 |
| juliet-cwe416-return_freed_ptr-01 | use-after-free | testcases/CWE416_Use_After_Free/CWE416_Use_After_Free__return_freed_ptr_01.c | 2c8a3f7cc0a3e6c6401d090a8cae0946ed2fec5800025bc5ca838301abbaca8a |
| juliet-cwe476-char-01 | null-pointer-dereference | testcases/CWE476_NULL_Pointer_Dereference/CWE476_NULL_Pointer_Dereference__char_01.c | e807070580a1ec9ff2fef93f9c75f99ef047e6adecd15f5c898b8fed488422c6 |
| juliet-cwe476-deref_after_check-01 | null-pointer-dereference | testcases/CWE476_NULL_Pointer_Dereference/CWE476_NULL_Pointer_Dereference__deref_after_check_01.c | 27c0d832686948b3178bc694f21a5069ca4c2964dbda0ef7ee6003aec4b49748 |
| juliet-cwe476-int-01 | null-pointer-dereference | testcases/CWE476_NULL_Pointer_Dereference/CWE476_NULL_Pointer_Dereference__int_01.c | ba06dd3f4d3a84f0ae16320dd0fde962dba557165da0c5688248601d329273d8 |
| juliet-cwe476-null_check_after_deref-01 | null-pointer-dereference | testcases/CWE476_NULL_Pointer_Dereference/CWE476_NULL_Pointer_Dereference__null_check_after_deref_01.c | c6e3ae513d3da918f4b52cf344c185fd19e4a7ef65d3d12193fdd8ba3ee97020 |
| juliet-cwe476-struct-01 | null-pointer-dereference | testcases/CWE476_NULL_Pointer_Dereference/CWE476_NULL_Pointer_Dereference__struct_01.c | c252ccae65fe405edf433d33f96e0682d7c1426df283a6d02082487342201ebf |
