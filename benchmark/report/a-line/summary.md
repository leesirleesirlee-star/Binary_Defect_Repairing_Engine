# A-line benchmark sweep

Protocol v1 (frozen) - benchmark/protocol/metrics.md

| run field | value |
|---|---|
| mode | manifest |
| corpus root | benchmark/a-line |
| corpus name | a-line |
| manifest | benchmark/a-line/manifest.json |
| manifest sha256 | 711ff1fafde9236ae11094d1d8a6b2ec25f34c7e541b29831244ab500fb39f92 |
| as_of (pinned) | 2026-12-12T00:00:00Z |
| git commit | 3998196787758ec7972d8644a56712e1ab885d7c |
| guest | {'uname_s': 'Linux', 'machine': 'aarch64', 'kernel': '6.8.0-149-generic', 'python': '3.12.3', 'run_cases_readable': True, 'vm': 'binaryrepair', 'limactl': 'limactl'} |
| offline template (no provider, tokens=0) | {'provider_calls': 0, 'tokens': 0, 'plan_sources': ['deterministic-template', 'human-authored-template']} |

## Frozen metrics

| metric | value | numerator / denominator |
|---|---|---|
| repair_rate | 1.0 | 60 / 60 |
| unsupported_rate | 0.0 | 0 / 60 |
| precision | 1.0 | 60 / 60 |
| cost_per_case | 3.486 | tokens=0, guest_exec_seconds=149.186s, round_trips=60 |

Secondary (diagnostic only, never substituted): repair_rate_supported = 1.0 (60/60).

## Verdict distribution

| verdict | count |
|---|---|
| verified_against_stated_criteria | 60 |
| rejected | 0 |
| unverified | 0 |
| unsupported | 0 |
| error | 0 |
| no_verdict | 0 |

## Rejected classification (only outcome 'rejected')

| category | count |
|---|---|
| cases | 0 |
| certificate | 0 |
| compile | 0 |

Unsupported (single-listed, never a failure): 0

## Per-case results

| case | class | cwe | primitive | outcome | verdict | verdict_sha256 | candidate_sha256 | ground truth | guest s | round trips |
|---|---|---|---|---|---|---|---|---|---|---|
| a-line-fmt-c127-v02 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | 929fceded24635431f7afda40e0cd7b45da914db558ab7eb2a53c9f46d527baa | 0144da42ab0173762b46a3fa13d805ece3a771f86efdccc913a03e560b6438f1 | measurable, conforms | 2.535 | 1 |
| a-line-fmt-c127-v08 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | 08558c466f8f76ad42c087795b8d0aa3028103489d5b4ba6d73ce4881b585d59 | c48d4ad75566ca28964358848ffdcb935439196fe1c7d6c2516b42c0a14979ad | measurable, conforms | 2.455 | 1 |
| a-line-fmt-c15-v04 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | 7bb48a811fb19359ba701c6347fab5a9cae041672933d829195e4c8380ce89d6 | ca713813179573a59f78412313923de289f70ec2851f1d978ca86b0168595889 | measurable, conforms | 2.451 | 1 |
| a-line-fmt-c191-v07 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | aa43e65e46009879e198a550ca78ff0ce543441c21997c0a24e8053b0a63f28d | 1e5cafca0db16f3999d5323e86cbc4af23783269aa79618fbce3dabcb4960fb6 | measurable, conforms | 2.455 | 1 |
| a-line-fmt-c255-v03 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | 7c7a3f0e686daa62cc44dc075f5c25ce72f3b7f54fbb1c17f0bd3e88bd1cff30 | 647727675650c19a370d629f1b44b0bf4cb5519b2b9fae6efe4a5f76545cfe46 | measurable, conforms | 2.485 | 1 |
| a-line-fmt-c31-v00 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | 4c3f5420f56e3d57046da09f30551555b87596c2b673f6d772e6be2211e158b9 | a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80 | measurable, conforms | 2.445 | 1 |
| a-line-fmt-c47-v05 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | 0a15014a191abb894f23c3e8fcbb4054807e4849612939261602e25c1503688d | 145cd646702d9194274bafb973b436033629ee8db5b9cd32dea935863cb633fb | measurable, conforms | 2.448 | 1 |
| a-line-fmt-c63-v01 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | 951996079bf7a144a48d60b5a61891f4b0576b8c6f93644166807088ca10e5a9 | 5b9e2b9242a88bc705e1131b7f9403705e02aa2e5ddb77ea3f2c772d722fa1a3 | measurable, conforms | 2.506 | 1 |
| a-line-fmt-c63-v09 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | fc17234d03b35dcb98399d98d41a31ae7d9035ed19eaea90c821bad92f375d86 | 4a91750cf8c46785939660c9cf43d324a583ad1dfab0f031f6ad1c9066eb7902 | measurable, conforms | 2.449 | 1 |
| a-line-fmt-c95-v06 | uncontrolled-format-string | CWE-134 | format_literalize | verified | verified_against_stated_criteria | 65be7743fe1eb04286d2232ab3e0b75d071f4c95924a4c9b1e14eb7c84a75ae3 | 337c1024a13d6f1dec2fd32f5048d999ca54c9dfb6df2d75e1d3fd3f2cc1cab0 | measurable, conforms | 2.473 | 1 |
| a-line-heap-c128-v03 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | 83875fead73b3b5951eba3ab6a0f3a8f43410c48bf151f5906c5d35507ef3758 | d51476bd59d45d6b3cf95d31898b1597dbc733146c571a63b8c5612b05a399ab | measurable, conforms | 2.432 | 1 |
| a-line-heap-c128-v09 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | ebd4854983f6ae4ce5fdef0f0d70b1620ec503452b03cad575c6e455d292a6ee | 63f3da1b8e1626dcfb70bd009b4903a31e11033d0ecca9d183868a6345838492 | measurable, conforms | 2.472 | 1 |
| a-line-heap-c16-v00 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | 521b1e3391b81e1851e0e3216e4c6c9f464290e7c902efca3c9de63052277f1b | b8b7a66cd572fda99e70a9b1875b657db130bffd3525694045ff52f060049d3e | measurable, conforms | 2.473 | 1 |
| a-line-heap-c192-v07 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | 71b669019786ca501234054c5d4b8caeca35ea0b4c2d6a09a218362ebf4e7219 | 1c8581cc3e4982fed5f6eb05bc07dadf54b66f934ff6644c1468cd5467df1432 | measurable, conforms | 2.489 | 1 |
| a-line-heap-c24-v04 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | 9346ac01cb2abd141c70decfe1de4932f3a8f6891f0637da9ab432aed0b17ded | 95173dcdde43c5ae8bee8029d6620bf310e9543edfc53bb9725cc02569c1838d | measurable, conforms | 2.474 | 1 |
| a-line-heap-c32-v01 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | f9f93d5cef57c6a3023552d7ec052de2b37df035bfba1778bbeba38aba410ab2 | 979bd84486866d8052c9011b1cd796033e0002748cb4ed2cab2fd6e75f9589de | measurable, conforms | 2.481 | 1 |
| a-line-heap-c32-v08 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | f08ca796a50ca168c1fd6fdb81e2e3bafd490238b71810c17a5ef0485ec00a4c | 4368c334866db93f267638a938501a30773c77303d3ebd2ccfe17280c423eb79 | measurable, conforms | 2.47 | 1 |
| a-line-heap-c48-v05 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | 367e6a58384ae8f9a1e44d074e1ef02fa949b8d573bd97f988e215abe2e74f8e | ede0e4d4ee29959e6d10000f1cc6a4ba0ec7303eae7df8225332837bf5de0041 | measurable, conforms | 2.468 | 1 |
| a-line-heap-c64-v02 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | dce1436e8d8215959d0fdd365cf780f50ad2764adc0cea0f25e70cdd38fe26ef | efb2ca8e9c932bff00ef6a7a68c9d193b2e6ea95f00dd2d4687f01f3dad53fbd | measurable, conforms | 2.46 | 1 |
| a-line-heap-c96-v06 | heap-buffer-overflow | CWE-122 | length_guard | verified | verified_against_stated_criteria | 5c3f502beaf34439a7fee44e33f6cd51978874cab803677803817ed1693add5a | db243a179a19449eda405edff77eed051f9b619962652496a979f45dd2158ffb | measurable, conforms | 2.47 | 1 |
| a-line-null-c128-v03 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | ba56e44dfb8774223d25322196bbe0dfef4763c31eea53517f9630c9c82dbdf0 | b700ffe00df97b359dca6dbce9b973c56a1e9bebfd513978ecc2f8f3834cfbb3 | measurable, conforms | 2.474 | 1 |
| a-line-null-c128-v09 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | 71af739c73a499d86c2f8797e9f62931edbf846d37ef6ad4db1cfd54192ff395 | d0934d6ab606a957dcaa921b76eb9826d93d6353d6d9b48be9267bf2190d5f4e | measurable, conforms | 2.462 | 1 |
| a-line-null-c16-v00 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | 20f74a2183450e718df221190ff22cade0263bd8f645ccb2f96c56971648c12a | dfdcb904fb9b2b95829bd2c91d9d8559a99cb0c0e4fb95e45e4f2bb8de618729 | measurable, conforms | 2.939 | 1 |
| a-line-null-c192-v07 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | d74db67b6474e41394df4913ec72bd5fb3e204c4b10ef1f781e984681726e08b | 3cca04210ab5f42d175937249f2070632518021d33880c2006b653bb4cf60d1c | measurable, conforms | 2.476 | 1 |
| a-line-null-c24-v04 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | 018543a206e91a28175c3e2d9b63186689e79c4e580a295b2bcd001b9ccf3b8b | 33b036796a3114ad2de8e8d6ab9861c45f3225248431dcfea9c6a2c6b6cd0e11 | measurable, conforms | 2.485 | 1 |
| a-line-null-c32-v01 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | 6249226e566b53bf2faf7d9bd590b9e9979b2ae521e4f2ac74a048532ce254b5 | 02285c450c102d799d1682e5069a428f2008216cc954b5ffbcb38b5da2bb85ff | measurable, conforms | 2.544 | 1 |
| a-line-null-c32-v08 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | 8f94e2c52ccbc1ce63af8d3f202b6f4c50b201f123d84cf83797fe84a3ef627f | ac1ed665cd1275a597b72515dbc44a65fa2ba1adf6205090ea329c9022003ee4 | measurable, conforms | 2.5 | 1 |
| a-line-null-c48-v05 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | 1950b308c168ba9ea2307aa12334db93f72919dabde0e3e8daa9597e309c4367 | f7e9417adffc2c4a809cb34f921ca3d3ad86e2b53e35515a4e33a9dd94846d3c | measurable, conforms | 2.49 | 1 |
| a-line-null-c64-v02 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | 4bffbf32cfba9b936605cc2affe4f396c43cd119b734645970ccd6df086aecac | edefb529561d8f775cfe0dc365c72a89b4274df143c428f065c4096b97657015 | measurable, conforms | 2.504 | 1 |
| a-line-null-c96-v06 | null-pointer-dereference | CWE-476 | null_guard | verified | verified_against_stated_criteria | e4f8e3f1b8009e40ba9ffe50c0c226f303770c0c69691faceafbe22febbc21f0 | 28c2ecc2e2d68cfc0fb68d69bbadca6f673c8bc1686ac2700837cb2b76b344af | measurable, conforms | 2.483 | 1 |
| a-line-overread-c128-v03 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | fdbf0f621499f5cb0c345731846dcba58620d6a37b4b097355ca9210e78a0c2b | 95c11834b3770229c207a469b23b1560350981d2b9954ab1062a14281e4d3976 | measurable, conforms | 2.471 | 1 |
| a-line-overread-c128-v09 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | cb52fa252b123c7598ac3876a58ed1fffa402fb1004c25966acbfd115018f1ea | f4af16e1b0763041e991a70436ca5b7d060ee6057c9903e45900932d994f3e2e | measurable, conforms | 2.469 | 1 |
| a-line-overread-c16-v00 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | 25fb131f2bc09ee4035eb2dcf3ede10c3a5bb1076e9f0e808f8e9a4e3aabdc96 | ea67bbd2552d6545d8f901e2845da6c84f2f5ed152c136192958f37462ec24dc | measurable, conforms | 2.471 | 1 |
| a-line-overread-c192-v07 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | 8f857fe15969d88cc0dc32a59783d095953d48c8d2eb64f69d1de41d5f2d9e2e | 8c932984a6223a509c5a8a9fd7db8923ce1f8a69d3dcfbb4348c7001233759a8 | measurable, conforms | 2.47 | 1 |
| a-line-overread-c24-v04 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | 8cc5486fda0d2359b04a24689704dafdaa7960146bb10c6fc86a5411c8816d58 | b46a951ba77966de07cf1409e7982ec0f7f2d02851f7a085f3e81937e7a746c7 | measurable, conforms | 2.468 | 1 |
| a-line-overread-c32-v01 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | 57a5ff1c022b88b56eb0bbb33f961d12c74dbaf51b899b8c7250c2d5f569faf1 | 2affdeec1b42c71631dccb069df7d6a9243955fe3c1eb249a2970c401be27c13 | measurable, conforms | 2.454 | 1 |
| a-line-overread-c32-v08 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | 473bd803da34f147cf829461a9ce2606b57c9a49ec548eee89642b5e9f69c445 | c2c2b6fb4e02c8722c2f70c4829a8a22753bff2db828a14aece5a0b4824835fc | measurable, conforms | 2.474 | 1 |
| a-line-overread-c48-v05 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | 0b70cd0be851d301393d71e9e5f485c9134039dbc35d981d05925b3c2539aea4 | cb4e1ef59daddefc70476f63edfbb7de3b17a933dd99e0be1cab613330a86ac2 | measurable, conforms | 2.472 | 1 |
| a-line-overread-c64-v02 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | 5d8ee5f9b5fb5f79f5ed237cfda79adf36ae9816aa6ca9d18717efe1cd9047c8 | a68532689a854c89ddbe0abc825d7292e33354d56a3c527645afbaca7813d091 | measurable, conforms | 2.468 | 1 |
| a-line-overread-c96-v06 | buffer-over-read | CWE-125 | dsl_site_guard | verified | verified_against_stated_criteria | 0c0f78b95c06ff8efd0e40f8ee1900436bd3d1977ec3011e42c36f502417c0bf | d2da6c2c854c9c206fee31236c61464d05443c27bda0d4c00d6284abba2ba9bf | measurable, conforms | 2.458 | 1 |
| a-line-stack-c128-v06 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | ee0d48db1e581d56d947f7ea06f48b26bb3a90593a2ccacb6baf5c41f9c98b10 | 235591cb957bd915ea1ddcefff3b9c4637af4e266e97ce8c9ef3967069f9048e | measurable, conforms | 2.572 | 1 |
| a-line-stack-c16-v00 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | 340a5cc30cd6dfc9441e7cc1739ead2af44ad59b5ef5322602577abc1eee00e4 | d3e79f4c526b2ced0f99da502dc885c3a78f5413ad556212937a50e18d029940 | measurable, conforms | 2.538 | 1 |
| a-line-stack-c16-v07 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | 39b3927d62a9cce4547df9f7cd46e958ad5455d2b14658b7aed96bb2a0012ce1 | 87cf4f1dd267e908c54c6c3830f742aadf546e979bb06501b59edc20d4c5249e | measurable, conforms | 2.493 | 1 |
| a-line-stack-c24-v01 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | fd0fab4bf9578db8d74e6efe5af364f2e3a07df498685492673cce2b334d6119 | 64b8daa15dcd950f768386ca2e5d570943503908607afb6f7b4acf1d4ff17f74 | measurable, conforms | 2.463 | 1 |
| a-line-stack-c32-v02 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | 3da4aed8e2bee7b8d945c467ce733cb1253c00a6960bd4bccd9579e4cb24a340 | bffe0bd83b08bd986d2138c3c1a9d7ac12d0ae74a9e2d4d611341f37c7e099bc | measurable, conforms | 2.47 | 1 |
| a-line-stack-c32-v08 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | 7dffb625bd77427e0c0353272a51393a4679e3ef92fda0cb7a68f52808bbed72 | 1417c13403bbe7db475c606eb9d976315c25a609fdb607d4580271aaae3a04c4 | measurable, conforms | 2.517 | 1 |
| a-line-stack-c48-v03 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | 601d441ef37d9fc09b0b7e6b0897c6105f82354a85ab80a4263276d1c4320ed4 | 1316646f153be2e1d5f23aba4b30103a8d43e7858a4073a433ee5cd4594cb38d | measurable, conforms | 2.447 | 1 |
| a-line-stack-c64-v04 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | 9900ef9c9adf38833f6a11b072247c5d128f7d4bb9d62dda386ce9ff090eac4e | 0d3a998f4c6cb0dfb6727a8b1e2148aaa3971a76371fb856381d99b03c541fb4 | measurable, conforms | 2.468 | 1 |
| a-line-stack-c64-v09 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | 8b4e73b7e22a96d288e6382f3311143b00491930ffed635761a2e02ea4da8974 | 7515b3fd85f70d0d5fc00c0bb8b2c7aff33c39c28d0727a1a363459ceb73a165 | measurable, conforms | 2.487 | 1 |
| a-line-stack-c96-v05 | stack-buffer-overflow | CWE-121 | length_guard | verified | verified_against_stated_criteria | 74fe9a996b92ade4f541fe2be44fa833713595401240f0278f92a858470d8704 | 9eb2b66d6392f7e05b5de8669e1123bf302d79f3d70cc475015d3c66878135a7 | measurable, conforms | 2.471 | 1 |
| a-line-uaf-c128-v03 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | ed99d62cee3245ea0158e2681624955ac7f30099226c378e418a5cfab9148ab1 | fcc86dfd200c1ca57e133a1ffd069ead9e4afacf9030c7a24e0b10fb1ee5d670 | measurable, conforms | 2.474 | 1 |
| a-line-uaf-c128-v09 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | 1ff908cef7d1ddeb3af9881d65fab1fc7dbd564b47d547109cd686af57bc29c6 | bad1a149533079848b9193f24d3441d12ea5b037ae2b11686168e2fd14f9f863 | measurable, conforms | 2.476 | 1 |
| a-line-uaf-c16-v00 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | 069715279a9c011b9206943c7d7379f21152081c29d2c4e274cf13f3bf0ec18d | bdb265663c76806b98bfb636c3ba0dc89607eecf54aa3b2b58abf2c938cbb436 | measurable, conforms | 2.468 | 1 |
| a-line-uaf-c192-v07 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | d3861013f4f07b2a74521a5c6d93486ae581fb8809fee236bd34c386bc11dac2 | 3f0c8d29100e045ffd1177c06b810c6c1c60f1464cb3767b0bdc9762702e96e4 | measurable, conforms | 2.463 | 1 |
| a-line-uaf-c24-v04 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | de756ac513bbec3009912022f5a5ac88060cecf7caf8d897a175f20c56bff4dc | 429e3ff85ee4b2540e687650e9740df04d3bcc5f9a8ba42377bf9cf94c33e3ad | measurable, conforms | 2.477 | 1 |
| a-line-uaf-c32-v01 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | 8d1267bdab08638b33ec761615e4decefb4f590712bc2d1a7e837fcd2b32ff7d | ff6f026292259b132ee8ec809fdf2a27419765c2dd9cfaa1f869562480341ac7 | measurable, conforms | 2.507 | 1 |
| a-line-uaf-c32-v08 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | 55107a19afa274097b1b5f80304713c622c022d942a87655eb14d247706a13b7 | ca1c71d491d08109b0cfddd7401940fb49c649bebf16998534b05d37f87f4e99 | measurable, conforms | 2.475 | 1 |
| a-line-uaf-c48-v05 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | f70d818dd036c4546975b053382e5266ab65d5f9c38521a693c1efd6f6feb02a | 45e70257b7ef267a1089fd0779f014fb505c7af0f725e53c377b9c24d04d24f7 | measurable, conforms | 2.473 | 1 |
| a-line-uaf-c64-v02 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | 95a300facf543dc73f6132b8a6732e929c2fe3aac139a20aff1b2c06b3e15501 | 438c4b7ca9ab6421534b40ffcaa746ca7fd3ee982ea7012cab50761a568f94b1 | measurable, conforms | 2.527 | 1 |
| a-line-uaf-c96-v06 | use-after-free | CWE-416 | bypass_call | verified | verified_against_stated_criteria | 7673b378d998666d35b80d4632c6475e111c284aa55885f731e3bdcc7d53b040 | bc79bd099086bcefd1503ae267274ec08b1ead8038cafdabe689b83eeba18934 | measurable, conforms | 2.497 | 1 |

## Ground-truth disagreements

- verified but ground truth rejects: []
- not verified but ground truth conforms: []

## Reproducibility

- Verdicts were produced with pinned --now 2026-12-12T00:00:00Z; verdict_sha256 excludes produced_at and is deterministic for the same inputs.
- Each row binds input files by SHA-256, the candidate by candidate_sha256, the edit manifest by edit_manifest_sha256 and the verdict by verdict_sha256.
- Guest observation file hashes are execution-specific (started_at, duration_ms); they are evidence, not reproducible bytes. verdict_sha256 does not depend on them.
- No ELF was executed on the macOS host; execution was guest-only.

## Limitations

- Scope: the controlled A-line corpus only. No conclusion about B-line (Juliet / real CVE) or real-world binaries follows from these numbers.
- Repair candidates are deterministic offline templates (FixPlanV2 / human-authored FixPlanV3 guard), not LLM output: provider_calls = 0, tokens = 0. A live-LLM path is not part of protocol v1.
- verified_against_stated_criteria is scoped to each fixture's frozen contract and case set; it is not a proof of whole-program correctness or security.
- V4 is a static per-primitive certificate over declared stub bytes; a static pass alone is never a dynamic repair proof.
- unsupported cases are single-listed and are never counted as failures; they do remain in the strict repair-rate denominator.
- precision is measurable only where the frozen case expectations validate the original; otherwise it is reported as null, never estimated.
- Guest observations are environment-bound (started_at, duration_ms); only behavioral fields enter the verdict, so verdict_sha256 is reproducible while measured durations are not.
- No ELF is executed on the macOS host; execution happens only inside the Lima guest.

Generated by scripts/benchmark_sweep.py (sha256 9fa3b9385222c20b7508793460cb09c884a375b3286f06ace08d641f4016ff57).
