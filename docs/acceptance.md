# Phase 4 acceptance matrix

Run from repository root as an ordinary user. Each named fixture starts with a
fresh capture, counts the decisive request **at the upstream**, builds a bundle,
and asserts replay status, delivery status, verify exit code, and reason. The
`public-canary` fixtures search every file in `public/` for plaintext, base64
at three alignments, lower and upper hex, percent encoding, and JSON Unicode
escapes. `tests/test_public_gate.py` separately proves the encoded tool-name
leak failed before the §8 fix and passes after it.

The table records expected SHA-256 of the **normalized manifest**. For malformed
bundle and wire/journal mismatch rows, hash is from the manifest as built,
before the deliberate mutation. Signed rewrite rows hash the second, newly
signed manifest. This hash is an acceptance fingerprint; `bundle verify` still
checks original artifact SHA-256 values and any trusted signature.

## Normalization

`tests/acceptance_matrix.py::normalized_manifest` transforms exactly these
capture-specific values before RFC 8785 serialization and SHA-256:

- UTC ISO timestamps in all string fields, including wire header `started_at`,
  journal profile times, and `bundler.created_at`, become
  `2000-01-01T00:00:00+00:00`.
- Opaque HTTP and new stdio epoch IDs become `epoch-0001`, `epoch-0002`, etc., in evidence,
  profile-map keys, delivery rows, and finding records. Legacy no-epoch stdio remains `stdio`.
- Hex digests of 24–64 characters become stable `digest-0001` tokens, assigned
  by first occurrence. These include artifact hashes derived from timestamped
  wire/journal bytes and finding IDs. Repeated original digests share a token.
  Eight-character random collision suffixes become `collision`, preserving
  the fact of a stable-ID collision.
- The glassport release version (`bundler.version`, `glassport_version`)
  becomes `0.0.0`, so a version bump alone does not change any fingerprint.
- Ephemeral `remote.port` for the local loopback upstream becomes `0`.
- Journal profile `n` becomes `0`. Delivery rows sort by normalized epoch,
  wire sequence, and code; `intent_n` and `delivery_n` become sequential
  positional numbers. Their original append order can race a client response;
  replay and delivery checks still verify the unnormalized journal links.

The normalized manifest retains actions, reasons, severity, evidence levels,
counts, paths, transport, mode, and limit codes. HTTP fixture code waits for
handshake journal deliveries before each decisive request. Multi-epoch fixtures
order wire logs by header `started_at`, not random file name. Two independent
full matrix runs reproduced all 56 normalized hashes; CI runs the same guard
on a fresh machine.

To re-record after an intended manifest change, run
`GLASSPORT_ACCEPTANCE_RECORD=1 PYTHONPATH=src python -m unittest tests.test_acceptance -v`
and copy each printed `ACCEPTANCE_ROW name test-id exit reason sha256` into the
table below. `GLASSPORT_ACCEPTANCE_DUMP=DIR` (an existing directory) writes each normalized manifest
as JSON for diffing.

## Matrix

| Fixture | Command | Verify exit and reason | Normalized manifest SHA-256 |
| --- | --- | --- | --- |
| `acceptance.http-default.anonymous-modern-private` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_http_default_anonymous_modern_private` | `0: default_profile` | `4a189a5e294be677d7e4ef84630d0767a014e2719e48e6a8e3ac9f65b55cce4b` |
| `acceptance.http-default.anonymous-modern-public` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_http_default_anonymous_modern_public` | `0: default_profile` | `6ebc381a668ffd07503a4011f775971902e4c719765d63f221bf51fe1477c591` |
| `acceptance.http-default.concurrent-correlation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestConcurrentAcceptance.test_http_default_concurrent_correlation` | `0: default_profile` | `ddcf44d7f7dba4d049566aa9bd58184ef496d7c3dd45790606484bc16a98c4b3` |
| `acceptance.http-default.detector-fault` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_detector_fault` | `2: recorded_fault_not_re_executed` | `88768fc91a937fd5fd46befa0d84dde5081873cb3fce377eb8183249374c4325` |
| `acceptance.http-default.epoch-mismatch` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_default_epoch_mismatch` | `1: wire_epoch_mismatch` | `3f1aeddbb36d6d85f309df93a4eaa1ca4ffce40cd8be95415d9ed702ccf9baa7` |
| `acceptance.http-default.failed-wire-write` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_failed_wire_write` | `2: missing_wire_evidence` | `55af693eba701cc9b12d01ef1c8664b59f166d3197c55f813b62b7e634964e11` |
| `acceptance.http-default.malformed-body` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_malformed_body` | `2: wire_digest_missing` | `21bcfcd8c2e35ef0b9b0e2c02fa21bbb491e9becb31997c121edec99c47e1216` |
| `acceptance.http-default.malformed-bundle` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_default_malformed_bundle` | `1: bundle_unreadable` | `3f1aeddbb36d6d85f309df93a4eaa1ca4ffce40cd8be95415d9ed702ccf9baa7` |
| `acceptance.http-default.missing-declaration` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_missing_declaration` | `0: default_profile` | `22e62b0574f54e921a6c38cfe3c6ad184ad47bcec6984263d0bc9f940ed086b5` |
| `acceptance.http-default.multi-epoch-stable-id-collision` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestMultiEpochAcceptance.test_http_default_multi_epoch_stable_id_collision` | `0: default_profile` | `5241048cd3f675b07f961f2074e7dc16da40dc314d33d0715d08f89363505570` |
| `acceptance.http-default.no-event-observation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_no_event_observation` | `2: wire_digest_missing` | `21bcfcd8c2e35ef0b9b0e2c02fa21bbb491e9becb31997c121edec99c47e1216` |
| `acceptance.http-default.no-list-client` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_no_list_client` | `0: default_profile` | `c2e6a1ad33ed2fbbbaf24e0f09c8d1199277a3d04af2f0b4d4d02986f9945577` |
| `acceptance.http-default.public-canary` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_public_canary` | `2: public_gate_tool_hashed` | `db58d7a0a4900bfda1b3502fdc2bf48998c66a80b4fccf68c3b426990180b29b` |
| `acceptance.http-default.signed-rewrite` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_default_signed_rewrite` | `1: signature_invalid` | `f8cd71f21cd0c7b7327c46c5292fb64e537dee68ecb9f443e0172e5ba966805d` |
| `acceptance.http-default.stale-surface` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_stale_surface` | `0: default_profile` | `11841e9f457d63cf86b4db7dd55245ffa36303b3d70e471236480f24c92768d4` |
| `acceptance.http-strict.anonymous-modern-private` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_http_strict_anonymous_modern_private` | `0: strict_profile` | `d06d39dc6b71a961b6133f5d7ff99aa95f6e7cd2cc139cdf316054ff4f1a0805` |
| `acceptance.http-strict.anonymous-modern-public` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_http_strict_anonymous_modern_public` | `0: strict_profile` | `cb646afafffe550ae3178165ea3b23d37f3fad51f8f9d90af3c05facb39514ba` |
| `acceptance.http-strict.concurrent-correlation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestConcurrentAcceptance.test_http_strict_concurrent_correlation` | `0: strict_profile` | `73202536c32f1ed6aeb341cb8d25eb0153cce6dc9b23f83f0716ce5685295b17` |
| `acceptance.http-strict.detector-fault` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_detector_fault` | `2: recorded_fault_not_re_executed` | `fa43c505ab7f4c8b6c288b8af371dca59aa18e9e8c94374d08b4499b6cee53b7` |
| `acceptance.http-strict.epoch-mismatch` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_strict_epoch_mismatch` | `1: wire_epoch_mismatch` | `51bff1227b5849134dfdbc5a7a43d00c054a9f94ab87b4ec47daf7c6af2b6206` |
| `acceptance.http-strict.failed-wire-write` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_failed_wire_write` | `2: missing_wire_evidence` | `f65321ac9af55cf2d0b7178122aedf45c8e0379ad5622bb841094abe376f97d0` |
| `acceptance.http-strict.malformed-body` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_malformed_body` | `2: wire_digest_missing` | `9a24c05f9a25d09589a24ec9e23721b39d3e109125728fc51547b18a5547c973` |
| `acceptance.http-strict.malformed-bundle` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_strict_malformed_bundle` | `1: bundle_unreadable` | `51bff1227b5849134dfdbc5a7a43d00c054a9f94ab87b4ec47daf7c6af2b6206` |
| `acceptance.http-strict.missing-declaration` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_missing_declaration` | `0: strict_profile` | `d627c1f39f8b6f33f7e81abc5812fb036b651c5ec1d483a1bbd0e12688730b96` |
| `acceptance.http-strict.multi-epoch-stable-id-collision` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestMultiEpochAcceptance.test_http_strict_multi_epoch_stable_id_collision` | `0: strict_profile` | `3318aba4be3bbbe5af48dade944c1156011b8f1e57192ea50292b510c8d698ce` |
| `acceptance.http-strict.no-event-observation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_no_event_observation` | `2: wire_digest_missing` | `9a24c05f9a25d09589a24ec9e23721b39d3e109125728fc51547b18a5547c973` |
| `acceptance.http-strict.no-list-client` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_no_list_client` | `0: strict_profile` | `39f97e4e1577e74d1ff03f4f1199a566ee3610310d44d94102ccc234fb0cd916` |
| `acceptance.http-strict.public-canary` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_public_canary` | `2: public_gate_tool_hashed` | `a0ee264aa7dbbf95310b9108285ddcf71e7a395371cfe26bd176b68c83b7235d` |
| `acceptance.http-strict.signed-rewrite` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_strict_signed_rewrite` | `1: signature_invalid` | `1303948aa37214619f4feaa7b300c7a7c97ee6a097ac3e49c5e1a83106d0640a` |
| `acceptance.http-strict.stale-surface` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_stale_surface` | `0: strict_profile` | `59f47d634da907130e9c2f6075babfe1aa51d0e79f46caea69c3eefc4ed6ee88` |
| `acceptance.observe.anonymous-modern-private` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_observe_anonymous_modern_private` | `0: default_profile` | `614df5833869a3371d8c13fc3a9c3f022824f65e590edef1d389dfb5447aa746` |
| `acceptance.observe.anonymous-modern-public` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_observe_anonymous_modern_public` | `0: default_profile` | `8d5b317a2c9effb17b753a22dfe866616a05c1a67f5f31c645bcc0747a25d695` |
| `acceptance.observe.concurrent-correlation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestConcurrentAcceptance.test_observe_concurrent_correlation` | `0: default_profile` | `7502002b0f6f6b8c1ea6fbe851a7d312b44e94cb435eed76b339d77808a02d75` |
| `acceptance.observe.detector-fault` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_detector_fault` | `2: recorded_fault_not_re_executed` | `80bcb462bb148db34446e166751e583ae15ad1be71f992d49ba1eaba52f75fe3` |
| `acceptance.observe.epoch-mismatch` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_observe_epoch_mismatch` | `1: wire_epoch_mismatch` | `e08fc6b74d344cad1a043b75c6a15f09c110d8ddd718aefa1c6bbabc1fe16fd5` |
| `acceptance.observe.failed-wire-write` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_failed_wire_write` | `2: missing_wire_evidence` | `55b956ed568a57ebc807a0fc51bf81b1ce131f4ebc7c3e7221bcc69a992727a5` |
| `acceptance.observe.malformed-body` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_malformed_body` | `0: default_profile` | `9d3d8926ce25d3f35e600e960fd31cffea37dca43f3d1f1d7d8fc24ef268666c` |
| `acceptance.observe.malformed-bundle` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_observe_malformed_bundle` | `1: bundle_unreadable` | `e08fc6b74d344cad1a043b75c6a15f09c110d8ddd718aefa1c6bbabc1fe16fd5` |
| `acceptance.observe.missing-declaration` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_missing_declaration` | `0: default_profile` | `ad2ac3c4fea0ac86f3d181cbad6365b300bd3d2e056d885a287f1bedee156d14` |
| `acceptance.observe.multi-epoch-stable-id-collision` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestMultiEpochAcceptance.test_observe_multi_epoch_stable_id_collision` | `0: default_profile` | `8fa41d883457e952ed85e3e6f6035282fc20e994675dea591c85a704abf1cd9f` |
| `acceptance.observe.no-event-observation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_no_event_observation` | `2: wire_digest_missing` | `f43c3dab3243a1389cdfeb0ee478befec129ec1611e5f8fb5b0f0f6ee8532bd4` |
| `acceptance.observe.no-list-client` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_no_list_client` | `0: default_profile` | `1f97fffe0fe7bdd4474b8770c5832247a148e4c7ce02779b7c15bc59bc83d855` |
| `acceptance.observe.public-canary` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_public_canary` | `2: public_gate_tool_hashed` | `335e68aef122d0e923ed2eb11073468731397fb58996c29b5e4d708a1b07e13d` |
| `acceptance.observe.signed-rewrite` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_observe_signed_rewrite` | `1: signature_invalid` | `f4a382fed925f8bf117dc2fa9aa1457d6bd7b0e88ae36f0a4f73ced148be501b` |
| `acceptance.observe.stale-surface` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_stale_surface` | `0: default_profile` | `37c2c161487369797d49b96df324cc0850fed3fed4800e22e15c5f428c2a611b` |
| `acceptance.stdio-gate.concurrent-correlation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_concurrent_correlation` | `0: default_profile` | `969c204ed47f8ef426d575d30ecc6a54b076f7a765deecdf9cf5ba46287841a4` |
| `acceptance.stdio-gate.detector-fault` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_detector_fault` | `0: stdio_gate_reasons_not_replayed` | `09297a0d90acac57140a95183da3caa31587348eb996bdea68644ec6fc229317` |
| `acceptance.stdio-gate.failed-wire-write` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_failed_wire_write` | `2: missing_wire_evidence` | `2da7c726c21279649bd51a96b3030c861ba9a67f6331dd6f4baf839c7e3c34f4` |
| `acceptance.stdio-gate.malformed-body` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_malformed_body` | `0: stdio_gate_reasons_not_replayed` | `6443b24d58480eb1b62c8211a31bf54588bcdca345017bb32b434d10374b7d27` |
| `acceptance.stdio-gate.malformed-bundle` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioBundleMutationAcceptance.test_malformed_bundle` | `1: bundle_unreadable` | `32366b0cea97ca8a3f7eb4f37454c12146332ec99d6fb3065dcc3802c2185e02` |
| `acceptance.stdio-gate.missing-declaration` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_missing_declaration` | `0: stdio_gate_reasons_not_replayed` | `32366b0cea97ca8a3f7eb4f37454c12146332ec99d6fb3065dcc3802c2185e02` |
| `acceptance.stdio-gate.no-event-observation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_no_event_observation` | `0: default_profile` | `f834abc26030028f9f922acf9e6dcd536c60e0f4b96c72dd5c8669a307174b90` |
| `acceptance.stdio-gate.no-list-client` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_no_list_client` | `0: stdio_gate_reasons_not_replayed` | `32366b0cea97ca8a3f7eb4f37454c12146332ec99d6fb3065dcc3802c2185e02` |
| `acceptance.stdio-gate.public-canary` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_public_canary` | `2: public_gate_tool_hashed` | `3cadb5988049fa00d375786e2bb47bd620510c756deca6055b5d08c4e3d8411c` |
| `acceptance.stdio-gate.signed-rewrite` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioBundleMutationAcceptance.test_signed_rewrite` | `1: signature_invalid` | `ca74d776c8227213c37ef470587f1ae682485e5b6641be15157b63741f7b063e` |
| `acceptance.stdio-gate.stale-surface` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_stale_surface` | `0: default_profile` | `ee4d9c5fe8cd4c000def086f028dc4831738c9af6c676e67527c7723241f7055` |

## Path applicability

Anonymous modern scope and `--public-surface` are HTTP-only. Stdio now has
one distinct header epoch and one decision journal per capture; new regression
tests cover multiple stdio epochs and wire/journal tampering.

The seven intact raw stdio rows formerly reported `2: no_journal_for_path`;
they now report `0`. The gate-fault row injects a **gate** exception, which is
recorded as `gate_skipped/gate_check_error`, not an analysis-engine fault.
Malformed input is an admission block; missing-declaration/no-list forwards
carry `gate_skipped/no_surface_timeout`. Those four rows name the unreplayed
gate-reasons limit. Concurrent correlation, blank lines (folded as MESSAGE),
and stale-surface exclusion now replay and link successfully.

Failed wire persistence remains `2`, now with `missing_wire_evidence`.
Malformed-bundle and signed-rewrite rows remain `1`. Public verify remains `2`
because redacted evidence cannot reproduce raw analysis. All HTTP verdicts
and normalized fingerprints are unchanged by stdio journaling.
