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

Modern-protocol red-team fixes advanced the detector engine from `/4` to
`/5`. The committed baseline reproduced all 56 previous fingerprints; two
independent current captures produced identical normalized manifests. All
command and verdict cells stayed unchanged. Outside detector-engine fields,
55 manifests stayed identical. The public stdio canary's four finding keys
changed with stable IDs; its findings retained the same rule hashes, severity,
evidence levels, sources, and wire sequences.

To re-record after an intended manifest change, run
`GLASSPORT_ACCEPTANCE_RECORD=1 PYTHONPATH=src python -m unittest tests.test_acceptance -v`
and copy each printed `ACCEPTANCE_ROW name test-id exit reason sha256` into the
table below. `GLASSPORT_ACCEPTANCE_DUMP=DIR` (an existing directory) writes each normalized manifest
as JSON for diffing.

## Matrix

| Fixture | Command | Verify exit and reason | Normalized manifest SHA-256 |
| --- | --- | --- | --- |
| `acceptance.http-default.anonymous-modern-private` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_http_default_anonymous_modern_private` | `0: default_profile` | `70e057bd973c496c89e071efbc316dfe29991b067e35768be255d1b31c443bf3` |
| `acceptance.http-default.anonymous-modern-public` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_http_default_anonymous_modern_public` | `0: default_profile` | `dc671e040aaaf0ae42582b8b7451d61adb7ef9257ec23f3c72a973184264e811` |
| `acceptance.http-default.concurrent-correlation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestConcurrentAcceptance.test_http_default_concurrent_correlation` | `0: default_profile` | `0a683052e7403fc662cf7510d182b01149bd11aecec38f9aad490d3a72f19c31` |
| `acceptance.http-default.detector-fault` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_detector_fault` | `2: recorded_fault_not_re_executed` | `6074ce850c014ad50258ea6b74a33c012df2e372de4d9324b891004eb2d095b9` |
| `acceptance.http-default.epoch-mismatch` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_default_epoch_mismatch` | `1: wire_epoch_mismatch` | `ac5cd5d5828a52720e66761ded0460bf5e89c00f95694bf18f2a0aeb8f4859bc` |
| `acceptance.http-default.failed-wire-write` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_failed_wire_write` | `2: missing_wire_evidence` | `387f2656585ee2ff1ec2253bfa6da5395be55d63d5f56c93a74fbce5d3d18e88` |
| `acceptance.http-default.malformed-body` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_malformed_body` | `2: wire_digest_missing` | `08b7e890546dc5c213b59dc4e23c033f118f00f6ca68c318c5aeeb7b69da3dff` |
| `acceptance.http-default.malformed-bundle` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_default_malformed_bundle` | `1: bundle_unreadable` | `ac5cd5d5828a52720e66761ded0460bf5e89c00f95694bf18f2a0aeb8f4859bc` |
| `acceptance.http-default.missing-declaration` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_missing_declaration` | `0: default_profile` | `42b91a2ba00b286b0c9302ac9a25916410dadf26c450c809080e12390c53f421` |
| `acceptance.http-default.multi-epoch-stable-id-collision` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestMultiEpochAcceptance.test_http_default_multi_epoch_stable_id_collision` | `0: default_profile` | `e9452a540ecd180af51c5bd765c662ab98f5b4a7af9f5369c814e8b4aa10b126` |
| `acceptance.http-default.no-event-observation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_no_event_observation` | `2: wire_digest_missing` | `08b7e890546dc5c213b59dc4e23c033f118f00f6ca68c318c5aeeb7b69da3dff` |
| `acceptance.http-default.no-list-client` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_no_list_client` | `0: default_profile` | `bf5534a73d421dcb48164f0ead9ab0e3530dc48c14637e9b4941ef983418b0d6` |
| `acceptance.http-default.public-canary` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_public_canary` | `2: public_gate_tool_hashed` | `52070662008d8b133762c5d2b235ef067736b076848c450ef4d20eba3c77befe` |
| `acceptance.http-default.signed-rewrite` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_default_signed_rewrite` | `1: signature_invalid` | `5f6c97c6c4c689f0c93fbe7b5d192f55c604629e88fb2c65887a02c7efb0594d` |
| `acceptance.http-default.stale-surface` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_default_stale_surface` | `0: default_profile` | `7f941252fb6310137742c14f46ee7b225a8e45ecf7a2989fbc15d911aae52d3c` |
| `acceptance.http-strict.anonymous-modern-private` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_http_strict_anonymous_modern_private` | `0: strict_profile` | `acd5c9cac6610cedc6bfdcce3b9c788d7a2a92fbd4af22b7732f6a395b6b27cc` |
| `acceptance.http-strict.anonymous-modern-public` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_http_strict_anonymous_modern_public` | `0: strict_profile` | `f47e877f8063e565064e04ffb0cb15a80dec3a725ee50d6fb96823d0eba2ddd9` |
| `acceptance.http-strict.concurrent-correlation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestConcurrentAcceptance.test_http_strict_concurrent_correlation` | `0: strict_profile` | `68dfad814762a8481826729bc40255aa47a1fb3226eb6d02a2ac2d4ab02148b2` |
| `acceptance.http-strict.detector-fault` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_detector_fault` | `2: recorded_fault_not_re_executed` | `b382dba7971e0343f9d2bd54a1cbb03150bcee6a4c1bb03b20e2c6ee3759f6e8` |
| `acceptance.http-strict.epoch-mismatch` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_strict_epoch_mismatch` | `1: wire_epoch_mismatch` | `0810d6f38b5b0275aac12f6d2e7ffbedb18e879ccd6461f3a3064d628320f329` |
| `acceptance.http-strict.failed-wire-write` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_failed_wire_write` | `2: missing_wire_evidence` | `6181f54a2914904e8bc62541c6cacef3670b8f88d959f201066ec1c950906621` |
| `acceptance.http-strict.malformed-body` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_malformed_body` | `2: wire_digest_missing` | `4a412775b95fccb062ab2faa41ce98450b060663d014d03c8b7ea901f3aad057` |
| `acceptance.http-strict.malformed-bundle` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_strict_malformed_bundle` | `1: bundle_unreadable` | `0810d6f38b5b0275aac12f6d2e7ffbedb18e879ccd6461f3a3064d628320f329` |
| `acceptance.http-strict.missing-declaration` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_missing_declaration` | `0: strict_profile` | `ba1a08ffddeb6c1156c0f8d1f3303b858bc5467a863a3b4e045397360e821d68` |
| `acceptance.http-strict.multi-epoch-stable-id-collision` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestMultiEpochAcceptance.test_http_strict_multi_epoch_stable_id_collision` | `0: strict_profile` | `842e27e52356524d33c3cd7731a154095147494fbd43b21033d22eab7de27945` |
| `acceptance.http-strict.no-event-observation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_no_event_observation` | `2: wire_digest_missing` | `4a412775b95fccb062ab2faa41ce98450b060663d014d03c8b7ea901f3aad057` |
| `acceptance.http-strict.no-list-client` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_no_list_client` | `0: strict_profile` | `6fd5d14e25ef96943ab3651b967d2729520c8d7b98cadb95d142258dc4530330` |
| `acceptance.http-strict.public-canary` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_public_canary` | `2: public_gate_tool_hashed` | `1acae44f8eb6d812dda627701d69c82778043e416fea214136a496e523f3e43a` |
| `acceptance.http-strict.signed-rewrite` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_http_strict_signed_rewrite` | `1: signature_invalid` | `b920d1d1071a3639172ffa485469b155163148ac5d17209f0b79335a8ac94222` |
| `acceptance.http-strict.stale-surface` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_http_strict_stale_surface` | `0: strict_profile` | `8010c4c9b07f7e28cae06c420ea4d8d08ae61ccd75f50993f5df7800b19d9612` |
| `acceptance.observe.anonymous-modern-private` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_observe_anonymous_modern_private` | `0: default_profile` | `24480e26bd7a7b226fb8b09e8e67d94873cd0090fa96c4a17dd60ef2d0396706` |
| `acceptance.observe.anonymous-modern-public` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestModernAnonymousAcceptance.test_observe_anonymous_modern_public` | `0: default_profile` | `474f3dfb5bb3afbb0ea73946e81537f0b726ce9f6acd076cd6ccd1d55ae9d542` |
| `acceptance.observe.concurrent-correlation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestConcurrentAcceptance.test_observe_concurrent_correlation` | `0: default_profile` | `2ae83d1d3f04421e14aba1c309613f95aac1de10673fbd9d08bd1f158bc962b7` |
| `acceptance.observe.detector-fault` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_detector_fault` | `2: recorded_fault_not_re_executed` | `ed09bb971100932b69ad3a3528384a2cd38a11a140b3ca7727f1f8f61fabba58` |
| `acceptance.observe.epoch-mismatch` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_observe_epoch_mismatch` | `1: wire_epoch_mismatch` | `f34d4e1306988398a08e65c327ca47ee8416f073bb4ce534027d1279d5cb7341` |
| `acceptance.observe.failed-wire-write` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_failed_wire_write` | `2: missing_wire_evidence` | `3f7e298f3c63e3a7e3a11918a440c6a4040c15369c6af04ec130d793e057b26e` |
| `acceptance.observe.malformed-body` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_malformed_body` | `0: default_profile` | `bbb30d39fcda3b86f2e8cd7ca2ff389467eae1211f65d2999f722c14494180f3` |
| `acceptance.observe.malformed-bundle` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_observe_malformed_bundle` | `1: bundle_unreadable` | `f34d4e1306988398a08e65c327ca47ee8416f073bb4ce534027d1279d5cb7341` |
| `acceptance.observe.missing-declaration` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_missing_declaration` | `0: default_profile` | `b23168340f25a71178ca40286bf5badef21dcaf69c8fbae0134661bd4cfc21d1` |
| `acceptance.observe.multi-epoch-stable-id-collision` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestMultiEpochAcceptance.test_observe_multi_epoch_stable_id_collision` | `0: default_profile` | `4318ae5a54dda6a29e1a4911eaab2acbf24048c4661e351a7a2bb2edadd91bca` |
| `acceptance.observe.no-event-observation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_no_event_observation` | `2: wire_digest_missing` | `f07e5899f1b512ebcc3318ad23cc02f98203b1802b8f477cc87f1a4afc4bbbd2` |
| `acceptance.observe.no-list-client` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_no_list_client` | `0: default_profile` | `af5c599a4a0292e150b87fd66c81fa9072271cde4ff6bf2549aa8b21e37239fe` |
| `acceptance.observe.public-canary` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_public_canary` | `2: public_gate_tool_hashed` | `bea879fc0d77e9f1f1b7e592d6c33d781b937d8a9dfe46504fc2575f6ae415ff` |
| `acceptance.observe.signed-rewrite` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPBundleMutationAcceptance.test_observe_signed_rewrite` | `1: signature_invalid` | `77cc1a9309faedec61f2b3313ff7b7b3cf1f1043747141bfc28c3529d1fc0306` |
| `acceptance.observe.stale-surface` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestHTTPAcceptance.test_observe_stale_surface` | `0: default_profile` | `4ededb47efddaa034f0fe3764b5bd2717f54ac8a61d5d64bc38972a9507bb485` |
| `acceptance.stdio-gate.concurrent-correlation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_concurrent_correlation` | `0: default_profile` | `1aa1462149d2eaedc7ec4efe2326fdbb11cb904ec9451f24d3f057534bc28ddc` |
| `acceptance.stdio-gate.detector-fault` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_detector_fault` | `0: stdio_gate_reasons_not_replayed` | `db6ad434bbbee161eed5bd30a3e4d4da8464f226addbd3e8319e756e0779f7c2` |
| `acceptance.stdio-gate.failed-wire-write` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_failed_wire_write` | `2: missing_wire_evidence` | `d41286d44f12b188280bac311d18bdf4a6e4b1625271711969dd685d12e73cd1` |
| `acceptance.stdio-gate.malformed-body` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_malformed_body` | `0: stdio_gate_reasons_not_replayed` | `da4831eec0f11cab5ca7480bc69928dcad04004e23e144b2a8f05a644300c461` |
| `acceptance.stdio-gate.malformed-bundle` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioBundleMutationAcceptance.test_malformed_bundle` | `1: bundle_unreadable` | `fe1ac9d79515e152f0de133e6a6936f8244e0c4f8082f1d38af9cac38ffababd` |
| `acceptance.stdio-gate.missing-declaration` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_missing_declaration` | `0: stdio_gate_reasons_not_replayed` | `fe1ac9d79515e152f0de133e6a6936f8244e0c4f8082f1d38af9cac38ffababd` |
| `acceptance.stdio-gate.no-event-observation` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_no_event_observation` | `0: default_profile` | `db0ce4d5dcda19db2d8b18af77f7c891ac34b85b79f46d5c1243cae9b1ad4fc5` |
| `acceptance.stdio-gate.no-list-client` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_no_list_client` | `0: stdio_gate_reasons_not_replayed` | `fe1ac9d79515e152f0de133e6a6936f8244e0c4f8082f1d38af9cac38ffababd` |
| `acceptance.stdio-gate.public-canary` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_public_canary` | `2: public_gate_tool_hashed` | `fa81b1fdc741f40229a33655f891e8be5ebccb3cdaeebea9c3c4b4f484d62a11` |
| `acceptance.stdio-gate.signed-rewrite` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioBundleMutationAcceptance.test_signed_rewrite` | `1: signature_invalid` | `29cab3b3bd0cf5509095a9cf2dbe8071dcba0efe5c672896120ac8c705d5bae8` |
| `acceptance.stdio-gate.stale-surface` | `PYTHONPATH=src python -m unittest tests.test_acceptance.TestStdioAcceptance.test_stale_surface` | `0: default_profile` | `a8f4836b8cdfedd11eda0b11d28341808204deb025b9604c12cb2634277180cc` |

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
