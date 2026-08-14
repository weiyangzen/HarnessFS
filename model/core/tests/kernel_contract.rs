use std::collections::BTreeMap;

use harnessfs_model_core::{
    ApplyError, Command, DecodeError, DecodeLimits, DecodeTarget, Identity,
    IdentityAllocator, IdentityError, Kernel, KernelConfig, ReplayClock, ReplayClockError,
    Request, Response, ResponseStatus, StateError, Value, FORMAT_VERSION,
};

fn client(byte: u8) -> Identity {
    Identity::from_bytes([byte; 16])
}

fn config() -> KernelConfig {
    KernelConfig::new([0x11; 16], 1_000, 10)
}

fn request(sequence: u64, command: Command) -> Request {
    Request::new(client(0x22), sequence, command)
}

fn decode_hex(input: &str) -> Vec<u8> {
    let compact = input.trim();
    assert_eq!(compact.len() % 2, 0);
    compact
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

#[test]
fn value_format_is_canonical_and_byte_stable() {
    let mut first = BTreeMap::new();
    first.insert(b"z".to_vec(), Value::Unsigned(9));
    first.insert(b"a".to_vec(), Value::Text("alpha".into()));
    let mut second = BTreeMap::new();
    second.insert(b"a".to_vec(), Value::Text("alpha".into()));
    second.insert(b"z".to_vec(), Value::Unsigned(9));

    let left = Value::Map(first);
    let right = Value::Map(second);
    assert_eq!(left.encode(), right.encode());
    assert_eq!(Value::decode(&left.encode()).unwrap(), left);

    let bytes = Value::Signed(-2).encode();
    assert_eq!(bytes, b"HFCV\0\x01\x03\xff\xff\xff\xff\xff\xff\xff\xfe");
}

#[test]
fn command_matches_the_checked_in_golden_fixture() {
    let command = Command::Put {
        key: b"k".to_vec(),
        value: Value::Text("v".into()),
    };
    let golden = decode_hex(include_str!(
        "../../../tests/fixtures/model/core/put_command_v1.hex"
    ));
    assert_eq!(command.encode(), golden);
    assert_eq!(Command::decode(&golden).unwrap(), command);
}

#[test]
fn all_public_envelopes_reject_incompatible_versions() {
    let command = Command::Get { key: vec![] };
    let request = request(4, command.clone());
    let mut kernel = Kernel::new(config()).unwrap();
    let response = kernel.apply(&request).unwrap();

    let cases: Vec<(DecodeTarget, Vec<u8>)> = vec![
        (DecodeTarget::Value, Value::Null.encode()),
        (DecodeTarget::Command, command.encode()),
        (DecodeTarget::Request, request.encode()),
        (DecodeTarget::Response, response.encode()),
        (DecodeTarget::State, kernel.encode()),
    ];
    for (target, mut bytes) in cases {
        bytes[4..6].copy_from_slice(&(FORMAT_VERSION + 1).to_be_bytes());
        let error = match target {
            DecodeTarget::Value => Value::decode(&bytes).unwrap_err(),
            DecodeTarget::Command => Command::decode(&bytes).unwrap_err(),
            DecodeTarget::Request => Request::decode(&bytes).unwrap_err(),
            DecodeTarget::Response => Response::decode(&bytes).unwrap_err(),
            DecodeTarget::State => Kernel::decode(&bytes).unwrap_err(),
        };
        assert_eq!(
            error,
            DecodeError::UnsupportedVersion {
                target,
                found: FORMAT_VERSION + 1,
                supported: FORMAT_VERSION,
            }
        );
    }
}

#[test]
fn malformed_values_fail_explicitly() {
    let mut trailing = Value::Null.encode();
    trailing.push(9);
    assert!(matches!(
        Value::decode(&trailing),
        Err(DecodeError::TrailingBytes { count: 1, .. })
    ));

    let truncated = &Value::Unsigned(42).encode()[..10];
    assert!(matches!(
        Value::decode(truncated),
        Err(DecodeError::UnexpectedEnd { .. })
    ));

    let mut invalid_bool = Value::Bool(true).encode();
    invalid_bool[7] = 2;
    assert!(matches!(
        Value::decode(&invalid_bool),
        Err(DecodeError::InvalidBoolean { value: 2, .. })
    ));

    let unknown = b"HFCV\0\x01\xff";
    assert!(matches!(
        Value::decode(unknown),
        Err(DecodeError::UnknownTag {
            target: DecodeTarget::Value,
            tag: 255,
            ..
        })
    ));

    // map(2): "b" -> null, "a" -> null is valid structurally but not canonical.
    let unordered = b"HFCV\0\x01\x07\0\0\0\x02\0\0\0\x01b\0\0\0\0\x01a\0";
    assert_eq!(
        Value::decode(unordered),
        Err(DecodeError::NonCanonicalOrder {
            what: "value map",
            index: 1,
        })
    );

    let invalid_utf8 = b"HFCV\0\x01\x05\0\0\0\x01\xff";
    assert!(matches!(
        Value::decode(invalid_utf8),
        Err(DecodeError::InvalidUtf8 { .. })
    ));
}

#[test]
fn malformed_commands_and_envelopes_never_decode_partially() {
    let command = Command::CompareAndSwap {
        key: b"key".to_vec(),
        expected: Some(Value::Unsigned(7)),
        replacement: None,
    };
    let command_bytes = command.encode();
    for end in 0..command_bytes.len() {
        assert!(Command::decode(&command_bytes[..end]).is_err(), "end={end}");
    }
    let mut unknown = command_bytes.clone();
    unknown[6] = 0xff;
    assert!(matches!(
        Command::decode(&unknown),
        Err(DecodeError::UnknownTag {
            target: DecodeTarget::Command,
            tag: 255,
            ..
        })
    ));

    let request = request(8, command);
    let request_bytes = request.encode();
    for end in 0..request_bytes.len() {
        assert!(Request::decode(&request_bytes[..end]).is_err(), "end={end}");
    }

    let mut kernel = Kernel::new(config()).unwrap();
    let response = kernel.apply(&request).unwrap();
    let response_bytes = response.encode();
    for end in 0..response_bytes.len() {
        assert!(Response::decode(&response_bytes[..end]).is_err(), "end={end}");
    }
    let state_bytes = kernel.encode();
    for end in 0..state_bytes.len() {
        assert!(Kernel::decode(&state_bytes[..end]).is_err(), "end={end}");
    }
}

#[test]
fn caller_decode_limits_are_enforced_before_allocation() {
    let value = Value::Bytes(vec![1, 2, 3]).encode();
    let limits = DecodeLimits {
        max_blob_bytes: 2,
        ..DecodeLimits::default()
    };
    assert_eq!(
        Value::decode_with_limits(&value, limits),
        Err(DecodeError::LimitExceeded {
            what: "value bytes",
            found: 3,
            limit: 2,
        })
    );

    let nested = Value::List(vec![Value::List(vec![Value::Null])]).encode();
    let limits = DecodeLimits {
        max_nesting: 1,
        ..DecodeLimits::default()
    };
    assert!(matches!(
        Value::decode_with_limits(&nested, limits),
        Err(DecodeError::LimitExceeded {
            what: "value nesting",
            ..
        })
    ));
}

#[test]
fn clocks_and_identifiers_depend_only_on_explicit_inputs() {
    let mut first_clock = ReplayClock::new(50, 7).unwrap();
    let mut second_clock = ReplayClock::new(50, 7).unwrap();
    assert_eq!(first_clock.issue().unwrap(), 50);
    assert_eq!(first_clock.issue().unwrap(), 57);
    second_clock.advance(2).unwrap();
    assert_eq!(first_clock.peek().unwrap(), second_clock.peek().unwrap());
    assert_eq!(ReplayClock::new(0, 0), Err(ReplayClockError::ZeroStep));
    assert_eq!(
        ReplayClock::with_tick(u64::MAX, 1, 1),
        Err(ReplayClockError::Exhausted)
    );

    let mut first_ids = IdentityAllocator::new([0x5a; 16]);
    let mut second_ids = IdentityAllocator::new([0x5a; 16]);
    let first = first_ids.allocate().unwrap();
    assert_eq!(first, second_ids.allocate().unwrap());
    assert_eq!(first.to_string(), "127b5ee4-4756-36f7-87cc-3651ea552e41");
    assert_eq!(first_ids.allocate().unwrap(), second_ids.allocate().unwrap());

    let mut exhausted = IdentityAllocator::with_counter([0; 16], u64::MAX);
    assert_eq!(exhausted.allocate(), Err(IdentityError::Exhausted));
    assert_eq!(exhausted.next_counter(), u64::MAX);
}

#[test]
fn public_seeds_never_emit_the_reserved_nil_identity() {
    // This valid seed previously made counter zero hash to all zeroes. The
    // allocator must not construct response or state bytes its decoders reject.
    let seed = [
        0xc1, 0xbe, 0x9b, 0x22, 0xf8, 0x08, 0xe7, 0xc4, 0x86, 0xcb, 0xf8, 0x97, 0x20, 0x01,
        0xab, 0x30,
    ];
    let mut allocator = IdentityAllocator::new(seed);
    assert_eq!(
        allocator.allocate().unwrap(),
        Identity::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    );

    let mut kernel = Kernel::new(KernelConfig::new(seed, 1_000, 10)).unwrap();
    let response = kernel
        .apply(&request(1, Command::Get { key: b"x".to_vec() }))
        .unwrap();
    assert_ne!(response.identity, Identity::NIL);
    assert_eq!(Response::decode(&response.encode()).unwrap(), response);
    assert_eq!(Kernel::decode(&kernel.encode()).unwrap(), kernel);
}

#[test]
fn identical_runs_and_retries_have_identical_bytes_and_response_ids() {
    let commands = vec![
        request(
            1,
            Command::Put {
                key: b"name".to_vec(),
                value: Value::Text("harness".into()),
            },
        ),
        request(
            2,
            Command::Increment {
                key: b"generation".to_vec(),
                delta: 3,
            },
        ),
        request(3, Command::AllocateIdentity),
    ];
    let mut first = Kernel::new(config()).unwrap();
    let mut second = Kernel::new(config()).unwrap();

    for command in &commands {
        let left = first.apply(command).unwrap();
        let right = second.apply(command).unwrap();
        assert_eq!(left, right);
        assert_eq!(left.encode(), right.encode());
    }
    assert_eq!(first.encode(), second.encode());
    assert_eq!(Kernel::decode(&first.encode()).unwrap(), first);

    let before = first.encode();
    let original = first.apply(&commands[0]).unwrap();
    let retry = first.apply(&commands[0]).unwrap();
    assert_eq!(retry.identity, original.identity);
    assert_eq!(retry.encode(), original.encode());
    assert_eq!(first.encode(), before);
}

#[test]
fn conflicting_retry_is_explicit_and_does_not_mutate_state() {
    let mut kernel = Kernel::new(config()).unwrap();
    kernel
        .apply(&request(9, Command::Get { key: b"a".to_vec() }))
        .unwrap();
    let before = kernel.encode();
    let error = kernel
        .apply(&request(9, Command::Get { key: b"b".to_vec() }))
        .unwrap_err();
    assert_eq!(
        error,
        ApplyError::ConflictingRetry {
            client: client(0x22),
            sequence: 9,
        }
    );
    assert_eq!(kernel.encode(), before);
}

#[test]
fn batch_rejection_rolls_back_values_and_allocations_but_is_retry_stable() {
    let mut kernel = Kernel::new(config()).unwrap();
    let batch = request(
        1,
        Command::Batch(vec![
            Command::Put {
                key: b"bad-counter".to_vec(),
                value: Value::Text("not an integer".into()),
            },
            Command::AllocateIdentity,
            Command::Increment {
                key: b"bad-counter".to_vec(),
                delta: 1,
            },
        ]),
    );
    let response = kernel.apply(&batch).unwrap();
    assert!(matches!(
        response.status,
        ResponseStatus::Rejected(StateError::ExpectedSignedInteger { .. })
    ));
    assert!(kernel.values().is_empty());
    assert_eq!(kernel.identities().next_counter(), 1); // response only
    let state = kernel.encode();
    assert_eq!(kernel.apply(&batch).unwrap(), response);
    assert_eq!(kernel.encode(), state);
}

#[test]
fn state_round_trip_preserves_future_replay_exactly() {
    let mut original = Kernel::new(config()).unwrap();
    original
        .apply(&request(
            1,
            Command::Put {
                key: vec![0, 255],
                value: Value::List(vec![Value::Null, Value::Bool(true)]),
            },
        ))
        .unwrap();
    let bytes = original.encode();
    let mut restored = Kernel::decode(&bytes).unwrap();
    assert_eq!(restored.encode(), bytes);
    assert_eq!(restored.snapshot().unwrap(), original.snapshot().unwrap());

    let next = request(2, Command::AllocateIdentity);
    assert_eq!(restored.apply(&next).unwrap(), original.apply(&next).unwrap());
    assert_eq!(restored.encode(), original.encode());
}

#[test]
fn state_replay_order_comes_from_clock_not_request_key_order() {
    let mut kernel = Kernel::new(config()).unwrap();
    let later_sorting_client = Request::new(
        client(0x44),
        20,
        Command::Put {
            key: b"order".to_vec(),
            value: Value::Unsigned(1),
        },
    );
    let earlier_sorting_client = Request::new(
        client(0x01),
        1,
        Command::Put {
            key: b"order".to_vec(),
            value: Value::Unsigned(2),
        },
    );
    kernel.apply(&later_sorting_client).unwrap();
    kernel.apply(&earlier_sorting_client).unwrap();
    let bytes = kernel.encode();
    let restored = Kernel::decode(&bytes).unwrap();
    assert_eq!(restored.encode(), bytes);
    assert_eq!(restored.values().get(b"order".as_slice()), Some(&Value::Unsigned(2)));
}

#[test]
fn nil_clients_fail_in_decoding_and_application() {
    let request = Request::new(
        Identity::NIL,
        1,
        Command::Get { key: b"x".to_vec() },
    );
    assert_eq!(
        Request::decode(&request.encode()),
        Err(DecodeError::InvalidField {
            what: "request client",
            value: 0,
        })
    );
    let mut kernel = Kernel::new(config()).unwrap();
    assert_eq!(kernel.apply(&request), Err(ApplyError::InvalidClient));
    assert_eq!(kernel.response_count(), 0);
}

#[test]
fn state_layout_has_a_golden_fixture_and_rejects_noncanonical_content() {
    let golden = decode_hex(include_str!(
        "../../../tests/fixtures/model/core/empty_state_v1.hex"
    ));
    let kernel = Kernel::new(config()).unwrap();
    assert_eq!(kernel.encode(), golden);
    assert_eq!(Kernel::decode(&golden).unwrap(), kernel);

    let mut zero_step = golden.clone();
    zero_step[14..22].fill(0);
    assert_eq!(
        Kernel::decode(&zero_step),
        Err(DecodeError::InvalidField {
            what: "replay clock step",
            value: 0,
        })
    );

    let mut unordered = golden[..54].to_vec();
    unordered.extend_from_slice(&2_u32.to_be_bytes());
    unordered.extend_from_slice(&1_u32.to_be_bytes());
    unordered.extend_from_slice(b"b");
    unordered.push(0); // Value::Null
    unordered.extend_from_slice(&1_u32.to_be_bytes());
    unordered.extend_from_slice(b"a");
    unordered.push(0);
    unordered.extend_from_slice(&0_u32.to_be_bytes()); // response count
    assert_eq!(
        Kernel::decode(&unordered),
        Err(DecodeError::NonCanonicalOrder {
            what: "state",
            index: 1,
        })
    );
}

#[test]
fn embedded_cached_commands_are_independently_version_checked() {
    let mut kernel = Kernel::new(config()).unwrap();
    kernel
        .apply(&request(1, Command::Get { key: b"x".to_vec() }))
        .unwrap();
    let mut state = kernel.encode();
    let offset = state
        .windows(4)
        .position(|window| window == b"HFCC")
        .expect("state contains cached command envelope");
    state[offset + 4..offset + 6].copy_from_slice(&(FORMAT_VERSION + 1).to_be_bytes());
    assert_eq!(
        Kernel::decode(&state),
        Err(DecodeError::UnsupportedVersion {
            target: DecodeTarget::Command,
            found: FORMAT_VERSION + 1,
            supported: FORMAT_VERSION,
        })
    );
}

#[test]
fn unreachable_allocator_state_is_rejected_explicitly() {
    let mut bytes = Kernel::new(config()).unwrap().encode();
    // State layout: 6-byte header, 24-byte clock, 16-byte seed, u64 counter.
    bytes[46..54].copy_from_slice(&(u64::MAX - 1).to_be_bytes());
    assert_eq!(
        Kernel::decode(&bytes),
        Err(DecodeError::InvalidState {
            what: "state identity allocator",
            index: 0,
        })
    );
}
