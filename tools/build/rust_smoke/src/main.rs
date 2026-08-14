use std::process::ExitCode;

const fn build_fingerprint(bytes: &[u8]) -> u32 {
    let mut value = 2_166_136_261_u32;
    let mut index = 0;
    while index < bytes.len() {
        value ^= bytes[index] as u32;
        value = value.wrapping_mul(16_777_619);
        index += 1;
    }
    value
}

const EXPECTED_FINGERPRINT: u32 = 1_007_960_812;

fn main() -> ExitCode {
    if build_fingerprint(b"HarnessFS") != EXPECTED_FINGERPRINT {
        eprintln!("HarnessFS Rust build smoke: fingerprint mismatch");
        return ExitCode::FAILURE;
    }
    println!("HarnessFS Rust build smoke: ok");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{build_fingerprint, EXPECTED_FINGERPRINT};

    #[test]
    fn fingerprint_is_stable() {
        assert_eq!(build_fingerprint(b"HarnessFS"), EXPECTED_FINGERPRINT);
    }

    #[test]
    fn fingerprint_is_input_sensitive() {
        assert_ne!(build_fingerprint(b"harnessfs"), EXPECTED_FINGERPRINT);
    }
}
