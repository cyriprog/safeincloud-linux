//! TOTP generation for Base32 keys and otpauth TOTP URIs.
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Totp {
    key: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
}

pub struct Code {
    pub value: String,
    pub remaining: u64,
    pub period: u64,
}

#[derive(Debug)]
pub struct InvalidConfiguration;

impl Totp {
    pub fn parse(value: &str) -> Result<Self, InvalidConfiguration> {
        let value = value.trim();
        let mut algorithm = Algorithm::Sha1;
        let mut digits = 6;
        let mut period = 30;
        let mut secret = Zeroizing::new(String::new());

        if value
            .get(..10)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
        {
            let uri = Url::parse(value).map_err(|_| InvalidConfiguration)?;
            if uri.scheme() != "otpauth"
                || uri.host_str() != Some("totp")
                || uri.path().trim_matches('/').is_empty()
                || uri.fragment().is_some()
                || !uri.username().is_empty()
                || uri.password().is_some()
                || uri.port().is_some()
            {
                return Err(InvalidConfiguration);
            }
            let (mut seen_secret, mut seen_algorithm, mut seen_digits, mut seen_period) =
                (false, false, false, false);
            for (name, value) in uri.query_pairs() {
                match name.as_ref() {
                    "secret" if !seen_secret => {
                        seen_secret = true;
                        secret.push_str(&value);
                    }
                    "algorithm" if !seen_algorithm => {
                        seen_algorithm = true;
                        algorithm = match value.to_ascii_uppercase().as_str() {
                            "SHA1" => Algorithm::Sha1,
                            "SHA256" => Algorithm::Sha256,
                            "SHA512" => Algorithm::Sha512,
                            _ => return Err(InvalidConfiguration),
                        };
                    }
                    "digits" if !seen_digits => {
                        seen_digits = true;
                        digits = value.parse().map_err(|_| InvalidConfiguration)?;
                    }
                    "period" if !seen_period => {
                        seen_period = true;
                        period = value.parse().map_err(|_| InvalidConfiguration)?;
                    }
                    "issuer" => {}
                    _ => return Err(InvalidConfiguration),
                }
            }
            if !seen_secret {
                return Err(InvalidConfiguration);
            }
        } else {
            secret.push_str(value);
        }
        if !(6..=8).contains(&digits) || period == 0 {
            return Err(InvalidConfiguration);
        }
        Ok(Self {
            key: decode_base32(&secret).map_err(|_| InvalidConfiguration)?,
            algorithm,
            digits,
            period,
        })
    }

    pub fn now(&self) -> Result<Code, std::time::SystemTimeError> {
        let seconds = SystemTime::now().duration_since(UNIX_EPOCH)?;
        Ok(self.at(seconds.as_secs()))
    }

    pub fn at(&self, seconds: u64) -> Code {
        let counter = (seconds / self.period).to_be_bytes();
        let digest = Zeroizing::new(match self.algorithm {
            Algorithm::Sha1 => {
                let mut mac =
                    Hmac::<Sha1>::new_from_slice(&self.key).expect("HMAC accepts any key");
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha256 => {
                let mut mac =
                    Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC accepts any key");
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha512 => {
                let mut mac =
                    Hmac::<Sha512>::new_from_slice(&self.key).expect("HMAC accepts any key");
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }
        });
        let offset = usize::from(digest[digest.len() - 1] & 0x0f);
        let binary = u32::from_be_bytes([
            digest[offset] & 0x7f,
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]);
        Code {
            value: format!(
                "{:0width$}",
                binary % 10_u32.pow(self.digits),
                width = self.digits as usize
            ),
            remaining: self.period - seconds % self.period,
            period: self.period,
        }
    }
}

fn decode_base32(value: &str) -> Result<Zeroizing<Vec<u8>>, ()> {
    let mut output = Zeroizing::new(Vec::new());
    let mut accumulator = 0_u32;
    let mut bits = 0_u32;
    let mut length = 0_usize;
    let mut padding = 0_usize;
    for byte in value.bytes() {
        if byte == b' ' || byte == b'-' {
            continue;
        }
        if byte == b'=' {
            padding += 1;
            continue;
        }
        if padding != 0 {
            return Err(());
        }
        let digit = match byte.to_ascii_uppercase() {
            b'A'..=b'Z' => byte.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(()),
        };
        length += 1;
        accumulator = (accumulator << 5) | u32::from(digit);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    let expected_padding = match length % 8 {
        0 => 0,
        2 => 6,
        4 => 4,
        5 => 3,
        7 => 1,
        _ => return Err(()),
    };
    if output.is_empty() || accumulator != 0 || (padding != 0 && padding != expected_padding) {
        return Err(());
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_vectors_and_boundaries() {
        let cases = [
            ("SHA1", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", ["94287082", "07081804", "14050471"]),
            ("SHA256", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", ["46119246", "68084774", "67062674"]),
            ("SHA512", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA", ["90693936", "25091201", "99943326"]),
        ];
        for (algorithm, key, expected) in cases {
            let totp = Totp::parse(&format!(
                "otpauth://totp/Test?secret={key}&algorithm={algorithm}&digits=8"
            ))
            .unwrap();
            for (time, result) in [59, 1_111_111_109, 1_111_111_111].into_iter().zip(expected) {
                assert_eq!(totp.at(time).value, result);
            }
        }
        let totp = Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(totp.at(59).value, "287082");
        assert_eq!(totp.at(59).remaining, 1);
        assert_eq!(totp.at(60).remaining, 30);
    }

    #[test]
    fn validates_keys_and_uri_parameters() {
        assert!(Totp::parse("mzxw6===").is_ok());
        assert!(Totp::parse("MZXW 6").is_ok());
        for invalid in [
            "",
            "A",
            "MZXW7",
            "MZXW6=",
            "MZXW6===A",
            "otpauth://hotp/Test?secret=MZXW6",
            "otpauth://totp/Test?secret=MZXW6&period=0",
            "otpauth://totp/Test?secret=MZXW6&digits=9",
            "otpauth://totp/Test?secret=MZXW6&algorithm=MD5",
            "otpauth://totp/Test?secret=MZXW6&secret=MZXW6",
        ] {
            assert!(Totp::parse(invalid).is_err());
        }
        let totp =
            Totp::parse("otpauth://totp/Test?secret=MZXW6&issuer=Example&period=60").unwrap();
        assert_eq!(totp.at(59).remaining, 1);
        assert_eq!(totp.at(60).remaining, 60);
    }
}
