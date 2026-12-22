//! The C library's parsers as openconnect applies them to gateway text, so
//! that both engines read the same text the same way: glibc's `strtol`,
//! `strtoul`, `atoi`, `inet_aton` and `inet_pton` on a 64-bit Linux system.
//! Each stops at a NUL, as the C string would end there.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::net::{Ipv4Addr, Ipv6Addr};

/// `isspace` in the C locale.
pub fn is_space(byte: u8) -> bool {
  matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `text` up to its first NUL.
pub fn until_nul(text: &[u8]) -> &[u8] {
  text.split(|byte| *byte == 0).next().unwrap_or_default()
}

fn digit_value(byte: u8, base: u32) -> Option<u32> {
  char::from(byte).to_digit(36).filter(|digit| *digit < base)
}

/// What `strto(u)l` read: the magnitude, the sign, whether it overflowed
/// an unsigned long, and the bytes it used.
struct Parsed {
  magnitude: u64,
  negative: bool,
  overflow: bool,
  used: usize,
}

fn parse_number(text: &[u8], base: u32) -> Parsed {
  let text = until_nul(text);
  let byte = |at: usize| text.get(at).copied().unwrap_or(0);
  let mut at = text.iter().take_while(|byte| is_space(**byte)).count();
  let mut negative = false;
  if matches!(byte(at), b'-' | b'+') {
    negative = byte(at) == b'-';
    at = at.saturating_add(1);
  }
  let mut base = base;
  let mut prefix = None;
  if byte(at) == b'0' {
    if (base == 0 || base == 16) && byte(at.saturating_add(1)).eq_ignore_ascii_case(&b'x') {
      prefix = Some(at.saturating_add(1));
      at = at.saturating_add(2);
      base = 16;
    } else if base == 0 {
      base = 8;
    }
  } else if base == 0 {
    base = 10;
  }
  let start = at;
  let mut magnitude: u64 = 0;
  let mut overflow = false;
  while let Some(digit) = digit_value(byte(at), base) {
    match magnitude
      .checked_mul(u64::from(base))
      .and_then(|value| value.checked_add(u64::from(digit)))
    {
      Some(value) => magnitude = value,
      None => overflow = true,
    }
    at = at.saturating_add(1);
  }
  let used = if at > start {
    at
  } else {
    // No digits: glibc points past the "0" of a bare "0x", else at the start.
    prefix.unwrap_or(0)
  };
  Parsed {
    magnitude,
    negative,
    overflow,
    used,
  }
}

/// `strtol(text, &end, base)`: the value, clamped to a long, and the number
/// of bytes up to `end`.
pub fn strtol(text: &[u8], base: u32) -> (i64, usize) {
  let parsed = parse_number(text, base);
  let value = if parsed.negative {
    if parsed.overflow || parsed.magnitude > i64::MIN.unsigned_abs() {
      i64::MIN
    } else {
      0i64.wrapping_sub_unsigned(parsed.magnitude)
    }
  } else if parsed.overflow {
    i64::MAX
  } else {
    i64::try_from(parsed.magnitude).unwrap_or(i64::MAX)
  };
  (value, parsed.used)
}

/// `strtoul(text, &end, base)`: a negative number wraps, and an overflow
/// gives `ULONG_MAX`.
pub fn strtoul(text: &[u8], base: u32) -> (u64, usize) {
  let parsed = parse_number(text, base);
  let value = match (parsed.overflow, parsed.negative) {
    (true, _) => u64::MAX,
    (false, true) => 0u64.wrapping_sub(parsed.magnitude),
    (false, false) => parsed.magnitude,
  };
  (value, parsed.used)
}

/// `atoi`, which glibc computes as `(int) strtol(text, NULL, 10)`.
pub fn atoi(text: &[u8]) -> i32 {
  // The conversion keeps the low 32 bits, as C's does on this platform.
  strtol(text, 10).0 as i32
}

/// `atol`.
pub fn atol(text: &[u8]) -> i64 {
  strtol(text, 10).0
}

/// `inet_aton`: one to four parts in C's number syntax, the last one filling
/// the remaining bytes, optionally followed by white space and anything
/// after it.
pub fn inet_aton(text: &[u8]) -> Option<Ipv4Addr> {
  const MAX: [u32; 4] = [u32::MAX, 0x00ff_ffff, 0xffff, 0xff];
  let text = until_nul(text);
  let mut parts: Vec<u8> = Vec::with_capacity(3);
  let mut at = 0usize;
  let last = loop {
    if !text.get(at).is_some_and(u8::is_ascii_digit) {
      return None;
    }
    let rest = text.get(at..)?;
    let (value, used) = strtoul(rest, 0);
    let value = u32::try_from(value).ok()?;
    at = at.checked_add(used)?;
    if text.get(at) == Some(&b'.') {
      if parts.len() > 2 {
        return None;
      }
      parts.push(u8::try_from(value).ok()?);
      at = at.checked_add(1)?;
    } else {
      break value;
    }
  };
  if text.get(at).is_some_and(|byte| !is_space(*byte)) {
    return None;
  }
  if last > *MAX.get(parts.len())? {
    return None;
  }
  let mut high = [0u8; 4];
  high.get_mut(..parts.len())?.copy_from_slice(&parts);
  Some(Ipv4Addr::from(u32::from_be_bytes(high) | last))
}

/// `inet_pton(AF_INET, ..)`: exactly four decimal parts, without leading
/// zeros.
pub fn inet_pton4(text: &[u8]) -> Option<Ipv4Addr> {
  let text = until_nul(text);
  let mut octets = [0u8; 4];
  let mut count = 0usize;
  let mut saw_digit = false;
  for byte in text {
    match byte {
      b'0'..=b'9' => {
        let index = count.checked_sub(usize::from(saw_digit))?;
        let octet = octets.get_mut(index)?;
        if saw_digit && *octet == 0 {
          return None;
        }
        *octet = octet.checked_mul(10)?.checked_add(byte.checked_sub(b'0')?)?;
        if !saw_digit {
          count = count.checked_add(1)?;
          if count > 4 {
            return None;
          }
          saw_digit = true;
        }
      }
      b'.' if saw_digit => {
        if count == 4 {
          return None;
        }
        saw_digit = false;
      }
      _ => return None,
    }
  }
  (count == 4 && saw_digit).then(|| Ipv4Addr::from(octets))
}

/// `inet_pton(AF_INET6, ..)`, glibc's: groups of at most four hex digits,
/// one `::`, and a dotted IPv4 tail where it fits.
pub fn inet_pton6(text: &[u8]) -> Option<Ipv6Addr> {
  let text = until_nul(text);
  let mut bytes = [0u8; 16];
  let mut filled = 0usize;
  let mut colon: Option<usize> = None;
  let mut at = 0usize;
  if text.first() == Some(&b':') {
    if text.get(1) != Some(&b':') {
      return None;
    }
    at = 1;
  }
  let mut token = at;
  let mut digits = 0usize;
  let mut value: u32 = 0;
  while let Some(&byte) = text.get(at) {
    at = at.checked_add(1)?;
    if let Some(digit) = digit_value(byte, 16) {
      if digits == 4 {
        return None;
      }
      value = value.checked_mul(16)?.checked_add(digit)?;
      digits = digits.checked_add(1)?;
      continue;
    }
    if byte == b':' {
      token = at;
      if digits == 0 {
        if colon.is_some() {
          return None;
        }
        colon = Some(filled);
        continue;
      } else if at == text.len() {
        return None;
      }
      let group = bytes.get_mut(filled..filled.checked_add(2)?)?;
      group.copy_from_slice(&u16::try_from(value).ok()?.to_be_bytes());
      filled = filled.checked_add(2)?;
      digits = 0;
      value = 0;
      continue;
    }
    if byte == b'.' && filled.checked_add(4)? <= 16 {
      let tail = inet_pton4(text.get(token..)?)?;
      bytes
        .get_mut(filled..filled.checked_add(4)?)?
        .copy_from_slice(&tail.octets());
      filled = filled.checked_add(4)?;
      digits = 0;
      break;
    }
    return None;
  }
  if digits > 0 {
    let group = bytes.get_mut(filled..filled.checked_add(2)?)?;
    group.copy_from_slice(&u16::try_from(value).ok()?.to_be_bytes());
    filled = filled.checked_add(2)?;
  }
  if let Some(colon) = colon {
    if filled == 16 {
      return None;
    }
    let moved = filled.checked_sub(colon)?;
    let end = 16usize.checked_sub(moved)?;
    bytes.copy_within(colon..filled, end);
    bytes.get_mut(colon..end)?.fill(0);
    filled = 16;
  }
  (filled == 16).then(|| Ipv6Addr::from(bytes))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
  use super::*;

  #[test]
  fn strtol_reads_as_glibc_does() {
    for (text, value, used) in [
      ("42", 42, 2),
      ("  -17x", -17, 5),
      ("+5", 5, 2),
      ("", 0, 0),
      ("  ", 0, 0),
      ("x", 0, 0),
      ("- 5", 0, 0),
      ("99999999999999999999", i64::MAX, 20),
      ("-99999999999999999999", i64::MIN, 21),
      ("12\x0034", 12, 2),
    ] {
      assert_eq!(strtol(text.as_bytes(), 10), (value, used), "{text:?}");
    }
    assert_eq!(strtol(b"0x1A", 16), (26, 4));
    assert_eq!(strtol(b"0x", 16), (0, 1));
    assert_eq!(strtol(b"1A", 16), (26, 2));
  }

  #[test]
  fn strtoul_wraps_negative_numbers() {
    assert_eq!(strtoul(b"-1", 16), (u64::MAX, 2));
    assert_eq!(strtoul(b"0x1a2b3c4d", 16), (0x1a2b_3c4d, 10));
    assert_eq!(strtoul(b"123456789abcdef01", 16), (u64::MAX, 17));
    assert_eq!(strtoul(b"012", 0), (10, 3));
    assert_eq!(strtoul(b"09", 0), (0, 1));
  }

  #[test]
  fn atoi_keeps_the_low_32_bits() {
    assert_eq!(atoi(b"10800"), 10800);
    assert_eq!(atoi(b"abc"), 0);
    assert_eq!(atoi(b"12x"), 12);
    assert_eq!(atoi(b"-5"), -5);
    assert_eq!(atoi(b"4294967312"), 16);
    assert_eq!(atoi(b"99999999999999999999"), -1);
  }

  #[test]
  fn inet_aton_takes_cs_number_forms() {
    for (text, address) in [
      ("10.1.2.3", "10.1.2.3"),
      ("10", "0.0.0.10"),
      ("10.1", "10.0.0.1"),
      ("10.1.2", "10.1.0.2"),
      ("0x0a.012.0.1", "10.10.0.1"),
      ("10.1.2.3 trailing", "10.1.2.3"),
      ("10.1.2.3\tx", "10.1.2.3"),
      ("4294967295", "255.255.255.255"),
      ("1.65535", "1.0.255.255"),
    ] {
      assert_eq!(inet_aton(text.as_bytes()), Some(address.parse().unwrap()), "{text}");
    }
    for text in [
      "",
      " 10.1.2.3",
      "10.1.2.3x",
      "10.1.2.3.4",
      "256.1.2.3",
      "1.2.3.256",
      "1.16777216",
      "4294967296",
      "09",
      "0x",
      "10..1",
      "10.",
      "a.b.c.d",
    ] {
      assert_eq!(inet_aton(text.as_bytes()), None, "{text}");
    }
  }

  #[test]
  fn inet_pton4_takes_four_decimal_parts() {
    assert_eq!(inet_pton4(b"0.0.0.0"), Some(Ipv4Addr::UNSPECIFIED));
    assert_eq!(inet_pton4(b"192.168.1.255"), Some(Ipv4Addr::new(192, 168, 1, 255)));
    for text in [
      "01.2.3.4",
      "1.2.3",
      "1.2.3.4.5",
      "1.2.3.256",
      "1..2.3",
      "1.2.3.4 ",
      "",
      "1.2.3.",
    ] {
      assert_eq!(inet_pton4(text.as_bytes()), None, "{text}");
    }
  }

  #[test]
  fn inet_pton6_follows_glibc() {
    for (text, address) in [
      ("::", "::"),
      ("::1", "::1"),
      ("fd00:1::5", "fd00:1::5"),
      ("1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0"),
      ("::2:3:4:5:6:7:8", "0:2:3:4:5:6:7:8"),
      ("ffff:ffff:ffff:ffff::", "ffff:ffff:ffff:ffff::"),
      ("::ffff:1.2.3.4", "::ffff:1.2.3.4"),
      ("1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:102:304"),
    ] {
      assert_eq!(inet_pton6(text.as_bytes()), Some(address.parse().unwrap()), "{text}");
    }
    for text in [
      "",
      ":",
      ":1",
      "1:",
      "1:2:3:4:5:6:7:8::",
      "1:2:3:4:5:6:7:8:9",
      "1::2::3",
      "12345::",
      "::01.2.3.4",
      "1:2:3:4:5:6:7:1.2.3.4",
      "g::",
      "fd00::/64",
    ] {
      assert_eq!(inet_pton6(text.as_bytes()), None, "{text}");
    }
  }
}
