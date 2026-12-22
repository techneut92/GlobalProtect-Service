/// The ESP suites a GlobalProtect gateway may choose (`oc/gpst.c:369-400`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
  Aes128CbcMd5,
  Aes128CbcSha1,
  Aes128CbcSha256,
  Aes256CbcMd5,
  Aes256CbcSha1,
  Aes256CbcSha256,
  Aes128Gcm16,
  Aes128Gcm12,
  Aes128Gcm8,
  Aes256Gcm16,
}

/// The cipher `<enc-algo>` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cipher {
  Aes128Cbc,
  Aes256Cbc,
  /// AES-128-GCM with an ICV of 16, 12 or 8 bytes.
  Aes128Gcm(u8),
  Aes256Gcm,
}

/// The HMAC `<hmac-algo>` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mac {
  Md5,
  Sha1,
  Sha256,
}

impl Cipher {
  /// openconnect's `check_enc_algo`.
  pub fn from_name(name: &str) -> Option<Cipher> {
    Some(match name {
      "aes128" | "aes-128-cbc" => Cipher::Aes128Cbc,
      "aes-256-cbc" => Cipher::Aes256Cbc,
      "aes-128-gcm" | "aes128gcm16" => Cipher::Aes128Gcm(16),
      "aes128gcm12" => Cipher::Aes128Gcm(12),
      "aes128gcm8" => Cipher::Aes128Gcm(8),
      "aes-256-gcm" => Cipher::Aes256Gcm,
      _ => return None,
    })
  }

  pub fn is_gcm(self) -> bool {
    matches!(self, Cipher::Aes128Gcm(_) | Cipher::Aes256Gcm)
  }
}

impl Mac {
  /// openconnect's `check_hmac_algo`.
  pub fn from_name(name: &str) -> Option<Mac> {
    Some(match name {
      "sha1" => Mac::Sha1,
      "md5" => Mac::Md5,
      "sha256" => Mac::Sha256,
      _ => return None,
    })
  }
}

impl Suite {
  pub const ALL: [Suite; 10] = [
    Suite::Aes128CbcMd5,
    Suite::Aes128CbcSha1,
    Suite::Aes128CbcSha256,
    Suite::Aes256CbcMd5,
    Suite::Aes256CbcSha1,
    Suite::Aes256CbcSha256,
    Suite::Aes128Gcm16,
    Suite::Aes128Gcm12,
    Suite::Aes128Gcm8,
    Suite::Aes256Gcm16,
  ];

  /// The suite of a cipher and, for CBC, a MAC; None for CBC without one.
  pub fn new(cipher: Cipher, mac: Option<Mac>) -> Option<Suite> {
    Some(match (cipher, mac) {
      (Cipher::Aes128Cbc, Some(Mac::Md5)) => Suite::Aes128CbcMd5,
      (Cipher::Aes128Cbc, Some(Mac::Sha1)) => Suite::Aes128CbcSha1,
      (Cipher::Aes128Cbc, Some(Mac::Sha256)) => Suite::Aes128CbcSha256,
      (Cipher::Aes256Cbc, Some(Mac::Md5)) => Suite::Aes256CbcMd5,
      (Cipher::Aes256Cbc, Some(Mac::Sha1)) => Suite::Aes256CbcSha1,
      (Cipher::Aes256Cbc, Some(Mac::Sha256)) => Suite::Aes256CbcSha256,
      (Cipher::Aes128Cbc | Cipher::Aes256Cbc, None) => return None,
      (Cipher::Aes128Gcm(12), _) => Suite::Aes128Gcm12,
      (Cipher::Aes128Gcm(8), _) => Suite::Aes128Gcm8,
      (Cipher::Aes128Gcm(_), _) => Suite::Aes128Gcm16,
      (Cipher::Aes256Gcm, _) => Suite::Aes256Gcm16,
    })
  }

  /// The suite of `<enc-algo>` and `<hmac-algo>` values.
  pub fn from_names(enc: &str, hmac: Option<&str>) -> Option<Suite> {
    Suite::new(Cipher::from_name(enc)?, hmac.and_then(Mac::from_name))
  }

  pub fn cipher(self) -> Cipher {
    match self {
      Suite::Aes128CbcMd5 | Suite::Aes128CbcSha1 | Suite::Aes128CbcSha256 => Cipher::Aes128Cbc,
      Suite::Aes256CbcMd5 | Suite::Aes256CbcSha1 | Suite::Aes256CbcSha256 => Cipher::Aes256Cbc,
      Suite::Aes128Gcm16 => Cipher::Aes128Gcm(16),
      Suite::Aes128Gcm12 => Cipher::Aes128Gcm(12),
      Suite::Aes128Gcm8 => Cipher::Aes128Gcm(8),
      Suite::Aes256Gcm16 => Cipher::Aes256Gcm,
    }
  }

  pub fn mac(self) -> Option<Mac> {
    match self {
      Suite::Aes128CbcMd5 | Suite::Aes256CbcMd5 => Some(Mac::Md5),
      Suite::Aes128CbcSha1 | Suite::Aes256CbcSha1 => Some(Mac::Sha1),
      Suite::Aes128CbcSha256 | Suite::Aes256CbcSha256 => Some(Mac::Sha256),
      _ => None,
    }
  }

  pub fn is_gcm(self) -> bool {
    self.cipher().is_gcm()
  }

  /// The AES key length.
  pub fn key_len(self) -> usize {
    match self.cipher() {
      Cipher::Aes128Cbc | Cipher::Aes128Gcm(_) => 16,
      Cipher::Aes256Cbc | Cipher::Aes256Gcm => 32,
    }
  }

  /// The GCM salt after the key: 4 bytes, none for CBC.
  pub fn salt_len(self) -> usize {
    if self.is_gcm() { 4 } else { 0 }
  }

  /// The IV on the wire.
  pub fn iv_len(self) -> usize {
    if self.is_gcm() { 8 } else { 16 }
  }

  /// The MAC or ICV at the end of each packet.
  pub fn icv_len(self) -> usize {
    match (self.cipher(), self.mac()) {
      (Cipher::Aes128Gcm(icv), _) => usize::from(icv),
      (Cipher::Aes256Gcm, _) => 16,
      (_, Some(Mac::Sha256)) => 16,
      _ => 12,
    }
  }

  /// The MAC key length the suite's hash suggests, which gateways send.
  pub fn mac_key_len(self) -> usize {
    match self.mac() {
      Some(Mac::Md5) => 16,
      Some(Mac::Sha1) => 20,
      Some(Mac::Sha256) => 32,
      None => 0,
    }
  }

  /// The `<enc-algo>` value gateways send for it.
  pub fn enc_algo(self) -> &'static str {
    match self.cipher() {
      Cipher::Aes128Cbc => "aes-128-cbc",
      Cipher::Aes256Cbc => "aes-256-cbc",
      Cipher::Aes128Gcm(16) => "aes-128-gcm",
      Cipher::Aes128Gcm(12) => "aes128gcm12",
      Cipher::Aes128Gcm(_) => "aes128gcm8",
      Cipher::Aes256Gcm => "aes-256-gcm",
    }
  }

  /// The `<hmac-algo>` value, none with GCM.
  pub fn hmac_algo(self) -> Option<&'static str> {
    self.mac().map(|mac| match mac {
      Mac::Md5 => "md5",
      Mac::Sha1 => "sha1",
      Mac::Sha256 => "sha256",
    })
  }

  /// A short name, as the ESP vector files are named.
  pub fn name(self) -> String {
    match self.hmac_algo() {
      Some(hmac) => format!("{}-{hmac}", self.enc_algo()),
      None => format!("aes-{}-gcm-{}", self.key_len().saturating_mul(8), self.icv_len()),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn names_map_as_openconnect_maps_them() {
    assert_eq!(Suite::from_names("aes128", Some("sha1")), Some(Suite::Aes128CbcSha1));
    assert_eq!(
      Suite::from_names("aes-256-cbc", Some("sha256")),
      Some(Suite::Aes256CbcSha256)
    );
    assert_eq!(Suite::from_names("aes-128-cbc", Some("md5")), Some(Suite::Aes128CbcMd5));
    assert_eq!(Suite::from_names("aes-128-cbc", Some("sha384")), None);
    assert_eq!(Suite::from_names("aes-128-cbc", None), None);
    assert_eq!(Suite::from_names("aes128gcm16", None), Some(Suite::Aes128Gcm16));
    assert_eq!(Suite::from_names("aes128gcm12", Some("sha1")), Some(Suite::Aes128Gcm12));
    assert_eq!(Suite::from_names("aes128gcm8", Some("bogus")), Some(Suite::Aes128Gcm8));
    assert_eq!(Suite::from_names("aes-256-gcm", None), Some(Suite::Aes256Gcm16));
    assert_eq!(Suite::from_names("AES-128-CBC", Some("sha1")), None);
  }

  #[test]
  fn every_suite_round_trips_its_names() {
    for suite in Suite::ALL {
      assert_eq!(Suite::from_names(suite.enc_algo(), suite.hmac_algo()), Some(suite));
    }
    let names: Vec<String> = Suite::ALL.iter().map(|suite| suite.name()).collect();
    assert_eq!(
      names,
      [
        "aes-128-cbc-md5",
        "aes-128-cbc-sha1",
        "aes-128-cbc-sha256",
        "aes-256-cbc-md5",
        "aes-256-cbc-sha1",
        "aes-256-cbc-sha256",
        "aes-128-gcm-16",
        "aes-128-gcm-12",
        "aes-128-gcm-8",
        "aes-256-gcm-16"
      ]
    );
  }

  #[test]
  fn lengths_are_openconnects() {
    assert_eq!(Suite::Aes128CbcSha1.icv_len(), 12);
    assert_eq!(Suite::Aes128CbcMd5.icv_len(), 12);
    assert_eq!(Suite::Aes256CbcSha256.icv_len(), 16);
    assert_eq!(Suite::Aes128Gcm8.icv_len(), 8);
    assert_eq!(Suite::Aes128CbcSha1.iv_len(), 16);
    assert_eq!(Suite::Aes256Gcm16.iv_len(), 8);
    assert_eq!(Suite::Aes256Gcm16.key_len(), 32);
    assert_eq!(Suite::Aes128Gcm12.salt_len(), 4);
    assert_eq!(Suite::Aes128CbcSha1.salt_len(), 0);
  }
}
