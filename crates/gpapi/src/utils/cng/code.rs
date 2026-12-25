//! The calls of Windows for keys, and the codes that they and the smart cards give.

use std::fmt;

/// The calls for a key, each as far as a connection comes with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Call {
  /// Any of those that open the key.
  Open,
  Provider,
  OpenKey,
  ExportKey,
  PinCache,
  GivePin,
  Sign,
}

impl Call {
  pub fn failed(self, code: Code) -> Failure {
    Failure { call: self, code }
  }
}

impl fmt::Display for Call {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Open => "the opening of the key",
      Self::Provider => "NCryptOpenStorageProvider",
      Self::OpenKey => "NCryptOpenKey",
      Self::ExportKey => "NCryptExportKey",
      Self::PinCache => "NCryptGetProperty",
      Self::GivePin => "NCryptSetProperty",
      Self::Sign => "NCryptSignHash",
    })
  }
}

/// A call that failed, with what it gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
  pub call: Call,
  pub code: Code,
}

impl Failure {
  /// The card with the key is not in, also when another one is.
  pub(super) fn is_without_card(self) -> bool {
    // The only window that the opening of a key can need asks for its card.
    let no_card_has_it = matches!(self.code, Code::BAD_KEYSET | Code::SILENT_CONTEXT);
    self.code.is_removed() || self.call == Call::OpenKey && no_card_has_it
  }
}

impl From<Failure> for Code {
  fn from(failure: Failure) -> Self {
    failure.code
  }
}

/// It never has the PIN in it.
impl fmt::Display for Failure {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let Self { call, code } = *self;
    if let Some(what) = code.own() {
      return write!(f, "{what}, at {call}");
    }
    let why = match code {
      Code::SILENT_CONTEXT if call == Call::OpenKey => ": Windows wants to ask for the card in a window of its own",
      Code::SILENT_CONTEXT => ": Windows wants to ask for the PIN in a window of its own",
      Code::NO_SERVICE => ": the smart card service of Windows does not run, as when there is no reader",
      Code::BAD_KEYSET => ": the key of the chosen certificate is not on the card that is in",
      _ => "",
    };
    write!(f, "{call} returned {code}{why}")
  }
}

/// What a call gave when it failed: an `HRESULT`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Code(pub i32);

macro_rules! codes {
  ($($own:ident = $value:literal $name:literal),* $(,)?) => {
    impl Code {
      $(pub const $own: Self = Self(u32::cast_signed($value));)*

      /// The name in the headers of Windows, of the codes that are known here.
      fn name(self) -> Option<&'static str> {
        match self {
          $(Self::$own => Some($name),)*
          _ => None,
        }
      }
    }
  };
}

codes! {
  WRONG_CHV = 0x8010_006B "SCARD_W_WRONG_CHV",
  INVALID_CHV = 0x8010_002A "SCARD_E_INVALID_CHV",
  CHV_BLOCKED = 0x8010_006C "SCARD_W_CHV_BLOCKED",
  REMOVED_CARD = 0x8010_0069 "SCARD_W_REMOVED_CARD",
  UNPOWERED_CARD = 0x8010_0067 "SCARD_W_UNPOWERED_CARD",
  NO_SMARTCARD = 0x8010_000C "SCARD_E_NO_SMARTCARD",
  NO_READERS = 0x8010_002E "SCARD_E_NO_READERS_AVAILABLE",
  READER_UNAVAILABLE = 0x8010_0017 "SCARD_E_READER_UNAVAILABLE",
  UNKNOWN_READER = 0x8010_0009 "SCARD_E_UNKNOWN_READER",
  RESET_CARD = 0x8010_0068 "SCARD_W_RESET_CARD",
  NOT_AUTHENTICATED = 0x8010_006F "SCARD_W_CARD_NOT_AUTHENTICATED",
  PIN_CACHE_EXPIRED = 0x8010_0032 "SCARD_E_PIN_CACHE_EXPIRED",
  NO_PIN_CACHE = 0x8010_0033 "SCARD_E_NO_PIN_CACHE",
  CANCELLED_BY_USER = 0x8010_006E "SCARD_W_CANCELLED_BY_USER",
  NO_SERVICE = 0x8010_001D "SCARD_E_NO_SERVICE",
  UNSUPPORTED_FEATURE = 0x8010_0022 "SCARD_E_UNSUPPORTED_FEATURE",
  SECURITY_VIOLATION = 0x8010_006A "SCARD_W_SECURITY_VIOLATION",
  SERVICE_STOPPED = 0x8010_001E "SCARD_E_SERVICE_STOPPED",
  SHARING_VIOLATION = 0x8010_000B "SCARD_E_SHARING_VIOLATION",
  NO_ACCESS = 0x8010_0027 "SCARD_E_NO_ACCESS",
  UNKNOWN_CARD = 0x8010_000D "SCARD_E_UNKNOWN_CARD",
  NO_KEY_CONTAINER = 0x8010_0030 "SCARD_E_NO_KEY_CONTAINER",
  COMM_ERROR = 0x8010_0013 "SCARD_F_COMM_ERROR",
  COMM_DATA_LOST = 0x8010_002F "SCARD_E_COMM_DATA_LOST",
  UNKNOWN_ERROR = 0x8010_0014 "SCARD_F_UNKNOWN_ERROR",
  SILENT_CONTEXT = 0x8009_0022 "NTE_SILENT_CONTEXT",
  NOT_SUPPORTED = 0x8009_0029 "NTE_NOT_SUPPORTED",
  BAD_PUBLIC_KEY = 0x8009_0015 "NTE_BAD_PUBLIC_KEY",
  BAD_KEYSET = 0x8009_0016 "NTE_BAD_KEYSET",
  NO_KEY = 0x8009_000D "NTE_NO_KEY",
  NOT_FOUND = 0x8009_0011 "NTE_NOT_FOUND",
  PERM = 0x8009_0010 "NTE_PERM",
  FAIL = 0x8009_0020 "NTE_FAIL",
  INVALID_PARAMETER = 0x8009_0027 "NTE_INVALID_PARAMETER",
  BAD_FLAGS = 0x8009_0009 "NTE_BAD_FLAGS",
  BAD_ALGID = 0x8009_0008 "NTE_BAD_ALGID",
  INVALID_HANDLE = 0x8009_0026 "NTE_INVALID_HANDLE",
  INTERNAL_ERROR = 0x8009_002D "NTE_INTERNAL_ERROR",
  // Not of Windows, which gives no code that begins with an A.
  PROCESS_NOT_STARTED = 0xA000_0001 "its process did not start",
  PROCESS_ENDED = 0xA000_0002 "its process ended",
  PROCESS_NO_ANSWER = 0xA000_0003 "its process did not answer in time",
  PROCESS_BAD_ANSWER = 0xA000_0004 "its process gave an answer that does not fit",
  ANOTHER_KEY = 0xA000_0005 "the card has another key by that name than the one of the certificate",
  UNREADABLE = 0xA000_0006 "the driver gave an answer that does not fit",
  ONLY_IN_A_WINDOW = 0xA000_0007 "Windows asks for the PIN of this card in a window of its own only",
}

impl Code {
  /// The card is gone, alone or with its reader, so nothing came to it. Without
  /// any reader Windows ends its smart card service.
  pub fn is_removed(self) -> bool {
    self.is_without_service()
      || matches!(
        self,
        Self::REMOVED_CARD
          | Self::UNPOWERED_CARD
          | Self::NO_SMARTCARD
          | Self::NO_READERS
          | Self::READER_UNAVAILABLE
          | Self::UNKNOWN_READER
      )
  }

  /// The smart card service of Windows does not run.
  pub(super) fn is_without_service(self) -> bool {
    matches!(self, Self::NO_SERVICE | Self::SERVICE_STOPPED)
  }

  /// The key is not one to sign with in that way, which says nothing of the PIN. A
  /// provider can know the padding by its flag or by its hash.
  pub(super) fn is_unsupported(self) -> bool {
    self.is_unsupported_by_card() || matches!(self, Self::BAD_FLAGS | Self::BAD_ALGID)
  }

  /// The same in the codes of a card's driver, which has the PIN by then. The others
  /// are for the flags and the key, so Windows can give them before it asks a card.
  pub(super) fn is_unsupported_by_card(self) -> bool {
    matches!(self, Self::UNSUPPORTED_FEATURE | Self::NOT_SUPPORTED)
  }

  /// What went wrong, when no call of Windows gave a code for it.
  pub(super) fn own(self) -> Option<&'static str> {
    (self.0.cast_unsigned() >> 28 == 0xA).then(|| self.name()).flatten()
  }
}

impl fmt::Display for Code {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match (self.own(), self.name()) {
      (Some(what), _) => f.write_str(what),
      (None, Some(name)) => write!(f, "0x{:08X} ({name})", self.0),
      (None, None) => write!(f, "0x{:08X}", self.0),
    }
  }
}

impl fmt::Debug for Code {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(self, f)
  }
}

#[cfg(all(test, windows))]
mod tests {
  use windows_sys::Win32::Foundation as w;

  use super::*;

  #[test]
  fn the_codes_are_those_of_windows() {
    for (own, theirs) in [
      (Code::WRONG_CHV, w::SCARD_W_WRONG_CHV),
      (Code::INVALID_CHV, w::SCARD_E_INVALID_CHV),
      (Code::CHV_BLOCKED, w::SCARD_W_CHV_BLOCKED),
      (Code::REMOVED_CARD, w::SCARD_W_REMOVED_CARD),
      (Code::UNPOWERED_CARD, w::SCARD_W_UNPOWERED_CARD),
      (Code::NO_SMARTCARD, w::SCARD_E_NO_SMARTCARD),
      (Code::NO_READERS, w::SCARD_E_NO_READERS_AVAILABLE),
      (Code::READER_UNAVAILABLE, w::SCARD_E_READER_UNAVAILABLE),
      (Code::UNKNOWN_READER, w::SCARD_E_UNKNOWN_READER),
      (Code::RESET_CARD, w::SCARD_W_RESET_CARD),
      (Code::NOT_AUTHENTICATED, w::SCARD_W_CARD_NOT_AUTHENTICATED),
      (Code::PIN_CACHE_EXPIRED, w::SCARD_E_PIN_CACHE_EXPIRED),
      (Code::NO_PIN_CACHE, w::SCARD_E_NO_PIN_CACHE),
      (Code::CANCELLED_BY_USER, w::SCARD_W_CANCELLED_BY_USER),
      (Code::NO_SERVICE, w::SCARD_E_NO_SERVICE),
      (Code::UNSUPPORTED_FEATURE, w::SCARD_E_UNSUPPORTED_FEATURE),
      (Code::SECURITY_VIOLATION, w::SCARD_W_SECURITY_VIOLATION),
      (Code::SERVICE_STOPPED, w::SCARD_E_SERVICE_STOPPED),
      (Code::SHARING_VIOLATION, w::SCARD_E_SHARING_VIOLATION),
      (Code::NO_ACCESS, w::SCARD_E_NO_ACCESS),
      (Code::UNKNOWN_CARD, w::SCARD_E_UNKNOWN_CARD),
      (Code::NO_KEY_CONTAINER, w::SCARD_E_NO_KEY_CONTAINER),
      (Code::COMM_ERROR, w::SCARD_F_COMM_ERROR),
      (Code::COMM_DATA_LOST, w::SCARD_E_COMM_DATA_LOST),
      (Code::UNKNOWN_ERROR, w::SCARD_F_UNKNOWN_ERROR),
      (Code::SILENT_CONTEXT, w::NTE_SILENT_CONTEXT),
      (Code::NOT_SUPPORTED, w::NTE_NOT_SUPPORTED),
      (Code::BAD_PUBLIC_KEY, w::NTE_BAD_PUBLIC_KEY),
      (Code::BAD_KEYSET, w::NTE_BAD_KEYSET),
      (Code::NO_KEY, w::NTE_NO_KEY),
      (Code::NOT_FOUND, w::NTE_NOT_FOUND),
      (Code::PERM, w::NTE_PERM),
      (Code::FAIL, w::NTE_FAIL),
      (Code::INVALID_PARAMETER, w::NTE_INVALID_PARAMETER),
      (Code::BAD_FLAGS, w::NTE_BAD_FLAGS),
      (Code::BAD_ALGID, w::NTE_BAD_ALGID),
      (Code::INVALID_HANDLE, w::NTE_INVALID_HANDLE),
      (Code::INTERNAL_ERROR, w::NTE_INTERNAL_ERROR),
    ] {
      assert_eq!(own.0, theirs, "{own}");
    }
    assert_eq!(Code::WRONG_CHV.to_string(), "0x8010006B (SCARD_W_WRONG_CHV)");
    assert_eq!(Code(5).to_string(), "0x00000005");
  }
}
