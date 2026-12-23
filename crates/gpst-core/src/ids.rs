macro_rules! id {
  ($(#[$doc:meta])* $name:ident) => {
    $(#[$doc])*
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct $name(pub u32);

    impl $name {
      /// The identifier after this one.
      pub fn next(self) -> $name {
        $name(self.0.wrapping_add(1))
      }
    }
  };
}

id!(
  /// A TCP and TLS connection the driver holds for the core.
  ConnId
);
id!(
  /// One UDP socket: each new socket gets the next generation, so that a
  /// late event of a closed socket is recognised.
  UdpGen
);
id!(
  /// A lookup, a script or a HIP wrapper run.
  TaskId
);

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn identifiers_follow_each_other_and_wrap() {
    assert_eq!(ConnId(1).next(), ConnId(2));
    assert_eq!(TaskId(u32::MAX).next(), TaskId(0));
  }
}
