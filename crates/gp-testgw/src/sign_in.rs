//! The sign-in of a gateway, for a client that does it itself.

use crate::{
  records::RequestKind,
  scenario::{Answer, Conns, Fault, Setup},
};

const PRELOGIN: &str = "<prelogin-response><status>Success</status><region>NL</region></prelogin-response>";

impl Setup {
  /// Signs in anyone who asks with a user name and a password. The first
  /// request that is not the tunnel's gets the answer to a prelogin, and
  /// every later one the session of a gateway login.
  pub fn sign_in(self) -> Setup {
    let answer = |times, body: &str| Fault::Answer {
      request: RequestKind::Other,
      connections: Conns::All,
      opening_only: false,
      times,
      answer: Answer::Body(body.into()),
    };
    self
      .fault(answer(Some(1), PRELOGIN))
      .fault(answer(None, &login_answer()))
  }
}

/// The arguments of the answer that a client reads, by their index.
fn login_answer() -> String {
  let mut arguments = [""; 19];
  for (index, value) in [
    (1, "0123456789abcdef0123456789abcdef"),
    (3, "gp-testgw"),
    (4, "jdoe"),
    (12, "tunnel"),
  ] {
    arguments[index] = value;
  }
  let arguments = arguments.map(|value| format!("<argument>{value}</argument>")).concat();
  format!("<jnlp><application-desc>{arguments}</application-desc></jnlp>")
}
