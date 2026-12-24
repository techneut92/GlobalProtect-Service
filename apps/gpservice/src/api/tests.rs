//! The rules of protocol 6 over the fake sign-in and tunnel, without a
//! transport: who may do what, and what each call answers.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use futures::poll;
use gp_protocol::{FailureKind, Gateway, RejectedField, Secret, TunnelRekey};

use super::*;
use crate::attempt::TunnelEvent;
use crate::attempt::fake::{self, Rig, SAML_SENTINEL, Step, settle};
use crate::auth_flow::{ProbeSlots, probe_within};

const UID: u32 = 4242;
/// A connection of `UID`, and another one.
const APP: &str = "1";
const OTHER_APP: &str = "2";
/// The connection of `UID + 1`.
const OTHERS_APP: &str = "3";

/// On this thread alone, so that [`settle`] lets every task run, with one more
/// for the work that can block, so that [`hold_up`] stops all of it.
fn block_on<F: Future>(future: F) -> F::Output {
  tokio::runtime::Builder::new_current_thread()
    .max_blocking_threads(1)
    .enable_all()
    .build()
    .unwrap()
    .block_on(future)
}

/// Let no check of a request and no counting begin until what it returns drops.
fn hold_up() -> mpsc::Sender<()> {
  let (go_on, held) = mpsc::channel();
  tokio::task::spawn_blocking(move || held.recv());
  go_on
}

fn api(remember: bool) -> (Api, Rig) {
  let rig = fake::rig(remember);
  (Api::new(rig.machine.clone(), fake::no_settings()), rig)
}

fn me() -> Caller {
  Caller::fake(UID)
}

fn another() -> Caller {
  Caller::fake(UID + 1)
}

fn root() -> Caller {
  Caller::fake(0)
}

fn probe() -> ProbeRequest {
  ProbeRequest {
    target: fake::request().target,
  }
}

async fn connect(api: &Api, name: &str, caller: Caller) -> Result<u64> {
  api.connect_auth(&api.connection(name), caller, fake::request()).await
}

fn mfa() -> PromptAnswer {
  PromptAnswer::Mfa {
    response: Secret::new("123456"),
  }
}

fn kind(rig: &Rig) -> String {
  fake::kind(&rig.machine.current().state)
}

/// End the attempt with a failure. [`settle`] is not enough: the first failure of
/// a process compiles the patterns that clean its text.
async fn fail(rig: &Rig, kind: FailureKind) {
  rig.step(Step::Fail(kind));
  let deadline = Instant::now() + Duration::from_secs(5);
  while rig.machine.busy() {
    assert!(Instant::now() < deadline, "the attempt did not end");
    tokio::time::sleep(Duration::from_millis(1)).await;
  }
}

/// Bring the tunnel of the attempt up that runs.
async fn bring_up(rig: &Rig) {
  rig.step(Step::Succeed);
  settle().await;
  rig.tunnel(fake::up("tun0"));
  settle().await;
  assert_eq!(kind(rig), "connected");
}

fn is_in_use<T>(result: Result<T>) -> bool {
  matches!(result, Err(Error::Busy(message)) if message == IN_USE)
}

fn is_not_controller<T>(result: Result<T>) -> bool {
  matches!(result, Err(Error::NotController(_)))
}

fn is_stale<T>(result: Result<T>) -> bool {
  matches!(result, Err(Error::StalePrompt(_)))
}

#[test]
fn an_attempt_is_shown_to_its_user_and_root_only() {
  block_on(async {
    let (api, rig) = api(false);
    connect(&api, APP, me()).await.unwrap();
    rig.step(Step::Succeed);
    settle().await;
    rig.tunnel(fake::up("tun0"));
    settle().await;

    let idle = ServiceState {
      attempt: 0,
      state: VpnState::Disconnected {
        reason: DisconnectReason::Idle,
      },
    };
    for caller in [None, Some(another())] {
      assert_eq!(api.visible(caller), idle);
      assert_eq!(api.statistics(caller).await, None);
    }
    for caller in [me(), root()] {
      assert_eq!(api.visible(Some(caller)), rig.machine.current());
      assert!(api.statistics(Some(caller)).await.is_some());
    }
  });
}

#[test]
fn another_user_neither_probes_nor_signs_in_while_an_attempt_runs() {
  block_on(async {
    let (api, rig) = api(false);
    connect(&api, OTHERS_APP, another()).await.unwrap();
    assert!(is_in_use(api.probe(me(), probe()).await));
    // The attempt goes before its user: `ConnectAuth` says only that one runs.
    assert_eq!(connect(&api, APP, me()).await, Err(running()));
    {
      let clients = api.clients();
      assert!(clients.probing.is_empty());
      assert_eq!(clients.owner, Some(UID + 1));
      assert_eq!(clients.controller, Some((OTHERS_APP.to_string(), 1)));
      assert_eq!(clients.watched.as_deref(), Some(OTHERS_APP));
    }
    fail(&rig, FailureKind::Network).await;
    assert_eq!(connect(&api, APP, me()).await, Ok(2));
    let clients = api.clients();
    assert_eq!(clients.owner, Some(UID));
    assert_eq!(clients.controller, Some((APP.to_string(), 2)));
  });
}

#[test]
fn another_users_sign_in_and_probe_wait_for_a_running_probe() {
  block_on(async {
    let (api, rig) = api(false);
    let probing = api.start_probe(another()).unwrap();
    assert!(is_in_use(connect(&api, APP, me()).await));
    assert!(is_in_use(api.probe(me(), probe()).await));
    assert!(api.start_probe(another()).is_some(), "the same user's probe");
    assert_eq!((rig.machine.current().attempt, api.clients().owner), (0, None));

    drop(probing);
    assert_eq!(connect(&api, APP, me()).await, Ok(1));
  });
}

#[test]
fn a_probe_stuck_past_its_reply_keeps_other_users_out_until_its_thread_ends() {
  static SLOTS: ProbeSlots = ProbeSlots::new(1);
  block_on(async {
    let (api, _rig) = api(false);
    let probing = api.start_probe(another()).unwrap();
    let (release, stuck) = std::sync::mpsc::channel::<()>();
    let blocked = move || async move {
      let _ = stuck.recv();
      ProbeReply::Error {
        failure: crate::failure::of(FailureKind::Internal, "released", None),
      }
    };
    let reply = probe_within(&SLOTS, Duration::from_millis(100), "vpn.example.com", probing, blocked).await;
    assert!(
      matches!(&reply, ProbeReply::Error { failure } if failure.detail.contains("did not finish")),
      "{reply:?}"
    );
    assert!(is_in_use(connect(&api, APP, me()).await));

    drop(release);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !api.clients().probing.is_empty() {
      assert!(Instant::now() < deadline, "the ended probe kept other users out");
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(connect(&api, APP, me()).await, Ok(1));
  });
}

#[test]
fn only_its_user_and_root_end_an_attempt_and_the_reason_names_who() {
  block_on(async {
    let (api, rig) = api(false);
    for (attempt, name, caller, reason) in [
      (1, APP, me(), DisconnectReason::User),
      (2, OTHER_APP, me(), DisconnectReason::ExternalRequest),
      (3, OTHERS_APP, root(), DisconnectReason::ExternalRequest),
    ] {
      assert_eq!(connect(&api, APP, me()).await, Ok(attempt));
      assert!(is_not_controller(api.disconnect(OTHERS_APP, another()).await));
      assert_eq!(kind(&rig), "authenticating");
      assert_eq!(api.clients().watched.as_deref(), Some(APP));

      api.disconnect(name, caller).await.unwrap();
      settle().await;
      assert_eq!(rig.machine.current().state, VpnState::Disconnected { reason });
      assert_eq!(api.clients().watched, None);
    }
    let sent = rig.machine.history().len();
    api.disconnect(OTHERS_APP, another()).await.unwrap();
    settle().await;
    assert_eq!(rig.machine.history().len(), sent, "without an attempt nothing happens");
  });
}

#[test]
fn an_attempt_ends_when_its_controller_goes_away_and_with_no_other() {
  block_on(async {
    let (api, rig) = api(false);
    connect(&api, APP, me()).await.unwrap();
    assert!(!api.gone(OTHER_APP).await);
    assert_eq!(kind(&rig), "authenticating");
    assert!(api.gone(APP).await);
    settle().await;
    assert_eq!(
      rig.machine.current().state,
      VpnState::Disconnected {
        reason: DisconnectReason::ControllerLost
      }
    );
    assert!(!api.gone(APP).await, "it went away twice");

    connect(&api, APP, me()).await.unwrap();
    api.disconnect(APP, me()).await.unwrap();
    settle().await;
    connect(&api, OTHER_APP, me()).await.unwrap();
    assert!(!api.gone(APP).await, "the controller of the attempt before");
    assert_eq!(kind(&rig), "authenticating");
  });
}

#[test]
fn a_connection_that_went_while_its_request_was_checked_starts_no_attempt() {
  block_on(async {
    let (api, rig) = api(false);
    let app = api.connection(APP);
    let checking = hold_up();
    let mut call = pin!(api.connect_auth(&app, me(), fake::request()));
    assert!(poll!(&mut call).is_pending());
    assert!(!api.gone(APP).await);
    drop(checking);
    assert!(is_not_controller(call.await));
    assert!(is_not_controller(api.connect_auth(&app, me(), fake::request()).await));
    assert_eq!(
      (rig.machine.current().attempt, api.clients().watched.clone()),
      (0, None)
    );

    assert_eq!(connect(&api, OTHER_APP, me()).await, Ok(1));
    assert!(api.clients().connections.is_empty());
  });
}

#[cfg(windows)]
#[test]
fn no_attempt_starts_once_the_service_stops() {
  block_on(async {
    let (api, rig) = api(false);
    let app = api.connection(APP);
    let checking = hold_up();
    let mut call = pin!(api.connect_auth(&app, me(), fake::request()));
    assert!(poll!(&mut call).is_pending());
    api.close();
    drop(checking);
    assert!(is_not_controller(call.await));
    assert_eq!(rig.machine.current().attempt, 0);
  });
}

/// Another attempt can start as soon as the one before has ended, also after a
/// call has found which one it is about.
#[test]
fn a_call_that_ends_an_attempt_leaves_a_newer_one_alone() {
  block_on(async {
    let (api, rig) = api(false);
    connect(&api, APP, me()).await.unwrap();
    let (attempt, reason) = api.may_end(APP, me()).unwrap().unwrap();
    assert_eq!((attempt, &reason), (1, &DisconnectReason::User));
    fail(&rig, FailureKind::Network).await;
    assert_eq!(api.may_end(OTHERS_APP, another()), Ok(None), "nothing runs");
    assert_eq!(connect(&api, OTHERS_APP, another()).await, Ok(2));
    assert!(!rig.machine.end(attempt, reason).await);
    assert_eq!(kind(&rig), "authenticating");
  });
}

#[test]
fn a_controller_that_goes_away_ends_no_newer_attempt() {
  block_on(async {
    let (api, rig) = api(false);
    connect(&api, APP, me()).await.unwrap();
    fail(&rig, FailureKind::Network).await;
    // Past the api, so `APP` is still the last controller it knows.
    assert_eq!(rig.machine.begin(fake::input(false)), Ok(2));
    assert!(!api.gone(APP).await);
    assert_eq!(kind(&rig), "authenticating");
  });
}

#[test]
fn the_counters_of_a_new_attempt_do_not_go_to_the_user_before() {
  block_on(async {
    let (api, rig) = api(false);
    connect(&api, APP, me()).await.unwrap();
    bring_up(&rig).await;
    let counting = hold_up();
    let mut call = pin!(api.statistics(Some(me())));
    assert!(poll!(&mut call).is_pending());
    api.disconnect(APP, me()).await.unwrap();
    settle().await;
    api
      .start(&api.connection(OTHERS_APP), another(), fake::input(false))
      .unwrap();
    bring_up(&rig).await;
    drop(counting);
    assert_eq!(call.await, None);
    assert!(api.statistics(Some(another())).await.is_some());
  });
}

/// 1.6.1 counted the tunnel until its thread ended.
#[test]
fn a_tunnel_still_tearing_down_keeps_other_users_out() {
  block_on(async {
    let (api, rig) = api(false);
    connect(&api, OTHERS_APP, another()).await.unwrap();
    rig.step(Step::Succeed);
    settle().await;
    rig.tunnel(fake::up("tun0"));
    settle().await;
    rig.lingering.store(true, Ordering::SeqCst);
    api.disconnect(OTHERS_APP, another()).await.unwrap();
    settle().await;
    assert_eq!(kind(&rig), "disconnected");
    assert!(is_in_use(connect(&api, APP, me()).await));
    assert!(is_in_use(api.probe(me(), probe()).await));
    assert!(is_not_controller(api.disconnect(APP, me()).await));

    rig.lingering.store(false, Ordering::SeqCst);
    assert_eq!(connect(&api, APP, me()).await, Ok(2));
  });
}

#[test]
fn a_request_is_checked_before_an_attempt_starts() {
  block_on(async {
    let (api, rig) = api(false);
    let mut script = fake::request();
    script.tunnel.vpnc_script = Some("/tmp/script.sh".into());
    let refused = api.connect_auth(&api.connection(APP), me(), script).await;
    let Err(Error::Rejected(failure)) = refused else {
      panic!("{refused:?}");
    };
    let field = RejectedField::VpncScript;
    assert_eq!(failure.kind, FailureKind::RequestRejected { field });

    let mut nul = fake::request();
    nul.target.profile.user_agent = Some("x\0".into());
    let probed = api
      .probe(
        me(),
        ProbeRequest {
          target: nul.target.clone(),
        },
      )
      .await;
    assert!(matches!(probed, Err(Error::InvalidRequest(_))), "{probed:?}");
    let signed_in = api.connect_auth(&api.connection(APP), me(), nul).await;
    assert!(matches!(signed_in, Err(Error::InvalidRequest(_))), "{signed_in:?}");
    assert_eq!(rig.machine.current().attempt, 0);
    assert!(api.clients().probing.is_empty());
  });
}

#[test]
fn a_text_that_is_no_request_is_refused_without_repeating_it() {
  let mut unknown = serde_json::to_value(fake::request()).unwrap();
  unknown["tunnel"]["rekey"] = "canary".into();
  for text in ["{".to_string(), "\"canary\"".to_string(), unknown.to_string()] {
    let refused = parse::<ConnectAuthRequest>(&text, "ConnectAuthRequest");
    let Err(Error::InvalidRequest(said)) = refused else {
      panic!("{refused:?}");
    };
    assert!(said.starts_with("invalid ConnectAuthRequest: "), "{said}");
    assert!(!said.contains("canary"), "{said}");
  }
  unknown["tunnel"]["rekey"] = "lifetime".into();
  let request: ConnectAuthRequest = parse(&unknown.to_string(), "ConnectAuthRequest").unwrap();
  assert_eq!(request.tunnel.rekey, Some(TunnelRekey::Lifetime));
}

#[test]
fn an_attempt_is_the_only_one_until_it_ends() {
  block_on(async {
    let (api, rig) = api(false);
    assert_eq!(connect(&api, APP, me()).await, Ok(1));
    for caller in [me(), root()] {
      assert_eq!(connect(&api, OTHER_APP, caller).await, Err(running()));
    }
    fail(&rig, FailureKind::PortalRejected).await;
    assert_eq!(connect(&api, APP, me()).await, Ok(2));
  });
}

#[test]
fn answers_come_from_the_controller_and_name_the_current_prompt() {
  block_on(async {
    let (api, rig) = api(false);
    connect(&api, APP, me()).await.unwrap();
    rig.step(Step::Mfa("code".into()));
    settle().await;
    let id = rig.prompt_id().unwrap();

    assert!(is_not_controller(api.answer(OTHER_APP, me(), id, mfa())));
    assert!(is_not_controller(api.answer(OTHERS_APP, root(), id, mfa())));
    assert!(is_stale(api.answer(APP, me(), id + 1, mfa())));
    let unfit = api.answer(APP, me(), id, PromptAnswer::GatewayAuto);
    assert!(matches!(unfit, Err(Error::InvalidRequest(_))), "{unfit:?}");
    api.answer(APP, me(), id, mfa()).unwrap();
    assert!(is_stale(api.answer(APP, me(), id, mfa())));
    settle().await;
    assert_eq!(rig.log.lock().unwrap().answers, ["mfa:123456"]);
    assert_eq!(kind(&rig), "authenticating");
  });
}

/// Each answer fits its prompt but for that character.
#[test]
fn an_answer_with_a_control_character_leaves_the_prompt_as_it_is() {
  let bad = "gw1.example.com\n";
  let offered = vec![Gateway {
    name: "GW 1".into(),
    address: bad.into(),
  }];
  let sign_in = |username: &str| PromptAnswer::Credential {
    credential: AuthCredential::Password {
      username: username.into(),
      password: Secret::new("x"),
    },
  };
  block_on(async {
    for (step, field, answer, plain) in [
      (Step::AuthRequired, "username", sign_in("alice\n"), sign_in("alice")),
      (
        Step::Choose(bad.into(), offered),
        "gateway",
        PromptAnswer::Gateway { address: bad.into() },
        PromptAnswer::GatewayAuto,
      ),
    ] {
      let (api, rig) = api(false);
      connect(&api, APP, me()).await.unwrap();
      rig.step(step);
      settle().await;
      let id = rig.prompt_id().unwrap();
      let refused = api.answer(APP, me(), id, answer);
      let Err(Error::InvalidRequest(said)) = refused else {
        panic!("{refused:?}");
      };
      assert!(said.contains(field) && said.contains("control character"), "{said}");
      assert_eq!(rig.prompt_id(), Some(id));
      api.answer(APP, me(), id, plain).unwrap();
    }
  });
}

#[test]
fn a_session_is_extended_for_the_controller_when_the_portal_allows_it() {
  let up_with = |can_extend| {
    let TunnelEvent::Up(mut up) = fake::up("tun0") else {
      unreachable!()
    };
    up.session.as_mut().unwrap().can_extend = can_extend;
    TunnelEvent::Up(up)
  };
  block_on(async {
    let (api, rig) = api(false);
    assert!(is_not_controller(api.extend_session(APP)));
    connect(&api, APP, me()).await.unwrap();
    let refused = api.extend_session(APP);
    assert!(matches!(refused, Err(Error::NotConnected(_))), "{refused:?}");
    rig.step(Step::Succeed);
    settle().await;
    rig.tunnel(up_with(false));
    settle().await;
    let refused = api.extend_session(APP);
    assert!(matches!(refused, Err(Error::NotAllowed(_))), "{refused:?}");
    rig.tunnel(up_with(true));
    settle().await;
    assert!(is_not_controller(api.extend_session(OTHER_APP)));
    api.extend_session(APP).unwrap();
    settle().await;
    assert_eq!(rig.log.lock().unwrap().extensions, 1);
  });
}

#[test]
fn the_issued_sign_in_goes_to_the_controller_once() {
  block_on(async {
    let (api, rig) = api(true);
    let attempt = connect(&api, APP, me()).await.unwrap();
    rig.step(Step::Succeed);
    settle().await;
    rig.tunnel(fake::up("tun0"));
    settle().await;
    assert!(is_not_controller(api.take_issued_sign_in(OTHER_APP, attempt)));
    assert!(is_not_controller(api.take_issued_sign_in(APP, attempt + 1)));
    let sign_in = api.take_issued_sign_in(APP, attempt).unwrap().unwrap();
    assert_eq!(sign_in.user_auth_cookie.expose(), fake::SECRET_SENTINELS[0]);
    assert_eq!(api.take_issued_sign_in(APP, attempt), Ok(None));
  });
}

#[test]
fn prompt_details_go_to_the_controller_while_the_prompt_is_current() {
  block_on(async {
    let (api, rig) = api(false);
    connect(&api, APP, me()).await.unwrap();
    rig.step(Step::AuthRequired);
    settle().await;
    let id = rig.prompt_id().unwrap();
    let state = serde_json::to_string(&api.visible(Some(me()))).unwrap();
    assert!(!state.contains(SAML_SENTINEL), "{state}");
    let prompt = api.prompt_details(APP, id).unwrap();
    assert!(matches!(prompt, AuthPrompt::Saml { saml_request, .. } if saml_request == SAML_SENTINEL));
    assert!(is_not_controller(api.prompt_details(OTHER_APP, id)));
    assert!(is_stale(api.prompt_details(APP, id + 1)));
  });
}
