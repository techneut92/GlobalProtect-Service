//! The actions on their way to the driver, the identifiers they take, and an
//! account of what they opened, against which [`Core::check_invariants`]
//! holds the core's state.
//!
//! [`Core::check_invariants`]: super::Core::check_invariants

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{Violation, io::Action};
use crate::{ConnId, Line, TaskId};

/// What a task does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Work {
  Lookup,
  Script,
  Hip,
}

#[derive(Default)]
pub(super) struct Out {
  queue: VecDeque<Action>,
  last_conn: ConnId,
  last_task: TaskId,
  /// The attempt has its reason to end, so no later line is its cause
  /// (design §6.6).
  pub quitting: bool,
  conns: BTreeSet<ConnId>,
  tasks: BTreeMap<TaskId, Work>,
  ended: bool,
  violation: Option<Violation>,
}

impl Out {
  pub fn conn(&mut self) -> ConnId {
    self.last_conn = self.last_conn.next();
    self.last_conn
  }

  pub fn task(&mut self) -> TaskId {
    self.last_task = self.last_task.next();
    self.last_task
  }

  pub fn pop(&mut self) -> Option<Action> {
    self.queue.pop_front()
  }

  pub fn push(&mut self, action: Action) {
    self.account(&action);
    self.queue.push_back(action);
  }

  pub fn line(&mut self, mut line: Line) {
    line.cause &= !self.quitting;
    self.push(Action::Log(line));
  }

  pub fn lines(&mut self, lines: Vec<Line>) {
    for line in lines {
      self.line(line);
    }
  }

  /// The driver told of the end of a task; false when no such work runs, as
  /// for a late result that nobody waits for.
  pub fn finished(&mut self, task: TaskId, work: Work) -> bool {
    let runs = self.tasks.get(&task) == Some(&work);
    if runs {
      self.tasks.remove(&task);
    }
    runs
  }

  fn account(&mut self, action: &Action) {
    let sound = !self.ended
      && match action {
        Action::Connect { conn, .. } => self.conns.insert(*conn),
        Action::SendTls { conn, .. } => self.conns.contains(conn),
        Action::Close { conn } => self.conns.remove(conn),
        Action::Resolve { task, .. } => self.begin(*task, Work::Lookup),
        Action::RunScript { task, .. } => self.begin(*task, Work::Script),
        Action::RunHip { task, .. } => self.begin(*task, Work::Hip),
        Action::Abandon { task } => self.tasks.remove(task).is_some_and(|work| work != Work::Script),
        Action::End(_) => {
          self.ended = true;
          self.conns.is_empty() && self.tasks.is_empty()
        }
        Action::CreateTun | Action::WriteTun(_) | Action::Log(_) | Action::Event(_) => true,
      };
    if !sound && self.violation.is_none() {
      self.violation = Some(Violation(format!(
        "{action:?} with the connections {:?} and the tasks {:?}, ended: {}",
        self.conns, self.tasks, self.ended
      )));
    }
  }

  /// One script and one HIP wrapper at a time.
  fn begin(&mut self, task: TaskId, work: Work) -> bool {
    let alone = work == Work::Lookup || !self.tasks.values().any(|running| *running == work);
    self.tasks.insert(task, work).is_none() && alone
  }

  /// The first action that broke a rule, or a difference between what is
  /// open and what the core holds: `conns`, each with a role, and `tasks`.
  pub fn check(&self, conns: &[ConnId], tasks: &[TaskId]) -> Result<(), Violation> {
    if let Some(violation) = &self.violation {
      return Err(violation.clone());
    }
    if !self.conns.iter().eq(BTreeSet::from_iter(conns.iter().copied()).iter()) {
      return Err(Violation(format!(
        "the connections {:?} are open, {conns:?} have a role",
        self.conns
      )));
    }
    if !self.tasks.keys().eq(BTreeSet::from_iter(tasks.iter().copied()).iter()) {
      return Err(Violation(format!(
        "the tasks {:?} run, {tasks:?} are awaited",
        self.tasks
      )));
    }
    Ok(())
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
  use super::*;
  use crate::{
    Packet, VerifyPolicy,
    core::io::{End, ScriptReason},
  };

  fn connect(conn: ConnId) -> Action {
    Action::Connect {
      conn,
      addr: "192.0.2.10:443".parse().unwrap(),
      server_name: "gw.example.com".into(),
      port: 443,
      verify: VerifyPolicy::default(),
    }
  }

  fn script(task: TaskId) -> Action {
    Action::RunScript {
      task,
      reason: ScriptReason::Connect,
      env: Vec::new(),
    }
  }

  fn send(conn: ConnId) -> Action {
    Action::SendTls {
      conn,
      data: Packet::new(b"x"),
    }
  }

  #[test]
  fn each_rule_has_an_action_that_breaks_it() {
    let end = || Action::End(End::default());
    let (one, two) = (ConnId(1), TaskId(2));
    let broken: [(&str, Vec<Action>); 9] = [
      ("two connections of one id", vec![connect(one), connect(one)]),
      ("a write to a connection never opened", vec![send(one)]),
      (
        "a write after the close",
        vec![connect(one), Action::Close { conn: one }, send(one)],
      ),
      (
        "a second close",
        vec![connect(one), Action::Close { conn: one }, Action::Close { conn: one }],
      ),
      ("two scripts at once", vec![script(two), script(two.next())]),
      ("a script killed", vec![script(two), Action::Abandon { task: two }]),
      ("an end with a connection open", vec![connect(one), end()]),
      ("an end with a script running", vec![script(two), end()]),
      ("an action after the end", vec![end(), Action::CreateTun]),
    ];
    for (what, actions) in broken {
      let mut out = Out::default();
      let last = actions.len().saturating_sub(1);
      for (index, action) in actions.into_iter().enumerate() {
        out.push(action);
        assert_eq!(out.violation.is_some(), index == last, "{what}, action {index}");
      }
    }
  }

  #[test]
  fn what_is_open_must_be_what_the_core_holds() {
    let mut out = Out::default();
    out.push(connect(ConnId(1)));
    out.push(script(TaskId(1)));
    assert_eq!(out.check(&[ConnId(1)], &[TaskId(1)]), Ok(()));
    assert!(out.check(&[], &[TaskId(1)]).is_err(), "a connection without a role");
    assert!(out.check(&[ConnId(1)], &[]).is_err(), "a script nobody waits for");
    assert!(out.check(&[ConnId(2)], &[TaskId(1)]).is_err());
    out.push(Action::Close { conn: ConnId(1) });
    assert!(!out.finished(TaskId(1), Work::Hip), "another task's result");
    assert!(out.finished(TaskId(1), Work::Script));
    assert!(!out.finished(TaskId(1), Work::Script), "a late result");
    out.push(Action::End(End::default()));
    assert_eq!(out.check(&[], &[]), Ok(()));
  }

  #[test]
  fn no_line_is_the_cause_once_the_attempt_quits() {
    let mut out = Out::default();
    out.line(Line::error("Reconnect failed"));
    out.quitting = true;
    out.line(Line::error("Logout failed."));
    let causes: Vec<bool> = std::iter::from_fn(|| out.pop())
      .map(|action| match action {
        Action::Log(line) => line.cause,
        other => panic!("{other:?}"),
      })
      .collect();
    assert_eq!(causes, [true, false]);
  }
}
