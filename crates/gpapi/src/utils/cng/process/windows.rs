//! A process of Windows that inherits two handles and no other.

use std::{
  env, io,
  io::{PipeReader, PipeWriter},
  iter::once,
  mem,
  os::windows::{
    ffi::OsStrExt as _,
    io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
  },
  path::Path,
  ptr::{null, null_mut},
  sync::OnceLock,
  time::Instant,
};

use windows_sys::Win32::{
  Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0},
  System::{
    JobObjects::{
      CreateJobObjectW, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
      JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    },
    Threading::{
      CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
      InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
      PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
      UpdateProcThreadAttribute, WaitForSingleObject,
    },
  },
};

pub(super) struct Running(OwnedHandle);

impl Running {
  /// `input` and `output` are its standard ones. It has no console and no window,
  /// and runs in the folder of the program.
  #[expect(unsafe_code, reason = "starts a process that inherits only what it is told to")]
  pub(super) fn start(word: &str, input: PipeReader, output: PipeWriter) -> io::Result<Self> {
    let program = env::current_exe()?;
    let folder = program.parent().ok_or(io::ErrorKind::NotFound)?;
    let mut line = vec![u16::from(b'"')];
    line.extend(program.as_os_str().encode_wide());
    line.extend(format!("\" {word}\0").encode_utf16());
    let (program, folder) = (wide(&program), wide(folder));

    let ends: [HANDLE; 2] = [input.as_raw_handle(), output.as_raw_handle()];
    let jobs: [HANDLE; 1] = [job()?];
    for end in ends {
      // SAFETY: the pipe is open. A program that is started elsewhere at the same
      // moment can get this end too. The service starts only those of Windows.
      succeeded(unsafe { SetHandleInformation(end, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
    }
    let mut attributes = Attributes::new(2)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &ends)?;
    // It is in the job before it runs at all.
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    let start = STARTUPINFOEXW {
      StartupInfo: STARTUPINFOW {
        cb: size_of::<STARTUPINFOEXW>() as u32,
        dwFlags: STARTF_USESTDHANDLES,
        hStdInput: ends[0],
        hStdOutput: ends[1],
        ..STARTUPINFOW::default()
      },
      lpAttributeList: attributes.0.as_mut_ptr().cast(),
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: texts with a zero at their end, of which the line may be written to,
    // and structures that live through the call with the handles that they name.
    succeeded(unsafe {
      CreateProcessW(
        program.as_ptr(),
        line.as_mut_ptr(),
        null(),
        null(),
        1,
        DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT,
        null(),
        folder.as_ptr(),
        (&raw const start).cast(),
        &raw mut process,
      )
    })?;
    // SAFETY: two new handles, each with one owner from here on.
    let [process, _thread] =
      [process.hProcess, process.hThread].map(|handle| unsafe { OwnedHandle::from_raw_handle(handle) });
    Ok(Self(process))
  }

  #[expect(unsafe_code, reason = "waits for a process")]
  pub(super) fn ends_by(&self, end: Instant) -> bool {
    let left = end.saturating_duration_since(Instant::now()).as_millis();
    // SAFETY: the handle is open.
    unsafe { WaitForSingleObject(self.0.as_raw_handle(), left as u32) == WAIT_OBJECT_0 }
  }

  #[expect(unsafe_code, reason = "ends a process")]
  pub(super) fn kill(&self) {
    // SAFETY: the handle is open. It fails when the process has ended already.
    unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
  }
}

fn succeeded(result: i32) -> io::Result<()> {
  if result == 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(())
}

fn wide(path: &Path) -> Vec<u16> {
  path.as_os_str().encode_wide().chain(once(0)).collect()
}

/// Windows ends what is in it when this process ends, also after a crash, as that
/// closes the only handle to it. A crash in it shows no window and leaves no copy
/// of its memory.
#[expect(unsafe_code, reason = "makes a job object")]
fn job() -> io::Result<HANDLE> {
  static JOB: OnceLock<OwnedHandle> = OnceLock::new();
  if let Some(job) = JOB.get() {
    return Ok(job.as_raw_handle());
  }
  let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
  limits.BasicLimitInformation.LimitFlags =
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
  // SAFETY: a job without a name, whose handle nobody inherits and which has one
  // owner, and a structure of the size that it says.
  let job = unsafe {
    let job = CreateJobObjectW(null(), null());
    if job.is_null() {
      return Err(io::Error::last_os_error());
    }
    let job = OwnedHandle::from_raw_handle(job);
    succeeded(SetInformationJobObject(
      job.as_raw_handle(),
      JobObjectExtendedLimitInformation,
      (&raw const limits).cast(),
      size_of_val(&limits) as u32,
    ))?;
    job
  };
  Ok(JOB.get_or_init(|| job).as_raw_handle())
}

/// What a process gets at its start besides the usual. It keeps the addresses of
/// what it is told, so that has to outlive it.
struct Attributes<'a>(Vec<usize>, std::marker::PhantomData<&'a [HANDLE]>);

impl<'a> Attributes<'a> {
  #[expect(unsafe_code, reason = "makes a list of attributes")]
  fn new(count: u32) -> io::Result<Self> {
    let mut size = 0;
    // SAFETY: without a list it only says how large one is, and fails.
    unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &raw mut size) };
    let mut list = vec![0; size.div_ceil(mem::size_of::<usize>())];
    // SAFETY: the list has the size that it says, and room for whole words.
    succeeded(unsafe { InitializeProcThreadAttributeList(list.as_mut_ptr().cast(), count, 0, &raw mut size) })?;
    Ok(Self(list, std::marker::PhantomData))
  }

  #[expect(unsafe_code, reason = "adds to a list of attributes")]
  fn set(&mut self, attribute: u32, handles: &'a [HANDLE]) -> io::Result<()> {
    // SAFETY: a list that was made, and handles that outlive it.
    succeeded(unsafe {
      UpdateProcThreadAttribute(
        self.0.as_mut_ptr().cast(),
        0,
        attribute as usize,
        handles.as_ptr().cast(),
        size_of_val(handles),
        null_mut(),
        null(),
      )
    })
  }
}

impl Drop for Attributes<'_> {
  #[expect(unsafe_code, reason = "frees a list of attributes")]
  fn drop(&mut self) {
    // SAFETY: a list that was made, and that nobody uses after this.
    unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
  }
}
