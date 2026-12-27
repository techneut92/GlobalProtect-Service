//! A DLL that ends each program that loads it, with nothing else in it. It lies
//! under the name of every DLL of Windows beside gpservice.exe in service.ps1.
#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
  loop {}
}

/// `__fastfail(FAST_FAIL_FATAL_APP_EXIT)`, which no handler catches.
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
extern "system" fn DllMain(_module: usize, _reason: u32, _reserved: usize) -> i32 {
  unsafe { core::arch::asm!("int 0x29", in("ecx") 7, options(noreturn)) }
}
