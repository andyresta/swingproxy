//! macOS: clicking SwingPRO in the Dock (or opening it again from
//! Applications/Spotlight) brings back the window that "close" hid or that was
//! minimized. AppKit asks the application delegate
//! `applicationShouldHandleReopen:hasVisibleWindows:`, which winit's delegate
//! does not implement. winit also refuses another delegate (it panics), so the
//! method is added to winit's own delegate class instead.

use objc2::encode::{Encode, Encoding};
use objc2::ffi;
use objc2::runtime::{AnyClass, AnyObject, Bool, Imp, Sel};
use objc2::{MainThreadMarker, msg_send, sel};
use objc2_app_kit::NSApplication;
use std::ffi::CString;
use std::sync::OnceLock;

type Hook = Box<dyn Fn() + Send + Sync>;
static HOOK: OnceLock<Hook> = OnceLock::new();

unsafe extern "C-unwind" fn should_handle_reopen(
    _this: *mut AnyObject,
    _cmd: Sel,
    _app: *mut AnyObject,
    _has_visible_windows: Bool,
) -> Bool {
    if let Some(hook) = HOOK.get() {
        hook();
    }
    // We show the window ourselves; AppKit need not do anything else.
    Bool::NO
}

fn enc(e: &Encoding) -> String {
    e.to_string()
}

/// Call `hook` whenever the user reopens SwingPRO from the Dock.
/// Must run on the main thread with the event loop running (eframe's app creator).
pub fn on_reopen(hook: impl Fn() + Send + Sync + 'static) {
    let Some(mtm) = MainThreadMarker::new() else {
        tracing::warn!("reopen Dock: bukan main thread");
        return;
    };
    if HOOK.set(Box::new(hook)).is_err() {
        return;
    }
    let app = NSApplication::sharedApplication(mtm);
    let Some(delegate) = app.delegate() else {
        tracing::warn!("reopen Dock: NSApplication belum punya delegate");
        return;
    };
    let cls: *const AnyClass = unsafe { msg_send![&*delegate, class] };
    // "B@:@B" on arm64, "c@:@c" on x86_64: BOOL return, self, _cmd, NSApplication*, BOOL.
    let b = enc(&Bool::ENCODING);
    let types = CString::new(format!("{b}@:@{b}")).expect("no NUL");
    let imp: Imp = unsafe {
        std::mem::transmute::<unsafe extern "C-unwind" fn(*mut AnyObject, Sel, *mut AnyObject, Bool) -> Bool, Imp>(
            should_handle_reopen,
        )
    };
    let added = unsafe {
        ffi::class_addMethod(cls as *mut AnyClass, sel!(applicationShouldHandleReopen:hasVisibleWindows:), imp, types.as_ptr())
    };
    if !added.as_bool() {
        tracing::warn!("reopen Dock: delegate sudah punya applicationShouldHandleReopen");
    }
}
