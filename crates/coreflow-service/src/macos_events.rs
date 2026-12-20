//! Event-driven macOS host network & power state listener using `SystemConfiguration` (`SCDynamicStore`)
//! and `IOKit` (`IORegisterForSystemPower`).

#[cfg(target_os = "macos")]
use parking_lot::Mutex;
#[cfg(target_os = "macos")]
use std::sync::Arc;

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostSystemEvent {
    NetworkTopologyChanged { changed_keys: Vec<String> },
    SystemWillSleep,
    SystemDidWake,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
struct SendPtr(*mut std::ffi::c_void);

#[cfg(target_os = "macos")]
unsafe impl Send for SendPtr {}

#[cfg(target_os = "macos")]
unsafe impl Sync for SendPtr {}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct RunLoopControl {
    stop_requested: bool,
    runloop: Option<SendPtr>,
    stop_source: Option<SendPtr>,
}

/// RAII handle that race-freely stops the macOS `CFRunLoop` and reclaims IOKit/CF resources on Drop.
pub struct HostEventMonitorGuard {
    #[cfg(target_os = "macos")]
    control: Arc<Mutex<RunLoopControl>>,
    #[cfg(target_os = "macos")]
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "macos")]
impl Drop for HostEventMonitorGuard {
    fn drop(&mut self) {
        #[link(name = "CoreFoundation", kind = "framework")]
        unsafe extern "C" {
            fn CFRunLoopSourceSignal(source: *mut std::ffi::c_void);
            fn CFRunLoopStop(rl: *mut std::ffi::c_void);
            fn CFRunLoopWakeUp(rl: *mut std::ffi::c_void);
            fn CFRelease(cf: *const std::ffi::c_void);
        }

        let (rl_opt, src_opt) = {
            let mut ctrl = self.control.lock();
            ctrl.stop_requested = true;
            (ctrl.runloop.take(), ctrl.stop_source.take())
        };

        unsafe {
            if let Some(src) = src_opt {
                CFRunLoopSourceSignal(src.0);
            }
            if let Some(rl) = rl_opt {
                CFRunLoopStop(rl.0);
                CFRunLoopWakeUp(rl.0);
                CFRelease(rl.0.cast_const());
            }
            if let Some(src) = src_opt {
                CFRelease(src.0.cast_const());
            }
        }

        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Spawns a background OS RunLoop listener on macOS that delivers sub-10ms notifications whenever:
/// - IPv4/IPv6 global routes, DNS servers, or Wi-Fi/AirPort associations change (`SCDynamicStore`)
/// - The Mac enters sleep or wakes from sleep (`IORegisterForSystemPower`)
pub fn spawn_host_event_monitor() -> (
    tokio::sync::mpsc::UnboundedReceiver<HostSystemEvent>,
    HostEventMonitorGuard,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

    #[cfg(target_os = "macos")]
    {
        let control = Arc::new(Mutex::new(RunLoopControl::default()));
        let ctrl_slot = Arc::clone(&control);
        let thread = std::thread::Builder::new()
            .name("coreflow-macos-events".to_string())
            .spawn(move || {
                run_macos_cf_runloop(tx, ctrl_slot);
            })
            .ok();
        let guard = HostEventMonitorGuard { control, thread };
        (rx, guard)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = tx;
        (rx, HostEventMonitorGuard {})
    }
}

#[cfg(target_os = "macos")]
fn run_macos_cf_runloop(
    tx: tokio::sync::mpsc::UnboundedSender<HostSystemEvent>,
    control: Arc<Mutex<RunLoopControl>>,
) {
    use std::ffi::c_void;
    use std::ptr;

    use system_configuration::core_foundation::array::CFArray;
    use system_configuration::core_foundation::base::TCFType;
    use system_configuration::core_foundation::runloop::{CFRunLoop, kCFRunLoopCommonModes};
    use system_configuration::core_foundation::string::CFString;
    use system_configuration::dynamic_store::{
        SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
    };

    #[repr(C)]
    struct CFRunLoopSourceContextV0 {
        version: isize,
        info: *mut c_void,
        retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<unsafe extern "C" fn(*const c_void)>,
        copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
        equal: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> u8>,
        hash: Option<unsafe extern "C" fn(*const c_void) -> usize>,
        schedule: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void)>,
        cancel: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void)>,
        perform: Option<unsafe extern "C" fn(*mut c_void)>,
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRetain(cf: *const c_void) -> *const c_void;
        fn CFRelease(cf: *const c_void);
        fn CFRunLoopGetCurrent() -> *mut c_void;
        fn CFRunLoopStop(rl: *mut c_void);
        fn CFRunLoopSourceCreate(
            allocator: *const c_void,
            order: isize,
            context: *mut CFRunLoopSourceContextV0,
        ) -> *mut c_void;
        fn CFRunLoopSourceInvalidate(source: *mut c_void);
    }

    unsafe extern "C" fn stop_source_perform(_info: *mut c_void) {
        unsafe {
            let rl = CFRunLoopGetCurrent();
            if !rl.is_null() {
                CFRunLoopStop(rl);
            }
        }
    }

    // Fast bail before allocating OS handles if guard was already dropped
    if control.lock().stop_requested {
        return;
    }

    // 1. Register SCDynamicStore real-time network change callback
    fn sc_callback(
        _store: SCDynamicStore,
        changed_keys: CFArray<CFString>,
        tx: &mut tokio::sync::mpsc::UnboundedSender<HostSystemEvent>,
    ) {
        let keys: Vec<String> = changed_keys.iter().map(|k| k.to_string()).collect();
        let _ = tx.send(HostSystemEvent::NetworkTopologyChanged { changed_keys: keys });
    }

    let store_opt = SCDynamicStoreBuilder::new("com.coreflow.service.netwatch")
        .callback_context(SCDynamicStoreCallBackContext {
            callout: sc_callback,
            info: tx.clone(),
        })
        .build();

    let runloop = CFRunLoop::get_current();
    let raw_rl = runloop.as_concrete_TypeRef() as *mut c_void;

    // Attach sticky version-0 wake/stop source so signaling before or during `run_current` never races
    let mut stop_ctx = CFRunLoopSourceContextV0 {
        version: 0,
        info: ptr::null_mut(),
        retain: None,
        release: None,
        copy_description: None,
        equal: None,
        hash: None,
        schedule: None,
        cancel: None,
        perform: Some(stop_source_perform),
    };
    let raw_stop_src = unsafe { CFRunLoopSourceCreate(ptr::null(), 0, &mut stop_ctx) };
    if !raw_stop_src.is_null() {
        unsafe {
            let stop_src =
                system_configuration::core_foundation::runloop::CFRunLoopSource::wrap_under_get_rule(
                    raw_stop_src as _,
                );
            runloop.add_source(&stop_src, kCFRunLoopCommonModes);
        }
    }

    if let Some(store) = &store_opt {
        let keys = CFArray::from_CFTypes(&[
            CFString::from_static_string("State:/Network/Global/IPv4"),
            CFString::from_static_string("State:/Network/Global/IPv6"),
            CFString::from_static_string("State:/Network/Global/DNS"),
            CFString::from_static_string("State:/Network/Global/Proxies"),
        ]);
        let patterns = CFArray::from_CFTypes(&[CFString::from_static_string(
            "State:/Network/Interface/.*/AirPort",
        )]);
        if store.set_notification_keys(&keys, &patterns)
            && let Some(source) = store.create_run_loop_source()
        {
            unsafe {
                runloop.add_source(&source, kCFRunLoopCommonModes);
            }
            tracing::info!("Registered macOS SCDynamicStore event-driven network watcher");
        }
    }

    // 2. Register IOKit power management sleep/wake observer (`IORegisterForSystemPower`)
    #[repr(C)]
    struct PowerCallbackCtx {
        root_port: u32,
        tx: tokio::sync::mpsc::UnboundedSender<HostSystemEvent>,
    }

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IORegisterForSystemPower(
            refcon: *mut c_void,
            the_port_ref: *mut *mut c_void,
            callback: unsafe extern "C" fn(*mut c_void, u32, u32, *mut c_void),
            notifier: *mut u32,
        ) -> u32;
        fn IODeregisterForSystemPower(notifier: *mut u32) -> i32;
        fn IONotificationPortGetRunLoopSource(notify: *mut c_void) -> *mut c_void;
        fn IONotificationPortDestroy(notify: *mut c_void);
        fn IOServiceClose(connect: u32) -> i32;
        fn IOAllowPowerChange(kernel_port: u32, notification_id: isize) -> i32;
    }

    const K_IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
    const K_IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
    const K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;

    unsafe extern "C" fn power_callback(
        refcon: *mut c_void,
        _service: u32,
        message_type: u32,
        message_argument: *mut c_void,
    ) {
        if refcon.is_null() {
            return;
        }
        unsafe {
            let ctx = &*(refcon as *const PowerCallbackCtx);
            match message_type {
                K_IO_MESSAGE_CAN_SYSTEM_SLEEP => {
                    let _ = IOAllowPowerChange(ctx.root_port, message_argument as isize);
                }
                K_IO_MESSAGE_SYSTEM_WILL_SLEEP => {
                    let _ = ctx.tx.send(HostSystemEvent::SystemWillSleep);
                    let _ = IOAllowPowerChange(ctx.root_port, message_argument as isize);
                }
                K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON => {
                    let _ = ctx.tx.send(HostSystemEvent::SystemDidWake);
                }
                _ => {}
            }
        }
    }

    let power_ctx = Box::into_raw(Box::new(PowerCallbackCtx { root_port: 0, tx }));
    let mut notify_port: *mut c_void = ptr::null_mut();
    let mut notifier_obj: u32 = 0;
    let mut registered_power = false;

    let root_port = unsafe {
        let rp = IORegisterForSystemPower(
            power_ctx as *mut c_void,
            &mut notify_port,
            power_callback,
            &mut notifier_obj,
        );
        if rp != 0 && !notify_port.is_null() {
            (*power_ctx).root_port = rp;
            let rl_source_ptr = IONotificationPortGetRunLoopSource(notify_port);
            if !rl_source_ptr.is_null() {
                let source =
                    system_configuration::core_foundation::runloop::CFRunLoopSource::wrap_under_get_rule(
                        rl_source_ptr as _,
                    );
                runloop.add_source(&source, kCFRunLoopCommonModes);
                registered_power = true;
                tracing::info!("Registered macOS IOKit sleep/wake power event listener");
            }
        }
        rp
    };

    // Publish retained handles under the lock ONLY if `Drop` has not already requested stop.
    let should_run = {
        let mut ctrl = control.lock();
        if ctrl.stop_requested {
            false
        } else {
            unsafe {
                CFRetain(raw_rl.cast_const());
                ctrl.runloop = Some(SendPtr(raw_rl));
                if !raw_stop_src.is_null() {
                    CFRetain(raw_stop_src.cast_const());
                    ctrl.stop_source = Some(SendPtr(raw_stop_src));
                }
            }
            true
        }
    };

    if should_run {
        CFRunLoop::run_current();
    }

    // Clean teardown once CFRunLoopStop wakes us up (or if stop_requested before run_current)
    unsafe {
        {
            let mut ctrl = control.lock();
            if let Some(rl) = ctrl.runloop.take() {
                CFRelease(rl.0.cast_const());
            }
            if let Some(src) = ctrl.stop_source.take() {
                CFRelease(src.0.cast_const());
            }
        }
        if !raw_stop_src.is_null() {
            CFRunLoopSourceInvalidate(raw_stop_src);
            CFRelease(raw_stop_src.cast_const());
        }
        if registered_power || notifier_obj != 0 {
            let _ = IODeregisterForSystemPower(&mut notifier_obj);
        }
        if !notify_port.is_null() {
            IONotificationPortDestroy(notify_port);
        }
        if root_port != 0 {
            let _ = IOServiceClose(root_port);
        }
        drop(Box::from_raw(power_ctx));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(not(target_os = "macos"), allow(clippy::drop_non_drop))]
    fn test_host_event_monitor_rapid_spawn_and_drop_never_deadlocks() {
        for idx in 0..24 {
            let (_rx, guard) = spawn_host_event_monitor();
            if idx % 3 == 1 {
                std::thread::sleep(std::time::Duration::from_micros(250));
            } else if idx % 3 == 2 {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            drop(guard);
        }
    }
}
