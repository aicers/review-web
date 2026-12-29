//! Captures events in isolated single-test processes so a global subscriber
//! can cover every thread without changing another test's logging state.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Once};

use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context as LayerContext, SubscriberExt};
use tracing_subscriber::{Layer, Registry};

use crate::auth::MtlsIdentity;

const CHILD: &str = "REVIEW_WEB_CAPTURED_EVENTS_TEST";
/// The key a captured event's level is kept under, which no field name can be.
const LEVEL: &str = "<level>";
static INSTALL_SUBSCRIBER: Once = Once::new();
static ACTIVE_CAPTURE: Mutex<Option<CapturedEvents>> = Mutex::new(None);

#[derive(Clone, Default)]
pub(crate) struct CapturedEvents {
    events: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
}

#[derive(Default)]
struct Fields(BTreeMap<String, String>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_string(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_string(), value.to_string());
    }
}

struct CaptureLayer;

impl<S: Subscriber> Layer<S> for CaptureLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: LayerContext<'_, S>) {
        if let Some(capture) = ACTIVE_CAPTURE.lock().unwrap().as_ref() {
            let mut fields = Fields::default();
            event.record(&mut fields);
            fields
                .0
                .insert(LEVEL.to_string(), event.metadata().level().to_string());
            capture.events.lock().unwrap().push(fields.0);
        }
    }
}

/// The messages that reached the `log` facade, which gets the events of `tracing`
/// while no subscriber was ever installed.
pub(crate) struct FacadeLogs(Mutex<Vec<String>>);

impl tracing::log::Log for FacadeLogs {
    fn enabled(&self, _: &tracing::log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &tracing::log::Record<'_>) {
        self.0.lock().unwrap().push(record.args().to_string());
    }

    fn flush(&self) {}
}

impl FacadeLogs {
    /// Installs the logger, which is process-wide, in an isolated test that
    /// starts no capture.
    pub(crate) fn install() -> &'static Self {
        static LOGS: FacadeLogs = FacadeLogs(Mutex::new(Vec::new()));

        assert!(
            std::env::var_os(CHILD).is_some(),
            "call CapturedEvents::run_isolated before installing the logger"
        );
        tracing::log::set_logger(&LOGS).unwrap();
        tracing::log::set_max_level(tracing::log::LevelFilter::Info);
        &LOGS
    }

    /// Asserts that one entry starts with `message` and that it names `caller`
    /// and the role of a System Administrator.
    pub(crate) fn assert_logged(&self, message: &str, caller: &str) {
        let logs = self.0.lock().unwrap();
        let matching: Vec<_> = logs
            .iter()
            .filter(|entry| entry.starts_with(message))
            .collect();
        let [entry] = matching.as_slice() else {
            panic!("{message}: one entry expected: {logs:?}");
        };
        assert!(entry.contains(&format!("caller={caller}")), "{entry}");
        assert!(entry.contains("role=SystemAdministrator"), "{entry}");
    }
}

/// A guard that ends the capture but keeps the subscriber and its interest alive.
pub(crate) struct CaptureGuard;

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        *ACTIVE_CAPTURE.lock().unwrap() = None;
    }
}

impl CapturedEvents {
    /// Runs this test alone in a child process, returning true in the parent.
    pub(crate) fn run_isolated(module: &str, name: &str) -> bool {
        let (_, module) = module.split_once("::").unwrap();
        let name = format!("{module}::{name}");
        if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new(&name)) {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, &name)
            .output()
            .unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("test result: ok. 1 passed; 0 failed;"),
            "{name}: {output:?}"
        );
        true
    }

    /// Starts a capture across every thread of an isolated test process.
    pub(crate) fn start() -> (Self, CaptureGuard) {
        assert!(
            std::env::var_os(CHILD).is_some(),
            "call CapturedEvents::run_isolated before starting a capture"
        );
        INSTALL_SUBSCRIBER.call_once(|| {
            // With just one registered dispatcher, tracing computes a new
            // callsite's cached interest from the current thread's default.
            // A global default keeps that answer interested on every thread,
            // including threads that reach the callsite before the test does.
            tracing::subscriber::set_global_default(Registry::default().with(CaptureLayer))
                .expect("only this helper installs a subscriber in the isolated test");
        });
        let events = Self::default();
        let mut active = ACTIVE_CAPTURE.lock().unwrap();
        assert!(active.is_none(), "captures must not overlap");
        *active = Some(events.clone());
        (events, CaptureGuard)
    }

    /// Returns the message of every captured event, in order.
    pub(crate) fn messages(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|fields| fields.get("message").cloned())
            .collect()
    }

    /// Returns the message of every captured event at the level `error`, in
    /// order.
    pub(crate) fn errors(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|fields| fields.get(LEVEL).is_some_and(|level| level == "ERROR"))
            .filter_map(|fields| fields.get("message").cloned())
            .collect()
    }

    /// Returns every field of every captured event, rendered as text.
    pub(crate) fn rendered(&self) -> String {
        format!("{:?}", self.events.lock().unwrap())
    }

    pub(crate) fn assert_fields(&self, message: &str, caller: &str, role: Option<&str>) {
        let events = self.events.lock().unwrap();
        let matching: Vec<_> = events
            .iter()
            .filter(|fields| {
                fields
                    .get("message")
                    .is_some_and(|m| m.starts_with(message))
            })
            .collect();
        assert_eq!(matching.len(), 1, "{events:?}");
        let fields = matching.first().unwrap();
        assert_eq!(fields.get("caller").map(String::as_str), Some(caller));
        assert_eq!(fields.get("role").map(String::as_str), role);
        assert!(!fields.get("message").unwrap().contains("user="));
    }
}

pub(crate) fn identity(instance: &str) -> MtlsIdentity {
    MtlsIdentity {
        instance: instance.to_string(),
        service: "web-app".to_string(),
        host: "node-01".to_string(),
        domain: "customer.internal".to_string(),
    }
}

#[test]
fn captures_a_callsite_first_used_on_another_thread() {
    fn emit(source: &str) {
        tracing::warn!(source, "a shared callsite");
    }

    if CapturedEvents::run_isolated(
        module_path!(),
        "captures_a_callsite_first_used_on_another_thread",
    ) {
        return;
    }
    let (events, _guard) = CapturedEvents::start();
    std::thread::spawn(|| emit("worker")).join().unwrap();
    emit("test");
    assert_eq!(
        events.messages(),
        ["a shared callsite", "a shared callsite"]
    );
    let fields = events.events.lock().unwrap();
    assert_eq!(fields.first().unwrap().get("source").unwrap(), "worker");
    assert_eq!(fields.last().unwrap().get("source").unwrap(), "test");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captures_spawned_and_blocking_tasks() {
    if CapturedEvents::run_isolated(module_path!(), "captures_spawned_and_blocking_tasks") {
        return;
    }
    let (events, _guard) = CapturedEvents::start();
    let test_thread = std::thread::current().id();
    tokio::spawn(async move {
        assert_ne!(std::thread::current().id(), test_thread);
        tracing::info!(
            caller = "async worker",
            role = "SystemAdministrator",
            "spawned"
        );
    })
    .await
    .unwrap();
    tokio::task::spawn_blocking(move || {
        assert_ne!(std::thread::current().id(), test_thread);
        tracing::warn!(caller = "blocking worker", "blocking");
    })
    .await
    .unwrap();
    assert_eq!(events.messages(), ["spawned", "blocking"]);
    events.assert_fields("spawned", "async worker", Some("SystemAdministrator"));
    events.assert_fields("blocking", "blocking worker", None);
}

#[test]
fn capture_scopes_keep_separate_events_and_stop_on_drop() {
    fn emit() {
        tracing::warn!("a scoped event");
    }

    if CapturedEvents::run_isolated(
        module_path!(),
        "capture_scopes_keep_separate_events_and_stop_on_drop",
    ) {
        return;
    }
    let (first, guard) = CapturedEvents::start();
    emit();
    drop(guard);
    std::thread::spawn(emit).join().unwrap();
    let (second, guard) = CapturedEvents::start();
    std::thread::spawn(emit).join().unwrap();
    drop(guard);
    emit();
    assert_eq!(first.messages(), ["a scoped event"]);
    assert_eq!(second.messages(), ["a scoped event"]);
}
