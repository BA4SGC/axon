use std::ffi::{c_void, CString};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{OnceLock, RwLock};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

use crate::types::{axon_log_cb_t, AXON_LOG_DEBUG, AXON_LOG_ERROR, AXON_LOG_INFO, AXON_LOG_WARN};

#[derive(Clone, Copy)]
struct LogSink {
    cb: unsafe extern "C" fn(
        level: u8,
        target: *const std::ffi::c_char,
        message: *const std::ffi::c_char,
        user_data: *mut c_void,
    ),
    user_data: usize,
}

static LOG_SINK: RwLock<Option<LogSink>> = RwLock::new(None);
static SUBSCRIBER_INSTALLED: OnceLock<()> = OnceLock::new();

pub(crate) fn set_log_callback_inner(cb: axon_log_cb_t, user_data: *mut c_void) {
    SUBSCRIBER_INSTALLED.get_or_init(|| {
        let _ = tracing_subscriber::registry()
            .with(AxonFfiLogLayer)
            .try_init();
    });

    if let Ok(mut guard) = LOG_SINK.write() {
        *guard = cb.map(|func| LogSink {
            cb: func,
            user_data: user_data as usize,
        });
    }
}

struct AxonFfiLogLayer;

struct MessageVisitor {
    message: String,
    fields: Vec<String>,
}

impl MessageVisitor {
    fn new() -> Self {
        Self {
            message: String::new(),
            fields: Vec::new(),
        }
    }

    fn is_sensitive(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower.contains("secret")
            || lower.contains("password")
            || lower.contains("private_key")
            || lower.contains("invite")
    }

    fn push_field(&mut self, name: &str, value: String) {
        if name == "message" {
            self.message = value;
        } else if Self::is_sensitive(name) {
            self.fields.push(format!("{name}=[REDACTED]"));
        } else {
            self.fields.push(format!("{name}={value}"));
        }
    }

    fn finish(self) -> String {
        if self.fields.is_empty() {
            self.message
        } else if self.message.is_empty() {
            self.fields.join(" ")
        } else {
            format!("{} {}", self.message, self.fields.join(" "))
        }
    }
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.push_field(field.name(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push_field(field.name(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push_field(field.name(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push_field(field.name(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push_field(field.name(), value.to_string());
    }
}

impl<S: Subscriber> Layer<S> for AxonFfiLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let sink = match LOG_SINK.read() {
            Ok(guard) => *guard,
            Err(_) => None,
        };
        let Some(sink) = sink else {
            return;
        };

        let meta = event.metadata();
        let level = match *meta.level() {
            Level::ERROR => AXON_LOG_ERROR,
            Level::WARN => AXON_LOG_WARN,
            Level::INFO => AXON_LOG_INFO,
            Level::DEBUG | Level::TRACE => AXON_LOG_DEBUG,
        };

        let mut visitor = MessageVisitor::new();
        event.record(&mut visitor);
        let msg_text = visitor.finish().replace('\0', " ");
        let target_text = meta.target().replace('\0', " ");

        let Ok(target_c) = CString::new(target_text) else {
            return;
        };
        let Ok(msg_c) = CString::new(msg_text) else {
            return;
        };

        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            (sink.cb)(
                level,
                target_c.as_ptr(),
                msg_c.as_ptr(),
                sink.user_data as *mut c_void,
            );
        }));
    }
}
