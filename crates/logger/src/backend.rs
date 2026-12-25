//! `log` facade integration.
//!
//! Actix, SeaORM/SQLx, and other dependencies emit through the `log` crate.
//! Installing this bridge lets those records use the same filter, formatter,
//! and stderr sink as first-party calls. There can only be one global `log`
//! backend, so [`install`] is guarded by `Once` and tolerates an already
//! installed backend.

use std::sync::Once;

use crate::{Level, LevelFilter, Metadata, enabled, format};

struct LogBackend;

impl log::Log for LogBackend {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        // A dependency's debug output repeats what passes through it (every
        // line of text the app draws, whole D-Bus messages), and the chatty
        // ones log thousands of routine lines at `info`: never written.
        let level = metadata.level();
        level <= log::Level::Info
            && !(level == log::Level::Info && chatty(metadata.target()))
            && enabled(map_level(level))
    }

    fn log(&self, record: &log::Record<'_>) {
        if !log::Log::enabled(self, record.metadata()) {
            return;
        }
        let level = map_level(record.level());

        // External records have no first-party context, so use the `log`
        // target (module path) as the context. This is the one place where a
        // context is derived rather than hardcoded by the call site.
        let message = record.args().to_string();

        // Some dependencies put structured or space-separated payloads in
        // `record.args()`. Target-specific formatters turn those into a normal
        // message + metadata pair; unrecognised records pass through unchanged.
        if let Some(event) = crate::formatter::format(record.target(), &message) {
            format::write_line(
                level,
                record.target(),
                &event.message,
                &event.metadata,
                format::color_enabled(),
            );
            return;
        }

        format::write_line(
            level,
            record.target(),
            &message,
            &Metadata::new(),
            format::color_enabled(),
        );
    }

    fn flush(&self) {}
}

/// Desktop libraries that log thousands of routine lines at `info`.
fn chatty(target: &str) -> bool {
    [
        "zbus",
        "tracing",
        "wgpu",
        "naga",
        "gpui",
        "blade",
        "cosmic_text",
        "swarm_discovery",
    ]
    .iter()
    .any(|name| target.starts_with(name))
}

fn map_level(level: log::Level) -> Level {
    match level {
        log::Level::Error => Level::Error,
        log::Level::Warn => Level::Warn,
        log::Level::Info => Level::Log,
        log::Level::Debug | log::Level::Trace => Level::Debug,
    }
}

static INSTALL: Once = Once::new();

/// Install the global `log` backend at most once.
pub(crate) fn install(filter: LevelFilter) {
    INSTALL.call_once(|| match log::set_boxed_logger(Box::new(LogBackend)) {
        Ok(()) => log::set_max_level(filter.to_log_level_filter()),
        Err(_) => {
            // A library or test harness installed another backend first. Our
            // own Logger methods still work; only facade records go elsewhere.
            eprintln!(
                "[logger] a global log backend was already installed; \
                 `log` records will continue to use it"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dependencies log what passes through them: cosmic_text every line of text
    /// it shapes (titles, user names, file names), zbus whole D-Bus messages.
    #[test]
    fn dependency_detail_is_never_written() {
        assert_eq!(
            *crate::FILTER.get_or_init(|| LevelFilter::DEBUG),
            LevelFilter::DEBUG
        );
        let passes = |target, level| {
            log::Log::enabled(
                &LogBackend,
                &log::Metadata::builder().target(target).level(level).build(),
            )
        };
        for target in [
            "cosmic_text::shape",
            "zbus::connection",
            "reqwest::connect",
            "other",
        ] {
            assert!(!passes(target, log::Level::Debug), "{target}");
            assert!(!passes(target, log::Level::Trace), "{target}");
            assert!(passes(target, log::Level::Warn), "{target}");
        }
        assert!(!passes("cosmic_text::shape", log::Level::Info));
        assert!(passes("sqlx::query", log::Level::Info));
    }

    #[test]
    fn maps_log_facade_levels() {
        assert_eq!(map_level(log::Level::Error), Level::Error);
        assert_eq!(map_level(log::Level::Warn), Level::Warn);
        assert_eq!(map_level(log::Level::Info), Level::Log);
        assert_eq!(map_level(log::Level::Debug), Level::Debug);
        assert_eq!(map_level(log::Level::Trace), Level::Debug);
    }
}
