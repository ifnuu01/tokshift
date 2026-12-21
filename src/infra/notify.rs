//! Cross-platform desktop notification abstraction.

use crate::core::AppError;

/// Default application identifier displayed by OS notification centers.
pub const DEFAULT_APP_NAME: &str = "agy-switch";

/// Boundary trait for emitting user-visible notifications.
///
/// Allows background watchers to be tested without triggering real OS toasts.
pub trait Notifier: Send + Sync {
    /// Delivers a notification with the given `title` and `body`.
    fn notify(&self, title: &str, body: &str) -> Result<(), AppError>;
}

/// Cross-platform desktop notifier backed by `notify-rust`.
#[derive(Debug, Clone)]
pub struct DesktopNotifier {
    app_name: String,
}

impl Default for DesktopNotifier {
    fn default() -> Self {
        Self::new(DEFAULT_APP_NAME)
    }
}

impl DesktopNotifier {
    /// Creates a notifier displaying `app_name` as the source application.
    pub fn new(app_name: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
        }
    }

    pub fn app_name(&self) -> &str {
        &self.app_name
    }
}

impl Notifier for DesktopNotifier {
    fn notify(&self, title: &str, body: &str) -> Result<(), AppError> {
        notify_rust::Notification::new()
            .appname(&self.app_name)
            .summary(title)
            .body(body)
            .show()
            .map(|_| ())
            .map_err(|err| AppError::Transient(format!("desktop notification failed: {err}")))
    }
}

/// No-op notifier used in `--silent` mode and unit tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopNotifier;

impl Notifier for NoopNotifier {
    fn notify(&self, _title: &str, _body: &str) -> Result<(), AppError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_notifier_returns_ok() {
        let notifier = NoopNotifier;
        assert!(notifier.notify("title", "body").is_ok());
    }

    #[test]
    fn desktop_notifier_defaults_app_name() {
        let notifier = DesktopNotifier::default();
        assert_eq!(notifier.app_name(), DEFAULT_APP_NAME);
    }
}
