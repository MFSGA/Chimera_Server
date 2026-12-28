use std::{
    fs::OpenOptions,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};
use tracing_subscriber::{
    EnvFilter, Registry,
    fmt::{
        self,
        format::{DefaultFields, FmtSpan, Format},
        writer::BoxMakeWriter,
    },
    layer::Layered,
    layer::SubscriberExt,
    reload,
    util::SubscriberInitExt,
};

use crate::Error;

pub use crate::config::LogConfig;
#[allow(unused_imports)]
pub use crate::config::LogLevel;

type FormatLayer = fmt::Layer<Registry, DefaultFields, Format, BoxMakeWriter>;
type FormatReloadLayer = reload::Layer<FormatLayer, Registry>;
type FormatSubscriber = Layered<FormatReloadLayer, Registry>;
type FilterReloadHandle = reload::Handle<EnvFilter, FormatSubscriber>;

static LOG_FORMAT_RELOAD: OnceLock<reload::Handle<FormatLayer, Registry>> =
    OnceLock::new();
static LOG_FILTER_RELOAD: OnceLock<FilterReloadHandle> = OnceLock::new();
// Startup and management reloads share one process-wide subscriber. Serialize
// the initial try_init with publication of both reload handles and its config.
// Writing a log event never takes this lock.
static LOG_STATE: Mutex<Option<LogState>> = Mutex::new(None);

fn logger_state() -> Result<std::sync::MutexGuard<'static, Option<LogState>>, Error>
{
    LOG_STATE
        .lock()
        .map_err(|_| Error::InvalidConfig("logger state lock poisoned".into()))
}

pub fn init(
    cfg: Option<&LogConfig>,
    cwd: Option<&str>,
    override_error_target: Option<&str>,
) -> Result<(), Error> {
    let log_cfg = cfg.cloned().unwrap_or_default();
    let mut state = logger_state()?;
    log_cfg.install(cwd, override_error_target)?;
    *state = Some(LogState {
        cfg: log_cfg,
        cwd: cwd.map(str::to_owned),
        override_error_target: override_error_target.map(str::to_owned),
    });
    Ok(())
}

trait LogConfigInstall {
    fn install(
        &self,
        cwd: Option<&str>,
        override_error_target: Option<&str>,
    ) -> Result<(), Error>;
}

impl LogConfigInstall for LogConfig {
    fn install(
        &self,
        cwd: Option<&str>,
        override_error_target: Option<&str>,
    ) -> Result<(), Error> {
        let base_dir = cwd.map(PathBuf::from);
        let base_ref = base_dir.as_deref();

        let error_destination = override_error_target
            .and_then(|value| parse_destination(Some(value), base_ref))
            .or_else(|| parse_destination(self.error.as_deref(), base_ref))
            .unwrap_or(LogDestination::Stderr);

        let use_ansi = error_destination.ansi_enabled();
        let writer = error_destination.make_writer().map_err(Error::from)?;
        let env_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(self.loglevel.as_directive()));

        let fmt_layer = fmt::layer()
            .with_file(true)
            .with_line_number(true)
            .with_target(true)
            .with_span_events(FmtSpan::FULL)
            .with_writer(writer)
            .with_ansi(use_ansi);

        if let (Some(format_handle), Some(filter_handle)) =
            (LOG_FORMAT_RELOAD.get(), LOG_FILTER_RELOAD.get())
        {
            format_handle.reload(fmt_layer).map_err(|err| {
                Error::InvalidConfig(format!(
                    "failed to reload logger format layer: {err}"
                ))
            })?;
            filter_handle.reload(env_filter).map_err(|err| {
                Error::InvalidConfig(format!(
                    "failed to reload logger filter layer: {err}"
                ))
            })?;
            return Ok(());
        }

        let (reload_format_layer, format_handle): (FormatReloadLayer, _) =
            reload::Layer::new(fmt_layer);
        let (reload_filter_layer, filter_handle): (
            reload::Layer<EnvFilter, FormatSubscriber>,
            _,
        ) = reload::Layer::new(env_filter);
        tracing_subscriber::registry()
            .with(reload_format_layer)
            .with(reload_filter_layer)
            .try_init()
            .map_err(|err| {
                Error::InvalidConfig(format!("failed to initialize logger: {err}"))
            })?;

        let _ = LOG_FORMAT_RELOAD.set(format_handle);
        let _ = LOG_FILTER_RELOAD.set(filter_handle);

        Ok(())
    }
}

#[allow(dead_code)] // Restart state is an optional management-plane capability.
struct LogState {
    cfg: LogConfig,
    cwd: Option<String>,
    override_error_target: Option<String>,
}

#[allow(dead_code)] // Called by the optional logger management service.
pub fn restart() -> Result<(), Error> {
    let guard = logger_state()?;
    let state = guard
        .as_ref()
        .ok_or_else(|| Error::InvalidConfig("logger not initialized".into()))?;
    state
        .cfg
        .install(state.cwd.as_deref(), state.override_error_target.as_deref())
}

fn parse_destination(
    value: Option<&str>,
    base: Option<&Path>,
) -> Option<LogDestination> {
    value
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            if entry.eq_ignore_ascii_case("none") {
                LogDestination::None
            } else if entry.eq_ignore_ascii_case("stdout") {
                LogDestination::Stdout
            } else if entry.eq_ignore_ascii_case("stderr") {
                LogDestination::Stderr
            } else {
                let mut path = PathBuf::from(entry);
                if let Some(root) = base
                    && path.is_relative()
                {
                    path = root.join(path);
                }
                LogDestination::Path(path)
            }
        })
}

#[derive(Debug, Clone)]
enum LogDestination {
    None,
    Stdout,
    Stderr,
    Path(PathBuf),
}

impl LogDestination {
    fn ansi_enabled(&self) -> bool {
        matches!(self, LogDestination::Stdout | LogDestination::Stderr)
    }

    fn make_writer(&self) -> io::Result<BoxMakeWriter> {
        match self {
            LogDestination::None => Ok(BoxMakeWriter::new(io::sink)),
            LogDestination::Stdout => Ok(BoxMakeWriter::new(io::stdout)),
            LogDestination::Stderr => Ok(BoxMakeWriter::new(io::stderr)),
            LogDestination::Path(path) => create_file_writer(path),
        }
    }
}

fn create_file_writer(path: &Path) -> io::Result<BoxMakeWriter> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let buffer = Arc::new(Mutex::new(BufWriter::with_capacity(64 * 1024, file)));

    Ok(BoxMakeWriter::new({
        let buffer = buffer.clone();
        move || SharedFileWriter {
            inner: buffer.clone(),
        }
    }))
}

#[derive(Clone)]
struct SharedFileWriter {
    inner: Arc<Mutex<BufWriter<std::fs::File>>>,
}

impl Write for SharedFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.inner.lock().unwrap();
        // Flush immediately so file logs are visible in tail -f without waiting for the large buffer.
        let written = guard.write(buf)?;
        guard.flush()?;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self.inner.lock().unwrap();
        guard.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Run this test alone to exercise simultaneous first-time installation.
    #[test]
    fn concurrent_logger_installation_and_restart() {
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    start.wait();
                    init(None, None, None).expect("initialize shared logger");
                    restart().expect("reload installed logger");
                });
            }
        });
    }
}
