//! File reads that cannot hang on a FIFO or fill memory.

use std::io::Read as _;
use std::path::Path;

/// Opens a regular file. Non-blocking, so a FIFO or device named by mistake fails at once
/// instead of hanging startup with no timeout.
pub(crate) fn open_regular(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    const O_NONBLOCK: i32 = 0o4000;
    let f = std::fs::File::options()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// Appends `f` to `buf`, refusing it past `max` bytes without reading on.
pub(crate) fn read_capped(
    f: impl std::io::Read,
    max: usize,
    buf: &mut Vec<u8>,
) -> std::io::Result<()> {
    let limit = u64::try_from(max).map_or(u64::MAX, |m| m.saturating_add(1));
    if f.take(limit).read_to_end(buf)? > max {
        let size = match max >> 20 {
            0 => format!("{} KiB", max >> 10),
            mib => format!("{mib} MiB"),
        };
        return Err(std::io::Error::other(format!("larger than {size}")));
    }
    Ok(())
}
