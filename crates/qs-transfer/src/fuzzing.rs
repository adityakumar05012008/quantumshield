//! Entry points for the fuzz targets in `qs-fuzz`. Not part of the API.

/// Decodes an engine's saved state (as kept in `pending.db`) without touching any file.
/// Returns how many sending, receiving and finished transfers it holds.
#[must_use]
pub fn saved_engine_state(bytes: &[u8]) -> Option<(usize, usize, usize)> {
    crate::engine::saved::decoded_counts(bytes)
}
