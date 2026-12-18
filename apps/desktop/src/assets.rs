//! Embedded SVG/PNG assets (icons + wordmark) so the binary is self-contained.

use gpui::{AssetSource, SharedString};
use std::borrow::Cow;

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> anyhow::Result<Option<Cow<'static, [u8]>>> {
        let bytes: Option<Cow<'static, [u8]>> = match path {
            "icons/arrow-left.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/arrow-left.svg"
            ))),
            "icons/blocks.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/blocks.svg"
            ))),
            "icons/calendar-plus.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/calendar-plus.svg"
            ))),
            "icons/check.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/check.svg"
            ))),
            "icons/chevron-down.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/chevron-down.svg"
            ))),
            "icons/chevron-right.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/chevron-right.svg"
            ))),
            "icons/cloud-backup.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/cloud-backup.svg"
            ))),
            "icons/cloud.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/cloud.svg"
            ))),
            "icons/earth.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/earth.svg"
            ))),
            "icons/eye.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/eye.svg"
            ))),
            "icons/file-down.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/file-down.svg"
            ))),
            "icons/file-up.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/file-up.svg"
            ))),
            "icons/folder-lock.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/folder-lock.svg"
            ))),
            "icons/folder.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/folder.svg"
            ))),
            "icons/globe.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/globe.svg"
            ))),
            "icons/google-drive.png" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/google-drive.png"
            ))),
            "icons/key-round.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/key-round.svg"
            ))),
            "icons/lock.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/lock.svg"
            ))),
            "icons/mail.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/mail.svg"
            ))),
            "icons/monitor.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/monitor.svg"
            ))),
            "icons/more-horizontal.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/more-horizontal.svg"
            ))),
            "icons/pencil.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/pencil.svg"
            ))),
            "icons/refresh-cw.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/refresh-cw.svg"
            ))),
            "icons/search.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/search.svg"
            ))),
            "icons/settings.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/settings.svg"
            ))),
            "icons/shield-check.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/shield-check.svg"
            ))),
            "icons/trash.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/trash.svg"
            ))),
            "icons/vault.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/vault.svg"
            ))),
            "icons/voult-wordmark.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/voult-wordmark.svg"
            ))),
            "icons/zap.svg" => Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/icons/zap.svg"
            ))),
            _ => None,
        };
        Ok(bytes)
    }

    fn list(&self, _path: &str) -> anyhow::Result<Vec<SharedString>> {
        Ok(Vec::new())
    }
}
