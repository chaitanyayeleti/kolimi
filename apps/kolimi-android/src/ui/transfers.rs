//! Transfer cards shared by the Files tray and the Recent screen.

use nsh_core::prelude::*;

use kolimi_nsh_ui::material::prelude::*;

use crate::store::transfers::{self, TransferEntry, TransferKind, TransferStatus};

fn status_detail(entry: &TransferEntry) -> String {
    match entry.status {
        TransferStatus::Running => {
            if entry.kind == TransferKind::Upload {
                if entry.total == 0 {
                    "Uploading…".to_string()
                } else {
                    format!(
                        "Uploading · {} of {}",
                        crate::store::format_size(entry.sent),
                        crate::store::format_size(entry.total)
                    )
                }
            } else if entry.total == 0 {
                format!(
                    "Downloading… {} received",
                    crate::store::format_size(entry.sent)
                )
            } else {
                format!(
                    "Downloading · {} of {}",
                    crate::store::format_size(entry.sent),
                    crate::store::format_size(entry.total)
                )
            }
        }
        TransferStatus::Done => match entry.kind {
            TransferKind::Upload => "Uploaded".to_string(),
            TransferKind::Download => "Downloaded".to_string(),
        },
        TransferStatus::Failed => format!("Failed · {}", entry.error),
        TransferStatus::Cancelled => "Cancelled".to_string(),
    }
}

fn transfer_card(entry: TransferEntry) -> impl IntoElement {
    let id = entry.id;
    let status = entry.status;
    let kind = entry.kind;
    let name = entry.name.clone();
    let detail = status_detail(&entry);
    let percent = entry.percent();
    let glyph = match kind {
        TransferKind::Upload => Icon::Upload,
        TransferKind::Download => Icon::Download,
    };
    let tone = match status {
        TransferStatus::Failed => DANGER,
        TransferStatus::Done => OK,
        TransferStatus::Cancelled => MUTED,
        TransferStatus::Running => ACCENT,
    };
    let show_progress = status == TransferStatus::Running || status == TransferStatus::Done;
    view()
        .flex_col()
        .gap(px(space::SM))
        .p(px(space::MD))
        .rounded(px(radius::CONTROL))
        .bg(SURFACE)
        .border_1()
        .border_color(BORDER)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(icon(glyph, 18.0).text_color(tone))
                .child(
                    view()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap(px(2.0))
                        .child(
                            text(name)
                                .text_size(px(type_size::SMALL))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(FG)
                                .number_of_lines(1),
                        )
                        .child(
                            text(detail)
                                .text_size(px(type_size::MICRO))
                                .text_color(MUTED)
                                .number_of_lines(2),
                        ),
                ),
        )
        .child(when(move || show_progress, move || progress_bar(percent)).otherwise(view))
        .child(
            view()
                .flex_row()
                .items_center()
                .flex_wrap()
                .gap(px(space::SM))
                .child(
                    when(
                        move || status == TransferStatus::Running,
                        move || {
                            button("Cancel", ButtonKind::Ghost, false, move || {
                                transfers::cancel(id)
                            })
                        },
                    )
                    .otherwise(view),
                )
                .child(
                    when(
                        move || status == TransferStatus::Failed,
                        move || {
                            button("Retry", ButtonKind::Secondary, false, move || {
                                transfers::retry(id)
                            })
                        },
                    )
                    .otherwise(view),
                )
                .child(
                    when(
                        move || status == TransferStatus::Done && kind == TransferKind::Download,
                        move || {
                            button("Open", ButtonKind::Primary, false, move || {
                                transfers::open_download(id)
                            })
                        },
                    )
                    .otherwise(view),
                )
                .child(
                    when(
                        move || status != TransferStatus::Running,
                        move || {
                            button("Dismiss", ButtonKind::Ghost, false, move || {
                                transfers::dismiss(id)
                            })
                        },
                    )
                    .otherwise(view),
                ),
        )
}

/// Shows active and failed transfers inline (Files screen) or the complete
/// transfer history (Recent screen).
pub fn panel(all: bool) -> impl IntoElement {
    let state = transfers::transfers();
    dynamic(move || {
        let entries: Vec<TransferEntry> = state.with(|state| {
            state
                .0
                .iter()
                .filter(|entry| all || entry.is_active() || entry.status == TransferStatus::Failed)
                .cloned()
                .collect()
        });
        let show_empty = all && entries.is_empty();
        view()
            .flex_col()
            .gap(px(space::SM))
            .children(entries.into_iter().map(transfer_card))
            .child(when(move || show_empty, || muted_text("No transfers yet.")).otherwise(view))
    })
}
