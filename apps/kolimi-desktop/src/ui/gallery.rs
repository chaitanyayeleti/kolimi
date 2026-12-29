//! Component gallery: a living visual and interaction review of the native
//! Rust kit in light/dark, compact/wide and interactive states.

use nsh_core::prelude::*;

use crate::ui::design::*;
use crate::ui::kit::file::{
    download_item, file_row, file_tile, inspector_action, inspector_field, transfer_item,
};
use crate::ui::kit::prelude::*;
use crate::ui::shell;

fn sample_file(index: usize) -> (&'static str, Icon, &'static str) {
    match index % 6 {
        0 => ("Design", Icon::Folder, "Folder · 12 items"),
        1 => ("Q4-report.pdf", Icon::File, "PDF · 2.4 MB"),
        2 => ("Mountain.jpg", Icon::File, "Image · 4.8 MB"),
        3 => ("Notes.md", Icon::File, "Document · 12 KB"),
        4 => ("Archive.zip", Icon::File, "Archive · 128 MB"),
        _ => ("Team photos", Icon::Folder, "Folder · 48 items"),
    }
}

/// The gallery screen.
pub fn screen() -> impl IntoElement {
    let selected = signal(1_usize);
    let view_mode = signal("list");
    let demo_toggle = signal(true);
    let demo_check = signal(false);
    let demo_progress = signal(62.0_f32);
    let query = signal(String::new());

    view()
        .flex_1()
        .min_w(px(0.0))
        .bg(BACKGROUND)
        .child(
            scroll().flex_1().child(
                view()
                    .w_full()
                    .max_w(px(980.0))
                    .self_center()
                    .px(px(space::XXL))
                    .py(px(space::XL))
                    .flex_col()
                    .gap(px(space::LG))
                    .child(
                        view()
                            .flex_col()
                            .gap(px(space::XS))
                            .child(
                                text("Component gallery")
                                    .text_size(px(type_size::DISPLAY))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(FG),
                            )
                            .child(
                                text("Every component is native Rust on NSH primitives; tokens adapt to light and dark appearance.")
                                    .text_size(px(type_size::BODY))
                                    .text_color(MUTED),
                            ),
                    )
                    .child(colors_card())
                    .child(buttons_card(selected, view_mode))
                    .child(forms_card(
                        demo_toggle,
                        demo_check,
                        demo_progress,
                        query,
                    ))
                    .child(files_card(selected, view_mode))
                    .child(virtualized_card())
                    .child(overlay_card()),
            ),
        )
}

fn colors_card() -> impl IntoElement {
    let swatches: [(&'static str, AdaptiveColor); 8] = [
        ("Background", BACKGROUND),
        ("Sidebar", SIDEBAR),
        ("Surface", SURFACE),
        ("Surface 2", SURFACE_2),
        ("Accent", ACCENT),
        ("Ok", OK),
        ("Warn", WARN),
        ("Danger", DANGER),
    ];
    card()
        .child(section_header(
            "Design tokens",
            "Adaptive colors, radii, spacing and type scale shared by every screen.",
        ))
        .child(
            view()
                .flex_row()
                .gap(px(space::SM))
                .flex_wrap()
                .children(swatches.into_iter().map(|(label, color)| {
                    view()
                        .flex_col()
                        .gap(px(6.0))
                        .w(px(98.0))
                        .child(
                            view()
                                .h(px(44.0))
                                .w_full()
                                .rounded(px(radius::CONTROL))
                                .border_1()
                                .border_color(BORDER)
                                .bg(color),
                        )
                        .child(
                            text(label)
                                .text_size(px(type_size::MICRO))
                                .text_color(MUTED),
                        )
                })),
        )
        .child(divider())
        .child(
            view()
                .flex_col()
                .gap(px(4.0))
                .child(
                    text("Display title")
                        .text_size(px(type_size::DISPLAY))
                        .font_weight(FontWeight::BOLD)
                        .text_color(FG),
                )
                .child(
                    text("Section heading")
                        .text_size(px(type_size::HEADING))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG),
                )
                .child(
                    text("Body copy for modern native desktop surfaces, with comfortable line height and clear hierarchy.")
                        .text_size(px(type_size::BODY))
                        .text_color(FG),
                )
                .child(
                    text("Supporting metadata · 12.5 pt muted ink")
                        .text_size(px(type_size::SMALL))
                        .text_color(MUTED),
                ),
        )
}

fn buttons_card(_selected: Signal<usize>, view_mode: Signal<&'static str>) -> impl IntoElement {
    let demo_tab = signal("files");
    card()
        .child(section_header(
            "Buttons and controls",
            "Primary, secondary, ghost, danger, icon, segmented and disabled states.",
        ))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .flex_wrap()
                .child(button("Primary", ButtonKind::Primary, false, || {}))
                .child(button("Secondary", ButtonKind::Secondary, false, || {}))
                .child(button("Ghost", ButtonKind::Ghost, false, || {}))
                .child(button("Danger", ButtonKind::Danger, false, || {}))
                .child(button("Disabled", ButtonKind::Primary, true, || {})),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .flex_wrap()
                .child(button_icon(
                    Icon::Upload,
                    "Upload",
                    ButtonKind::Primary,
                    false,
                    || {},
                ))
                .child(button_icon(
                    Icon::Share,
                    "Share",
                    ButtonKind::Secondary,
                    false,
                    || {},
                ))
                .child(icon_button(
                    Icon::Plus,
                    "New folder",
                    ButtonKind::Secondary,
                    false,
                    || {},
                ))
                .child(icon_button(
                    Icon::More,
                    "More actions",
                    ButtonKind::Ghost,
                    false,
                    || {},
                ))
                .child(icon_button(
                    Icon::Refresh,
                    "Disabled refresh",
                    ButtonKind::Ghost,
                    true,
                    || {},
                ))
                .child(segmented(&[("list", "List"), ("grid", "Grid")], view_mode)),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(segment(
                    "Files",
                    move || demo_tab.get() == "files",
                    move || demo_tab.set("files"),
                ))
                .child(segment(
                    "Shared",
                    move || demo_tab.get() == "shared",
                    move || demo_tab.set("shared"),
                ))
                .child(badge("Accent", Tone::Accent))
                .child(badge("Ok", Tone::Ok))
                .child(badge("Warn", Tone::Warn))
                .child(badge("Danger", Tone::Danger))
                .child(badge("Neutral", Tone::Neutral)),
        )
}

fn forms_card(
    demo_toggle: Signal<bool>,
    demo_check: Signal<bool>,
    demo_progress: Signal<f32>,
    query: Signal<String>,
) -> impl IntoElement {
    let name = signal(String::new());
    let password = signal(String::new());
    card()
        .child(section_header(
            "Form controls",
            "Fields, search, password input, switch, checkbox, progress and notices.",
        ))
        .child(
            view()
                .flex_row()
                .gap(px(space::MD))
                .flex_wrap()
                .child(field("Name", text_input(name, "e.g. Project Atlas")))
                .child(field(
                    "Password or app password",
                    text_input(password, "Password").masked(true),
                )),
        )
        .child(search_input(query, "Search files, people and settings…"))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::XL))
                .child(toggle(demo_toggle, "Enable sync", |_| {}))
                .child(checkbox_row(demo_check, "Remember this device", |_| {}))
                .child(button(
                    "Reset progress",
                    ButtonKind::Ghost,
                    false,
                    move || demo_progress.set(0.0),
                ))
                .child(
                    text(move || format!("{}%", demo_progress.get().round() as i32))
                        .text_size(px(type_size::SMALL))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(MUTED),
                ),
        )
        .child(progress_bar(demo_progress))
        .child(
            view()
                .flex_row()
                .gap(px(space::SM))
                .flex_wrap()
                .child(notice(Tone::Accent, "Syncing is up to date."))
                .child(notice(Tone::Warn, "Encryption is locked."))
                .child(notice(
                    Tone::Danger,
                    "Server unreachable — changes will retry.",
                )),
        )
        .child(
            view()
                .flex_col()
                .gap(px(space::SM))
                .child(skeleton(260.0, 12.0))
                .child(skeleton(180.0, 12.0)),
        )
}

fn files_card(selected: Signal<usize>, view_mode: Signal<&'static str>) -> impl IntoElement {
    card()
        .child(section_header(
            "File rows, tiles and inspector",
            "List/grid selection, per-row actions and transfer progress.",
        ))
        .child(
            view()
                .flex_row()
                .gap(px(space::MD))
                .child(
                    view()
                        .flex_col()
                        .gap(px(2.0))
                        .flex_1()
                        .children((0..6).map(move |index| {
                            let (name, glyph, meta) = sample_file(index);
                            file_row(
                                glyph,
                                name,
                                meta,
                                move || selected.get() == index,
                                false,
                                false,
                                move || selected.set(index),
                            )
                        })),
                )
                .child(
                    view()
                        .flex_col()
                        .gap(px(space::SM))
                        .w(px(240.0))
                        .child(
                            text("Inspector")
                                .text_size(px(type_size::SMALL))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(FG),
                        )
                        .child(inspector_field("Selected", move || {
                            sample_file(selected.get()).0
                        }))
                        .child(inspector_field("Size", "2.4 MB"))
                        .child(inspector_field("Modified", "Today, 09:42"))
                        .child(inspector_action(Icon::Download, "Download", || {}))
                        .child(inspector_action(Icon::Share, "Share", || {}))
                        .child(inspector_action(Icon::Trash, "Move to trash", || {})),
                ),
        )
        .child(
            view()
                .flex_row()
                .gap(px(space::SM))
                .flex_wrap()
                .children((0..3).map(move |index| {
                    let (name, glyph, meta) = sample_file(index);
                    file_tile(
                        glyph,
                        name,
                        meta,
                        move || selected.get() == index,
                        false,
                        false,
                        move || selected.set(index),
                    )
                })),
        )
        .child(
            view()
                .flex_col()
                .gap(px(space::SM))
                .child(transfer_item(
                    Icon::Upload,
                    "Mountain.jpg",
                    "2.4 of 4.8 MB · 52%",
                    52.0,
                    false,
                    "Retry upload",
                    || {},
                    || {},
                ))
                .child(download_item(
                    "Q4-report.pdf",
                    "Saved to Downloads/Q4-report.pdf",
                    || {},
                    || {},
                    || {},
                )),
        )
        .child(
            text(move || {
                if view_mode.get() == "grid" {
                    "Grid view selected in the segmented control."
                } else {
                    "List view selected in the segmented control."
                }
            })
            .text_size(px(type_size::SMALL))
            .text_color(MUTED),
        )
}

fn virtualized_card() -> impl IntoElement {
    let rows = 10_000_usize;
    card()
        .child(section_header(
            "Virtualized file list",
            "10,000 rows rendered natively; only visible cells exist and are recycled.",
        ))
        .child(
            view()
                .h(px(260.0))
                .w_full()
                .rounded(px(radius::INSET))
                .border_1()
                .border_color(BORDER)
                .bg(BG_SOFT)
                .p(px(space::SM))
                .child(
                    list(rows, move |at| {
                        let is_folder = move || at.index() % 5 == 0;
                        view()
                            .h(px(ROW_HEIGHT))
                            .px(px(space::MD))
                            .flex_row()
                            .items_center()
                            .gap(px(space::MD))
                            .rounded(px(radius::CONTROL))
                            .hover(|s| s.bg(SURFACE_2))
                            .child(dynamic(move || {
                                if is_folder() {
                                    icon(Icon::Folder, 16.0).text_color(ACCENT).into_element()
                                } else {
                                    icon(Icon::File, 16.0).text_color(MUTED).into_element()
                                }
                            }))
                            .child(
                                text(move || {
                                    if is_folder() {
                                        format!("Folder {:05}", at.index())
                                    } else {
                                        format!("document-{:05}.pdf", at.index())
                                    }
                                })
                                .flex_1()
                                .text_size(px(type_size::BODY))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(FG)
                                .number_of_lines(1),
                            )
                            .child(
                                text(move || {
                                    if is_folder() {
                                        "Folder".to_string()
                                    } else {
                                        format!("{} KB", 120 + (at.index() % 900))
                                    }
                                })
                                .text_size(px(type_size::SMALL))
                                .text_color(MUTED),
                            )
                    })
                    .estimated_item_size(px(ROW_HEIGHT))
                    .row_gap(px(2.0))
                    .flex_1(),
                ),
        )
}

fn overlay_card() -> impl IntoElement {
    card()
        .child(section_header(
            "Overlays and navigation",
            "Command palette, native menus, dialogs, tooltips and status chrome.",
        ))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::MD))
                .flex_wrap()
                .child(button_icon(
                    Icon::Command,
                    "Open command palette",
                    ButtonKind::Secondary,
                    false,
                    shell::open_palette,
                ))
                .child(key_hint("Ctrl / ⌘ K"))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap(px(space::XS))
                        .child(status_pill(Icon::Sync, "Synced just now", Tone::Ok))
                        .child(status_pill(Icon::Lock, "E2EE unlocked", Tone::Accent)),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap(px(space::SM))
                .child(breadcrumb(&["Files", "Documents", "Reports"]))
                .child(icon_button(
                    Icon::Refresh,
                    "Refresh",
                    ButtonKind::Ghost,
                    false,
                    || {},
                )),
        )
}
