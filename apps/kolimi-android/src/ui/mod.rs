//! Phase A0 shell screen: proves the shared NSH design tokens and component
//! kit render on Android. Files, accounts, previews and sync arrive in A2-A5.

use kolimi_nsh_ui::kit::file::download_item;
use kolimi_nsh_ui::kit::prelude::*;
use nsh_core::prelude::*;

pub fn screen() -> impl IntoElement {
    let taps = signal(0_u32);
    let probes = crate::platform::probe_report();

    view()
        .flex_1()
        .bg(BACKGROUND)
        .text_color(FG)
        .child(
            scroll().flex_1().child(
                view()
                    .w_full()
                    .p_safe_area()
                    .px(px(space::LG))
                    .py(px(space::XL))
                    .flex_col()
                    .gap(px(space::LG))
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap(px(space::MD))
                            .child(brand_mark(44.0))
                            .child(
                                view()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        text("Kolimi")
                                            .text_size(px(type_size::TITLE))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(FG),
                                    )
                                    .child(
                                        muted_text("Native Rust for Android · Phase A0"),
                                    ),
                            ),
                    )
                    .child(notice(
                        Tone::Accent,
                        "NSH Rust build · no WebView · no Google Play Services",
                    ))
                    .child(
                        card()
                            .gap(px(space::MD))
                            .child(section_header(
                                "Shared NSH UI",
                                "Design tokens and components from apps/kolimi-nsh-ui rendered on Android.",
                            ))
                            .child(
                                view()
                                    .flex_row()
                                    .flex_wrap()
                                    .gap(px(space::SM))
                                    .child(badge("NSH 0.12", Tone::Accent))
                                    .child(badge("Rust", Tone::Neutral))
                                    .child(badge("AOSP ready", Tone::Ok)),
                            )
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(space::SM))
                                    .child(button(
                                        "Tap test",
                                        ButtonKind::Primary,
                                        false,
                                        move || taps.update(|value| *value += 1),
                                    ))
                                    .child(
                                        text(move || format!("Taps: {}", taps.get()))
                                            .text_size(px(type_size::BODY))
                                            .text_color(MUTED),
                                    ),
                            )
                            .child(progress_bar(38.0_f32))
                            .child(download_item(
                                "shared-ui.aar",
                                "Phase A0 skeleton",
                                || {},
                                || {},
                                || {},
                            )),
                    )
                    .child(
                        card()
                            .gap(px(space::SM))
                            .child(section_header(
                                "Phase A0 probes",
                                "TLS, Android Keystore and JobScheduler exercised on this device.",
                            ))
                            .child(
                                text(format!("TLS: {}", probes.tls))
                                    .text_size(px(type_size::SMALL))
                                    .text_color(FG),
                            )
                            .child(
                                text(format!("Keystore: {}", probes.keystore))
                                    .text_size(px(type_size::SMALL))
                                    .text_color(FG),
                            )
                            .child(
                                text(format!("Sync job: {}", probes.sync_job))
                                    .text_size(px(type_size::SMALL))
                                    .text_color(FG),
                            ),
                    )
                    .child(
                        card()
                            .gap(px(space::SM))
                            .child(section_header(
                                "Phase A0",
                                "Toolchain and packaging proof in GitHub Actions.",
                            ))
                            .child(
                                text("This build proves the Android SDK/NDK and NSH package pipeline, the shared NSH component kit on Android, an APK artifact, a no-GMS scan and an AOSP emulator launch. Accounts, file browsing, previews and sync follow in phases A1-A5.")
                                    .text_size(px(type_size::BODY))
                                    .text_color(MUTED),
                            ),
                    ),
            ),
        )
}
