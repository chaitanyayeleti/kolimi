//! Mobile NSH UI: onboarding, tabbed shell, files browser, previews and
//! settings.

mod files;
mod onboarding;
mod pages;
mod shell;
mod transfers;

use nsh_core::prelude::*;

use kolimi_nsh_ui::material::prelude::*;

use crate::store;

pub fn screen() -> impl IntoElement {
    store::init();
    view().flex_1().bg(BACKGROUND).text_color(FG).child(
        when(
            move || store::settings().with(|settings| settings.accounts.is_empty()),
            onboarding::screen,
        )
        .otherwise(shell::screen),
    )
}

pub(crate) fn notice_bar() -> impl IntoElement {
    let ui = store::ui_state();
    when(
        move || !ui.with(|state| state.notice.is_empty()),
        move || {
            notice(
                move || {
                    if ui.with(|state| state.notice_error) {
                        Tone::Danger
                    } else {
                        Tone::Accent
                    }
                },
                move || ui.with(|state| state.notice.clone()),
            )
        },
    )
    .otherwise(view)
}
