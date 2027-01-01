//! Mobile NSH UI: onboarding, tabbed shell, files browser and settings.

mod onboarding;
mod shell;

use nsh_core::prelude::*;

use kolimi_nsh_ui::kit::prelude::*;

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
            let message = ui.with(|state| state.notice.clone());
            let error = ui.with(|state| state.notice_error);
            let tone = if error { Tone::Danger } else { Tone::Accent };
            notice(tone, message)
        },
    )
    .otherwise(|| view())
}
