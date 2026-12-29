//! Browser-assisted device pairing approval page (`/pair#code=…`).

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::Logo;
use crate::components::ErrorText;

fn code_from_fragment() -> String {
    let Some(hash) = web_sys::window().and_then(|window| window.location().hash().ok()) else {
        return String::new();
    };
    hash.trim_start_matches('#')
        .split('&')
        .find_map(|part| part.strip_prefix("code="))
        .map(|value| {
            js_sys::decode_uri_component(value)
                .ok()
                .map(|decoded| decoded.as_string().unwrap_or_default())
                .unwrap_or_else(|| value.to_string())
        })
        .unwrap_or_default()
}

#[component]
pub fn PairApp() -> impl IntoView {
    let code = RwSignal::new(code_from_fragment());
    let signed_in = RwSignal::new(false);
    let checked = RwSignal::new(false);
    let meta = RwSignal::new(Option::<serde_json::Value>::None);
    let approved = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());

    let check_access = move || {
        let code_value = code.get_untracked();
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            match api::get("/api/me").await {
                Ok(me) if me.status == 200 => {
                    signed_in.set(true);
                    if code_value.trim().is_empty() {
                        busy.set(false);
                        return;
                    }
                    match api::send_json(
                        "POST",
                        "/api/pair/lookup",
                        &json!({ "code": code_value.trim() }),
                    )
                    .await
                    {
                        Ok(response) if response.status == 200 => meta.set(Some(response.body)),
                        Ok(response) if response.status == 401 => {
                            signed_in.set(false);
                            error.set("Your browser session expired. Sign in again.".into());
                        }
                        Ok(response) => {
                            meta.set(None);
                            error.set(
                                response
                                    .error()
                                    .unwrap_or("No matching pairing request — check the code and try again")
                                    .to_string(),
                            );
                        }
                        Err(message) => error.set(message),
                    }
                }
                _ => signed_in.set(false),
            }
            checked.set(true);
            busy.set(false);
        });
    };

    Effect::new(move |_| {
        check_access();
    });

    let approve = move |ev: ev::MouseEvent| {
        ev.prevent_default();
        let code_value = code.get_untracked();
        if code_value.trim().is_empty() || busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(String::new());
        spawn_local(async move {
            match api::send_json(
                "POST",
                "/api/pair/approve",
                &json!({ "code": code_value.trim() }),
            )
            .await
            {
                Ok(response) if response.status == 204 => approved.set(true),
                Ok(response) => error.set(
                    response
                        .error()
                        .unwrap_or("Could not approve this device")
                        .to_string(),
                ),
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };

    let submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        check_access();
    };

    let request_code = move |_| check_access();

    view! {
        <div class="login-wrap">
            <form class="card login" on:submit=submit>
                <div class="hero">
                    <Logo/>
                    <h2>{move || if approved.get() { "Device paired" } else { "Pair a device" }}</h2>
                    <p class="muted">
                        {move || {
                            if approved.get() {
                                "The new device now has its own scoped app password. You can close this tab."
                            } else {
                                "Approve the sign-in code shown by Kolimi Desktop or another native client."
                            }
                        }}
                    </p>
                </div>
                <Show when=move || !approved.get()>
                    <label>
                        "Pairing code"
                        <input
                            type="text"
                            autocomplete="off"
                            autocapitalize="characters"
                            spellcheck="false"
                            placeholder="XXXX-XXXX"
                            prop:value=move || code.get()
                            on:input=move |ev| code.set(event_target_value(&ev))
                        />
                    </label>
                    <Show when=move || !signed_in.get() && checked.get()>
                        <p class="muted">"Sign in to Kolimi in this browser first, then approve the code."</p>
                        <a class="button" href="/app/">"Open Kolimi sign in"</a>
                    </Show>
                    <Show when=move || signed_in.get()>
                        <Show when=move || meta.get().is_some()>
                            <div class="notice">
                                <p>
                                    "Approve "
                                    <strong>{move || meta.get().and_then(|m| m["device_name"].as_str().map(str::to_string)).unwrap_or_default()}</strong>
                                    " for "
                                    <strong>{move || meta.get().and_then(|m| m["username"].as_str().map(str::to_string)).unwrap_or_default()}</strong>
                                </p>
                            </div>
                            <button class="primary" type="button" disabled=move || busy.get() on:click=approve>
                                {move || if busy.get() { "Approving…" } else { "Approve device" }}
                            </button>
                        </Show>
                    </Show>
                    <button class="secondary" type="button" disabled=move || busy.get() on:click=request_code>
                        "Check code and sign-in"
                    </button>
                </Show>
                <ErrorText message=error/>
            </form>
        </div>
    }
}
