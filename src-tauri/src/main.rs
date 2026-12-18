// DNS Explorer as a desktop app: the DNS checker of https://duvoux.net/dns, built from this repository and
// shown in the system's web view, plus the bridge (public/dns/dns-bridge.py built as a standalone executable)
// started by the app on a free port of 127.0.0.1. The page is opened with the bridge's address and token in
// its URL fragment, as when you click the link the bridge prints, so it connects at once and can query any
// DNS server over UDP/TCP 53. Without the bridge the page still works, over DNS-over-HTTPS.
//
// The page gets no access to the native side (no Tauri permissions): it talks to the bridge over HTTP like
// in a browser, and the bridge accepts only this app's origin. The bridge is stopped when the app quits.
//
// Options: the app passes its own command-line arguments to the bridge (e.g. `--quiet`).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::TcpListener;
use std::sync::Mutex;

use tauri::{Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
use tauri_plugin_opener::OpenerExt;
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

struct Bridge(Mutex<Option<CommandChild>>);

/// The app's own pages: tauri://localhost (macOS, Linux) or http://tauri.localhost (Windows)
fn is_app_url(url: &Url) -> bool {
    matches!(url.scheme(), "tauri" | "asset") || url.host_str() == Some("tauri.localhost")
}

/// The page in the system's language: French, Spanish, otherwise English
fn page() -> &'static str {
    let locale = sys_locale::get_locale().unwrap_or_default().to_lowercase();
    if locale.starts_with("fr") {
        "dns.html"
    } else if locale.starts_with("es") {
        "es/dns.html"
    } else {
        "en/dns.html"
    }
}

/// A CA bundle for the bridge's one HTTPS read (MTA-STS policies), in case the OpenSSL bundled in the
/// executable looks for certificates where this system keeps none. Only when SSL_CERT_FILE is not already set.
fn ca_bundle() -> Option<&'static str> {
    if cfg!(windows) || std::env::var_os("SSL_CERT_FILE").is_some() {
        return None;
    }
    [
        "/etc/ssl/cert.pem",                  // macOS, Alpine, Arch
        "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu
        "/etc/pki/tls/certs/ca-bundle.crt",   // Fedora, RHEL
        "/etc/ssl/ca-bundle.pem",             // openSUSE
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file())
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(8794)
}

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let handle = app.handle().clone();
            let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("loading.html".into()))
                .title("DNS Explorer")
                // dark before the page paints (WebKitGTK otherwise shows white on a light desktop)
                .background_color(tauri::webview::Color(10, 10, 10, 255))
                .inner_size(1280.0, 860.0)
                .min_inner_size(800.0, 560.0)
                .on_navigation(move |url| {
                    if is_app_url(url) {
                        return true;
                    }
                    // Links out of the app (RFCs, GitHub, duvoux.net) open in the browser
                    if matches!(url.scheme(), "http" | "https") {
                        let _ = handle.opener().open_url(url.as_str(), None::<&str>);
                    }
                    false
                })
                .build()?;

            let port = free_port().to_string();
            let mut args: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with("-psn_")).collect();
            args.extend(
                ["--port", &port, "--no-default-origin", "--origin", "tauri://localhost", "--origin", "http://tauri.localhost", "--exit-on-stdin-eof"]
                    .map(String::from),
            );
            let mut cmd = app.shell().sidecar("dns-bridge")?.args(args);
            if let Some(ca) = ca_bundle() {
                cmd = cmd.env("SSL_CERT_FILE", ca);
            }
            let (mut rx, child) = cmd.spawn()?;
            app.manage(Bridge(Mutex::new(Some(child))));

            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut log: Vec<String> = Vec::new();
                let mut connected = false;
                while let Some(event) = rx.recv().await {
                    match event {
                        CommandEvent::Stdout(line) | CommandEvent::Stderr(line) => {
                            let line = String::from_utf8_lossy(&line).trim_end().to_string();
                            println!("bridge | {line}");
                            // The bridge prints one link per allowed origin: the first one is enough
                            if !connected {
                                if let Some(i) = line.find("#bridge=") {
                                    if let Ok(url) = window.url().and_then(|u| {
                                        u.join(&format!("/{}{}", page(), &line[i..])).map_err(|e| tauri::Error::Anyhow(e.into()))
                                    }) {
                                        connected = window.navigate(url).is_ok();
                                    }
                                }
                            }
                            log.push(line);
                            if log.len() > 40 {
                                log.remove(0);
                            }
                        }
                        CommandEvent::Terminated(status) => {
                            if !connected {
                                // No bridge: open the page anyway (DNS-over-HTTPS works without one) and say why
                                if let Ok(url) = window.url().and_then(|u| {
                                    u.join(&format!("/{}", page())).map_err(|e| tauri::Error::Anyhow(e.into()))
                                }) {
                                    let _ = window.navigate(url);
                                }
                                handle
                                    .dialog()
                                    .message(format!(
                                        "The bridge stopped (exit code {:?}).\n\n{}\n\nThe checker still works over DNS-over-HTTPS, through \
                                         public resolvers; without the bridge it cannot ask DNS servers over UDP/TCP 53 (trace from the root, \
                                         authoritative servers, your network's resolvers). Options on the app's command line go to the \
                                         bridge, e.g.:\nopen -a \"DNS Explorer\" --args --quiet",
                                        status.code,
                                        log.join("\n")
                                    ))
                                    .kind(MessageDialogKind::Warning)
                                    .title("DNS Explorer")
                                    .show(|_| {});
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building the app");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            if let Some(child) = handle.try_state::<Bridge>().and_then(|b| b.0.lock().ok().and_then(|mut c| c.take())) {
                let _ = child.kill();
            }
        }
    });
}
