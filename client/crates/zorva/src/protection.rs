use iced::widget::{Column, button, column, row, text};
use zorva_ipc::LocalServiceClient;

use crate::Message;

/// Protection details accessible after local authorization.
#[derive(Debug, Clone, Copy)]
pub enum ProtectionView {
    /// Recent protection events.
    Events,
    /// Quarantined files.
    Quarantine,
    /// Custom allow and block rules.
    Rules,
}

impl ProtectionView {
    fn title(self) -> &'static str {
        match self {
            Self::Events => "Recent events",
            Self::Quarantine => "Quarantine",
            Self::Rules => "Custom rules",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) enum ProtectionDetails {
    #[default]
    Closed,
    Loading(ProtectionView),
    Loaded(ProtectionView, Result<Vec<String>, String>),
}

impl ProtectionDetails {
    pub(crate) fn view(&self) -> Column<'_, Message> {
        let ready = !matches!(self, Self::Loading(_));
        let mut content = column![
            row![
                button("Recent events").on_press_maybe(
                    ready.then_some(Message::OpenProtection(ProtectionView::Events))
                ),
                button("Quarantine").on_press_maybe(
                    ready.then_some(Message::OpenProtection(ProtectionView::Quarantine))
                ),
                button("Custom rules").on_press_maybe(
                    ready.then_some(Message::OpenProtection(ProtectionView::Rules))
                ),
            ]
            .spacing(8)
        ]
        .spacing(8);
        match self {
            Self::Closed => {}
            Self::Loading(view) => {
                content = content.push(text(format!("Loading {}…", view.title())));
            }
            Self::Loaded(view, result) => {
                content = content.push(
                    row![
                        text(view.title()).size(18),
                        button("Close details").on_press(Message::CloseProtection),
                    ]
                    .spacing(8),
                );
                match result {
                    Ok(entries) if entries.is_empty() => {
                        content = content.push(text("No entries."));
                    }
                    Ok(entries) => {
                        for entry in entries {
                            content = content.push(text(entry.as_str()));
                        }
                    }
                    Err(error) => content = content.push(text(error.as_str())),
                }
            }
        }
        content
    }
}

pub(crate) async fn fetch(
    service_url: String,
    view: ProtectionView,
) -> Result<Vec<String>, String> {
    let client = LocalServiceClient::new(service_url).map_err(|error| error.to_string())?;
    match view {
        ProtectionView::Events => client.protection_events(50).await.map(|events| {
            events
                .into_iter()
                .map(|event| {
                    let mut line =
                        format!("{:?} · {}\n{}", event.severity, event.summary, event.target);
                    if let Some(hash) = event.file_sha256 {
                        line.push_str("\nFile SHA-256: ");
                        line.push_str(&hash);
                    }
                    if let Some(ip) = event.network_src_ip {
                        line.push_str("\nDNS source IP: ");
                        line.push_str(&ip.to_string());
                    }
                    line
                })
                .collect()
        }),
        ProtectionView::Quarantine => client.protection_quarantine().await.map(|entries| {
            entries
                .into_iter()
                .map(|entry| {
                    format!(
                        "{}\n{} · {} bytes",
                        entry.original_path, entry.rule_name, entry.file_size
                    )
                })
                .collect()
        }),
        ProtectionView::Rules => client.protection_rules().await.map(|rules| {
            rules
                .into_iter()
                .map(|rule| format!("{:?} {:?} · {}", rule.action, rule.kind, rule.value))
                .collect()
        }),
    }
    .map_err(|error| error.to_string())
}
