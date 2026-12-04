//! Stateless presentation for the Windows WSL discovery owner.

use ag_wsl_windows::DiscoveryObservation;
use egui;

/// Borrowed display state supplied by the existing discovery owner.
///
/// The owner retains the first-query failure diagnostic. A successful first
/// query with an incomplete second query is represented by the observation.
#[derive(Clone, Copy)]
pub enum DiscoveryView<'a> {
    Unobserved,
    Loading,
    Observed(&'a DiscoveryObservation),
    Unavailable,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryAction {
    Refresh,
    Cancel,
}

const REFRESH: &str = "Обновить список";
const CANCEL: &str = "Отменить";
const UNOBSERVED: &str = "Список дистрибутивов WSL ещё не получен.";
const LOADING: &str = "Поиск дистрибутивов WSL…";
const EMPTY: &str = "Дистрибутивы WSL не найдены.";
const UNAVAILABLE: &str = "WSL недоступна.";
const FAILED: &str = "Не удалось получить список дистрибутивов WSL.";
const CANCELLED: &str = "Поиск дистрибутивов WSL отменён.";
const PARTIAL: &str = "Не удалось проверить, какие дистрибутивы запущены.";

/// Draw discovery using the surrounding egui style and report a user action.
///
/// Refresh and cancel requests belong to the caller; this section owns no
/// query, worker, persistent state or cancellation token.
pub fn show_discovery(
    ui: &mut egui::Ui,
    view: DiscoveryView<'_>,
    on_action: impl FnOnce(DiscoveryAction),
) {
    ui.add_space(12.0);
    ui.label(egui::RichText::new("WSL").size(15.0).strong());
    ui.separator();

    let loading = matches!(view, DiscoveryView::Loading);
    let (label, action) = if loading {
        (CANCEL, DiscoveryAction::Cancel)
    } else {
        (REFRESH, DiscoveryAction::Refresh)
    };
    if ui.button(label).clicked() {
        on_action(action);
        ui.ctx().request_repaint();
    }

    match view {
        DiscoveryView::Unobserved => { ui.label(UNOBSERVED); }
        DiscoveryView::Loading => {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(14.0));
                ui.label(LOADING);
            });
        }
        DiscoveryView::Unavailable => {
            ui.label(UNAVAILABLE);
        }
        DiscoveryView::Failed => {
            ui.label(FAILED);
        }
        DiscoveryView::Cancelled => {
            ui.label(CANCELLED);
        }
        DiscoveryView::Observed(observation) => {
            if observation.error.is_some() {
                ui.label(PARTIAL);
            } else if observation.registrations.is_empty() {
                ui.label(EMPTY);
            }
            for (index, registration) in observation.registrations.iter().enumerate() {
                if index > 0 {
                    ui.separator();
                }
                let state = match registration.running {
                    Some(true) => "Запущен",
                    Some(false) => "Остановлен",
                    None => "Состояние запуска не подтверждено",
                };
                ui.label(format!("{}: {state}", registration.name));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ag_wsl_windows::Registration;
    use egui::{Context, Event, FullOutput, Pos2, RawInput, Rect, vec2};

    fn frame(
        ctx: &Context,
        view: DiscoveryView<'_>,
        events: Vec<Event>,
        actions: &mut Vec<DiscoveryAction>,
    ) -> FullOutput {
        render_frame(ctx, events, |ui| show_discovery(ui, view, |action| actions.push(action)))
    }

    fn render_frame(
        ctx: &Context,
        events: Vec<Event>,
        draw: impl FnMut(&mut egui::Ui),
    ) -> FullOutput {
        let mut output = ctx.run_ui(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(640.0, 480.0))),
                events,
                ..Default::default()
            },
            draw,
        );
        // Headless tests inspect shapes and input, and have no texture renderer.
        output.textures_delta.clear();
        output
    }

    fn collect(shape: &egui::epaint::Shape, texts: &mut Vec<(String, Pos2)>) {
        match shape {
            egui::epaint::Shape::Text(text) => {
                texts.push((text.galley.job.text.clone(), text.pos + text.galley.rect.center().to_vec2()));
            }
            egui::epaint::Shape::Vec(shapes) => {
                for shape in shapes { collect(shape, texts); }
            }
            _ => {}
        }
    }

    fn text_positions(output: &FullOutput) -> Vec<(String, Pos2)> {
        let mut texts = Vec::new();
        for shape in &output.shapes { collect(&shape.shape, &mut texts); }
        texts
    }

    fn labels(view: DiscoveryView<'_>) -> Vec<String> {
        let mut actions = Vec::new();
        let output = frame(&Context::default(), view, Vec::new(), &mut actions);
        assert!(actions.is_empty());
        text_positions(&output).into_iter().map(|(text, _)| text).collect()
    }

    fn registration(name: &str, running: Option<bool>) -> Registration {
        Registration { name: name.into(), running }
    }

    #[test]
    fn states_draw_distinct_meaningful_labels_and_only_their_action() {
        let empty = DiscoveryObservation { registrations: Vec::new(), error: None };
        let incomplete = DiscoveryObservation {
            registrations: Vec::new(),
            error: Some("private fixture diagnostic".into()),
        };
        for (view, status, action) in [
            (DiscoveryView::Unobserved, UNOBSERVED, REFRESH),
            (DiscoveryView::Loading, LOADING, CANCEL),
            (DiscoveryView::Unavailable, UNAVAILABLE, REFRESH),
            (DiscoveryView::Failed, FAILED, REFRESH),
            (DiscoveryView::Cancelled, CANCELLED, REFRESH),
            (DiscoveryView::Observed(&empty), EMPTY, REFRESH),
            (DiscoveryView::Observed(&incomplete), PARTIAL, REFRESH),
        ] {
            assert_eq!(labels(view), ["WSL", action, status]);
        }
    }

    #[test]
    fn observed_rows_keep_owner_order_and_running_states() {
        let observation = DiscoveryObservation {
            registrations: vec![
                registration("Синтетический B", Some(true)),
                registration("Fixture A", Some(false)),
            ],
            error: None,
        };
        assert_eq!(labels(DiscoveryView::Observed(&observation)), [
            "WSL", REFRESH, "Синтетический B: Запущен", "Fixture A: Остановлен",
        ]);
        let partial = DiscoveryObservation {
            registrations: vec![registration("Синтетический B", None)],
            error: Some("private fixture diagnostic".into()),
        };
        assert_eq!(labels(DiscoveryView::Observed(&partial)), [
            "WSL", REFRESH, PARTIAL, "Синтетический B: Состояние запуска не подтверждено",
        ]);
    }

    #[test]
    fn buttons_emit_typed_actions_on_click() {
        for (view, label, expected) in [
            (DiscoveryView::Unobserved, REFRESH, DiscoveryAction::Refresh),
            (DiscoveryView::Loading, CANCEL, DiscoveryAction::Cancel),
        ] {
            let ctx = Context::default();
            let mut actions = Vec::new();
            let output = frame(&ctx, view, Vec::new(), &mut actions);
            let (_, position) = text_positions(&output)
                .into_iter().find(|(text, _)| text == label).unwrap();
            for pressed in [true, false] {
                let _ = frame(&ctx, view, vec![
                    Event::PointerMoved(position),
                    Event::PointerButton {
                        pos: position, button: egui::PointerButton::Primary,
                        pressed, modifiers: egui::Modifiers::NONE,
                    },
                ], &mut actions);
            }
            assert_eq!(actions, [expected]);
        }
    }
}
