use super::*;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use std::sync::mpsc::{self, Receiver, TryRecvError};

const TASK: &str = "fixture/services";

fn root() -> Rect {
    Rect::new(0, 0, 100, 30)
}

fn layout() -> LayoutRects {
    layout_for(root(), true, RightPaneMode::Split, ActivePane::Tasks)
}

fn running_model() -> Model {
    let mut model = Model::new(200, true, true);
    model.register_task(TASK.into(), "Services".into(), Vec::new(), false);
    model.set_task_state(TASK, TaskState::Running, None);
    model
}

fn units(count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("unit-{index:02}.service"))
        .collect()
}

fn candidates(names: Vec<String>) -> Vec<ServiceRestartCandidate> {
    use crate::ui::ServiceRestartReason::{
        Both, DeletedExecutableMapping, MissingBusName, Unspecified,
    };
    let reasons = [MissingBusName, DeletedExecutableMapping, Both, Unspecified];
    names
        .into_iter()
        .enumerate()
        .map(|(index, unit)| ServiceRestartCandidate {
            unit,
            reason: reasons[index % reasons.len()],
        })
        .collect()
}

fn open(model: &mut Model, units: Vec<String>) -> Receiver<Vec<String>> {
    let (reply, answer) = mpsc::channel();
    model.open_service_review(TASK.into(), candidates(units), reply);
    answer
}

fn press(
    model: &mut Model,
    key: KeyEvent,
    tx: &Sender<UiControlEvent>,
    quit: DashboardQuitBehavior,
) -> bool {
    handle_key_event(model, key, &layout(), tx, quit)
}

fn press_code(model: &mut Model, code: KeyCode, tx: &Sender<UiControlEvent>) -> bool {
    press(
        model,
        KeyEvent::from(code),
        tx,
        DashboardQuitBehavior::CancelAll,
    )
}

fn ctrl_c() -> KeyEvent {
    KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)
}

fn run_complete(canceled: bool) -> DashboardEvent {
    DashboardEvent::RunComplete {
        success: !canceled,
        canceled,
        had_failures: false,
        completed_at: Instant::now(),
    }
}

/// Cancellation hides the panel but keeps its reply unanswered, so the worker
/// observes cancellation rather than reading an empty reply as a skip.
fn assert_parked(model: &Model, answer: &Receiver<Vec<String>>) {
    assert!(model.service_review.is_none());
    assert_eq!(answer.try_recv(), Err(TryRecvError::Empty));
}

fn rendered_text(model: &Model) -> String {
    let backend = ratatui::backend::TestBackend::new(root().width, root().height);
    let mut terminal = ratatui::Terminal::new(backend).unwrap();
    let layout = layout();
    terminal
        .draw(|frame| draw_dashboard(frame, model, &layout))
        .unwrap();
    let buffer = terminal.backend().buffer();
    buffer
        .content
        .chunks(usize::from(buffer.area.width))
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn service_review_defaults_to_restarting_nothing() {
    let mut model = running_model();
    let answer = open(&mut model, units(3));
    let (tx, rx) = mpsc::channel();
    assert_eq!(model.modal_owner(), ModalOwner::ServiceReview);
    let text = rendered_text(&model);
    assert!(text.contains("Restart services?"), "{text}");
    assert!(text.contains("Selected 0 of 3"), "{text}");
    assert!(text.contains("Reason: missing system bus name"), "{text}");
    assert!(
        text.contains("[ ] unit-00.service  missing system bus name"),
        "{text}"
    );
    assert!(
        text.contains("[ ] unit-01.service  deleted executable file"),
        "{text}"
    );
    assert!(
        text.contains("[ ] unit-02.service  deleted file + missing bus name"),
        "{text}"
    );
    assert!(text.contains("[ ] unit-00.service"), "{text}");
    assert!(!text.contains("[x]"), "{text}");

    assert!(!press_code(&mut model, KeyCode::Enter, &tx));
    assert_eq!(answer.try_recv().unwrap(), Vec::<String>::new());
    assert!(model.service_review.is_none());
    assert_eq!(model.modal_owner(), ModalOwner::None);
    assert!(rx.try_recv().is_err(), "review keys must not emit controls");
}

#[test]
fn multi_select_confirms_chosen_units_in_original_order() {
    let mut model = running_model();
    let answer = open(&mut model, units(4));
    let (tx, rx) = mpsc::channel();
    for code in [
        KeyCode::Down,
        KeyCode::Char(' '),
        KeyCode::End,
        KeyCode::Char('x'),
        KeyCode::Char('k'),
        KeyCode::Up,
        KeyCode::Char('j'),
    ] {
        assert!(!press_code(&mut model, code, &tx));
    }
    let text = rendered_text(&model);
    assert!(text.contains("Selected 2 of 4"), "{text}");
    assert!(text.contains("[x] unit-01.service"), "{text}");
    assert!(text.contains("[x] unit-03.service"), "{text}");
    assert!(!press_code(&mut model, KeyCode::Enter, &tx));
    assert_eq!(
        answer.try_recv().unwrap(),
        vec!["unit-01.service".to_string(), "unit-03.service".to_string()]
    );
    // `k` navigates inside the panel; it must not cancel the selected task.
    assert!(rx.try_recv().is_err());
    assert!(answer.try_recv().is_err(), "exactly one reply");
}

#[test]
fn select_all_none_and_skip_routes() {
    let (tx, _rx) = mpsc::channel();

    let mut model = running_model();
    let answer = open(&mut model, units(3));
    press_code(&mut model, KeyCode::Char('a'), &tx);
    press_code(&mut model, KeyCode::Enter, &tx);
    assert_eq!(answer.try_recv().unwrap(), units(3));

    let mut model = running_model();
    let answer = open(&mut model, units(3));
    press_code(&mut model, KeyCode::Char('a'), &tx);
    press_code(&mut model, KeyCode::Char('n'), &tx);
    press_code(&mut model, KeyCode::Enter, &tx);
    assert!(answer.try_recv().unwrap().is_empty());

    for skip in [KeyCode::Char('s'), KeyCode::Esc] {
        let mut model = running_model();
        let answer = open(&mut model, units(3));
        press_code(&mut model, KeyCode::Char('a'), &tx);
        press_code(&mut model, skip, &tx);
        assert!(answer.try_recv().unwrap().is_empty(), "{skip:?}");
        assert!(model.service_review.is_none());
    }
}

#[test]
fn long_service_lists_scroll_page_and_stay_visible() {
    let mut model = running_model();
    let total = 60;
    let answer = open(&mut model, units(total));
    let (tx, _rx) = mpsc::channel();
    let rows = service_review_geometry(root()).list.height as usize;
    assert!(
        rows >= 3 && rows < total,
        "fixture needs a scrolling list: {rows}"
    );

    let text = rendered_text(&model);
    assert!(text.contains(&format!("↓ {} more", total - rows)), "{text}");
    assert!(
        !text.contains(&format!("unit-{:02}.service", rows)),
        "{text}"
    );

    press_code(&mut model, KeyCode::PageDown, &tx);
    let review = model.service_review.as_ref().unwrap();
    assert_eq!(review.cursor, rows);
    assert!(review.offset <= review.cursor && review.cursor < review.offset + rows);

    press_code(&mut model, KeyCode::End, &tx);
    press_code(&mut model, KeyCode::Char(' '), &tx);
    let text = rendered_text(&model);
    let last = format!("unit-{:02}.service", total - 1);
    assert!(text.contains(&format!("[x] {last}")), "{text}");
    assert!(text.contains(&format!("↑ {} more", total - rows)), "{text}");

    press_code(&mut model, KeyCode::Home, &tx);
    assert_eq!(model.service_review.as_ref().unwrap().offset, 0);
    press_code(&mut model, KeyCode::Enter, &tx);
    assert_eq!(answer.try_recv().unwrap(), vec![last]);
}

#[test]
fn mouse_wheel_and_click_act_only_inside_the_panel() {
    let mut model = running_model();
    model.register_task("fixture/other".into(), "Other".into(), Vec::new(), false);
    let answer = open(&mut model, units(30));
    let layout = layout();
    let geometry = service_review_geometry(root());

    // Outside the panel: the task list underneath must not react.
    handle_mouse_event(
        &mut model,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 0,
            row: layout.tasks_inner.y + 1,
            modifiers: KeyModifiers::NONE,
        },
        &layout,
    );
    assert_eq!(model.selected_task, 0);

    for _ in 0..3 {
        handle_mouse_event(
            &mut model,
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: geometry.list.x + 1,
                row: geometry.list.y,
                modifiers: KeyModifiers::NONE,
            },
            &layout,
        );
    }
    assert_eq!(model.service_review.as_ref().unwrap().cursor, 3);

    handle_mouse_event(
        &mut model,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: geometry.list.x + 2,
            row: geometry.list.y + 1,
            modifiers: KeyModifiers::NONE,
        },
        &layout,
    );
    let review = model.service_review.as_ref().unwrap();
    let clicked = review.offset + 1;
    assert_eq!(review.cursor, clicked);
    assert!(review.selected[clicked]);
    model.resolve_service_review(true);
    assert_eq!(
        answer.try_recv().unwrap(),
        vec![format!("unit-{clicked:02}.service")]
    );
}

#[test]
fn q_hides_review_unanswered_cancels_all_and_exits_when_the_run_completes() {
    for timeout in [None, Some(Duration::from_secs(180))] {
        let mut model = running_model();
        let answer = open(&mut model, units(2));
        let (tx, rx) = mpsc::channel();
        press_code(&mut model, KeyCode::Char('a'), &tx);
        assert!(!press_code(&mut model, KeyCode::Char('q'), &tx));
        assert_parked(&model, &answer);
        assert!(matches!(rx.try_recv(), Ok(UiControlEvent::CancelAll)));
        assert!(rx.try_recv().is_err());
        assert!(model.quit_requested && model.cancel_requested);
        assert_eq!(run_completion_style(&model).0, " cancelling ");
        // Frames before completion keep the reply unanswered.
        assert!(!reconcile_frame(
            &mut model,
            timeout,
            true,
            false,
            Instant::now()
        ));
        assert_eq!(answer.try_recv(), Err(TryRecvError::Empty));

        assert!(matches!(
            apply_dashboard_event(&mut model, run_complete(true), timeout),
            EventDisposition::Exit
        ));
        assert!(model.restart_review.is_none(), "{timeout:?}");
        assert_eq!(answer.try_recv(), Err(TryRecvError::Disconnected));
    }
}

#[test]
fn repeated_quit_while_cancel_pending_leaves_without_resending() {
    for repeat in [
        KeyEvent::from(KeyCode::Char('q')),
        KeyEvent::from(KeyCode::Char('Q')),
        ctrl_c(),
    ] {
        let mut model = running_model();
        let (tx, rx) = mpsc::channel();
        assert!(!press_code(&mut model, KeyCode::Char('q'), &tx));
        let footer = render_footer_lines(&model, 120)
            .into_iter()
            .flat_map(|line| line.spans.into_iter().map(|span| span.content.into_owned()))
            .collect::<String>();
        assert!(footer.contains("leave now"), "{footer}");
        assert!(
            press(&mut model, repeat, &tx, DashboardQuitBehavior::CancelAll),
            "{repeat:?}"
        );
        assert!(matches!(rx.try_recv(), Ok(UiControlEvent::CancelAll)));
        assert!(rx.try_recv().is_err(), "cancel-all is sent once");
    }
}

#[test]
fn control_c_hides_review_unanswered_and_closes_after_completion() {
    let mut model = running_model();
    let answer = open(&mut model, units(2));
    let (tx, rx) = mpsc::channel();
    press_code(&mut model, KeyCode::Char('a'), &tx);
    assert!(!press(
        &mut model,
        ctrl_c(),
        &tx,
        DashboardQuitBehavior::Detach
    ));
    assert_parked(&model, &answer);
    assert!(matches!(rx.try_recv(), Ok(UiControlEvent::CancelAll)));
    assert!(matches!(
        apply_dashboard_event(&mut model, run_complete(true), None),
        EventDisposition::Exit
    ));
    assert_eq!(answer.try_recv(), Err(TryRecvError::Disconnected));

    // After completion Ctrl+C closes the review instead of doing nothing.
    let mut model = running_model();
    assert!(matches!(
        apply_dashboard_event(&mut model, run_complete(false), None),
        EventDisposition::Continue
    ));
    assert!(press(
        &mut model,
        ctrl_c(),
        &tx,
        DashboardQuitBehavior::CancelAll
    ));
    assert!(rx.try_recv().is_err());
}

#[test]
fn detach_quit_declines_review_and_leaves_immediately() {
    let mut model = running_model();
    let answer = open(&mut model, units(2));
    let (tx, rx) = mpsc::channel();
    assert!(press(
        &mut model,
        KeyEvent::from(KeyCode::Char('q')),
        &tx,
        DashboardQuitBehavior::Detach
    ));
    assert!(answer.try_recv().unwrap().is_empty());
    assert!(rx.try_recv().is_err());
}

#[test]
fn upper_k_hides_review_unanswered_and_cancels_all_without_quitting() {
    let mut model = running_model();
    let answer = open(&mut model, units(2));
    let (tx, rx) = mpsc::channel();
    assert!(!press_code(&mut model, KeyCode::Char('K'), &tx));
    assert_parked(&model, &answer);
    assert!(matches!(rx.try_recv(), Ok(UiControlEvent::CancelAll)));
    assert!(model.cancel_requested && !model.quit_requested);
    assert_eq!(run_completion_style(&model).0, " cancelling ");
    assert!(!press_code(&mut model, KeyCode::Char('K'), &tx));
    assert!(rx.try_recv().is_err(), "cancel-all is sent once");
    assert!(matches!(
        apply_dashboard_event(&mut model, run_complete(true), None),
        EventDisposition::Continue
    ));
    assert_eq!(answer.try_recv(), Err(TryRecvError::Disconnected));
}

#[test]
fn upper_k_then_q_quits_on_completion_without_resending_cancel() {
    let mut model = running_model();
    let answer = open(&mut model, units(2));
    let (tx, rx) = mpsc::channel();
    assert!(!press_code(&mut model, KeyCode::Char('K'), &tx));
    assert!(!press_code(&mut model, KeyCode::Char('q'), &tx));
    assert!(matches!(rx.try_recv(), Ok(UiControlEvent::CancelAll)));
    assert!(rx.try_recv().is_err(), "cancel-all is sent once");
    assert!(model.quit_requested);
    assert_parked(&model, &answer);
    assert!(matches!(
        apply_dashboard_event(&mut model, run_complete(true), None),
        EventDisposition::Exit
    ));
}

#[test]
fn skip_answers_at_once_while_cancel_waits_for_the_worker() {
    let (tx, _rx) = mpsc::channel();
    let mut model = running_model();
    let answer = open(&mut model, units(2));
    press_code(&mut model, KeyCode::Char('s'), &tx);
    assert_eq!(answer.try_recv(), Ok(Vec::new()));

    let mut model = running_model();
    let answer = open(&mut model, units(2));
    press_code(&mut model, KeyCode::Char('q'), &tx);
    assert_parked(&model, &answer);
    // The requesting task ending releases the held reply.
    model.set_task_state(TASK, TaskState::Canceled, None);
    assert_eq!(answer.try_recv(), Err(TryRecvError::Disconnected));
}

#[test]
fn normal_completion_review_is_preserved_without_a_quit_request() {
    let mut model = running_model();
    assert!(matches!(
        apply_dashboard_event(&mut model, run_complete(false), None),
        EventDisposition::Continue
    ));
    assert_eq!(model.run_complete, Some(true));

    let mut model = running_model();
    assert!(matches!(
        apply_dashboard_event(
            &mut model,
            run_complete(false),
            Some(Duration::from_secs(60))
        ),
        EventDisposition::Continue
    ));
    assert!(model.restart_review.is_some());
}

#[test]
fn external_completion_cancellation_and_task_end_dismiss_stale_panels() {
    // Run completion.
    let mut model = running_model();
    let answer = open(&mut model, units(2));
    model.service_review.as_mut().unwrap().set_all(true);
    apply_dashboard_event(&mut model, run_complete(false), None);
    assert!(answer.try_recv().unwrap().is_empty());
    assert!(model.service_review.is_none());

    // Another task ending leaves the panel; the requesting task ending clears it.
    let mut model = running_model();
    model.register_task("fixture/other".into(), "Other".into(), Vec::new(), false);
    let answer = open(&mut model, units(2));
    apply_dashboard_event(
        &mut model,
        DashboardEvent::TaskStateChanged {
            id: "fixture/other".into(),
            state: TaskState::Completed,
            detail: None,
            presentation: None,
        },
        None,
    );
    assert!(model.service_review.is_some());
    apply_dashboard_event(
        &mut model,
        DashboardEvent::TaskStateChanged {
            id: TASK.into(),
            state: TaskState::Canceled,
            detail: None,
            presentation: None,
        },
        None,
    );
    assert!(answer.try_recv().unwrap().is_empty());
    assert!(model.service_review.is_none());

    // Process-wide cancellation (for example a signal) observed per frame
    // hides the panel without answering; the worker observes cancellation.
    let mut model = running_model();
    let answer = open(&mut model, units(2));
    assert!(!reconcile_frame(
        &mut model,
        None,
        false,
        false,
        Instant::now()
    ));
    assert!(model.service_review.is_some());
    assert!(!reconcile_frame(
        &mut model,
        None,
        true,
        false,
        Instant::now()
    ));
    assert_parked(&model, &answer);
    apply_dashboard_event(&mut model, run_complete(true), None);
    assert_eq!(answer.try_recv(), Err(TryRecvError::Disconnected));

    // UiDone closes the dashboard; the loop's exit path declines anything left.
    let mut model = running_model();
    let answer = open(&mut model, units(2));
    assert!(matches!(
        apply_dashboard_event(&mut model, DashboardEvent::UiDone, None),
        EventDisposition::Exit
    ));
    model.dismiss_service_review();
    assert!(answer.try_recv().unwrap().is_empty());
}

#[test]
fn moot_or_superseded_requests_are_declined_once() {
    let mut model = running_model();
    let empty = open(&mut model, Vec::new());
    assert!(empty.try_recv().unwrap().is_empty());
    assert!(model.service_review.is_none());

    let first = open(&mut model, units(2));
    let second = open(&mut model, units(3));
    assert!(first.try_recv().unwrap().is_empty());
    assert_eq!(model.service_review.as_ref().unwrap().units.len(), 3);
    model.resolve_service_review(true);
    assert!(second.try_recv().unwrap().is_empty());

    let mut model = running_model();
    model.cancel_requested = true;
    let late = open(&mut model, units(2));
    assert_parked(&model, &late);

    let mut model = running_model();
    model.set_task_state(TASK, TaskState::Failed, None);
    let late = open(&mut model, units(2));
    assert!(late.try_recv().unwrap().is_empty());
    assert!(model.service_review.is_none());
}

fn prompt_and_services_model() -> Model {
    let mut model = Model::new(200, true, true);
    model.register_task("fixture/prompt".into(), "Prompt".into(), Vec::new(), true);
    model.set_task_state("fixture/prompt", TaskState::Running, None);
    model.set_task_input_state("fixture/prompt", true);
    model.register_task(TASK.into(), "Services".into(), Vec::new(), false);
    model.set_task_state(TASK, TaskState::Running, None);
    model
}

#[test]
fn an_active_prompt_keeps_input_until_answered_then_the_review_takes_over() {
    let mut model = prompt_and_services_model();
    model.set_prompt_request("fixture/prompt".into(), 3, "Continue?".into());
    let answer = open(&mut model, units(2));
    let (tx, rx) = mpsc::channel();
    let prompt_owner = ModalOwner::Prompt("fixture/prompt".into(), 3);

    assert_eq!(model.modal_owner(), prompt_owner);
    let text = rendered_text(&model);
    assert!(text.contains("Continue?"), "{text}");
    assert!(!text.contains("Restart services?"), "{text}");
    let list = service_review_geometry(root()).list;
    handle_mouse_event(
        &mut model,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: list.x + 2,
            row: list.y,
            modifiers: KeyModifiers::NONE,
        },
        &layout(),
    );
    for code in [KeyCode::Char('x'), KeyCode::Char('a'), KeyCode::Enter] {
        press_code(&mut model, code, &tx);
    }
    assert!(matches!(
        rx.try_recv(),
        Ok(UiControlEvent::SendStdin { id, generation: 3, line })
            if id == "fixture/prompt" && line == "xa"
    ));
    assert_eq!(answer.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(model.service_review.as_ref().unwrap().selected_count(), 0);

    assert_eq!(model.modal_owner(), ModalOwner::ServiceReview);
    assert!(rendered_text(&model).contains("Restart services?"));
    press_code(&mut model, KeyCode::Char('x'), &tx);
    press_code(&mut model, KeyCode::Enter, &tx);
    assert_eq!(
        answer.try_recv().unwrap(),
        vec!["unit-00.service".to_string()]
    );
}

#[test]
fn ordinary_prompts_wait_behind_the_review_and_keep_their_input() {
    let mut model = prompt_and_services_model();
    let answer = open(&mut model, units(2));
    model.set_prompt_request("fixture/prompt".into(), 3, "Continue?".into());
    let (tx, rx) = mpsc::channel();

    assert_eq!(model.modal_owner(), ModalOwner::ServiceReview);
    let text = rendered_text(&model);
    assert!(text.contains("Restart services?"), "{text}");
    press_code(&mut model, KeyCode::Char('x'), &tx);
    assert_eq!(model.prompt_edit.as_ref().unwrap().buffer, "");
    press_code(&mut model, KeyCode::Enter, &tx);
    assert_eq!(
        answer.try_recv().unwrap(),
        vec!["unit-00.service".to_string()]
    );
    assert!(rx.try_recv().is_err());

    assert_eq!(
        model.modal_owner(),
        ModalOwner::Prompt("fixture/prompt".into(), 3)
    );
    for code in [KeyCode::Char('y'), KeyCode::Char('q'), KeyCode::Enter] {
        press_code(&mut model, code, &tx);
    }
    assert!(matches!(
        rx.try_recv(),
        Ok(UiControlEvent::SendStdin { id, generation: 3, line })
            if id == "fixture/prompt" && line == "yq"
    ));
}

#[test]
fn help_opens_over_the_review_without_answering_it() {
    let mut model = running_model();
    let answer = open(&mut model, units(2));
    let (tx, _rx) = mpsc::channel();
    press_code(&mut model, KeyCode::Char('?'), &tx);
    assert_eq!(model.modal_owner(), ModalOwner::Help);
    press_code(&mut model, KeyCode::Esc, &tx);
    assert_eq!(model.modal_owner(), ModalOwner::ServiceReview);
    assert!(
        answer.try_recv().is_err(),
        "help must not answer the review"
    );
}

#[test]
fn transport_delivers_review_for_unregistered_task_alongside_logs() {
    let (sender, receiver) = crate::ui::dashboard_channel(64, &[TASK.to_string()]);
    let (reply, answer) = mpsc::channel();
    sender
        .send(DashboardEvent::LogLine(LogRecord {
            report_version_change: None,
            ts_unix_ms: 1,
            task_id: TASK.into(),
            level: LogLevel::Info,
            stream: LogStream::Stdout,
            line: "unit-00.service uses an updated library".into(),
        }))
        .unwrap();
    sender
        .send(DashboardEvent::ServiceRestartRequested {
            id: TASK.into(),
            units: candidates(units(2)),
            reply,
        })
        .unwrap();
    sender
        .send(DashboardEvent::TaskRegistered {
            id: TASK.into(),
            label: "Services".into(),
            category: "system".into(),
            depends_on: Vec::new(),
            accepts_input: false,
        })
        .unwrap();

    let mut model = Model::new(200, true, true);
    while let Ok(event) = receiver.try_recv() {
        assert!(matches!(
            apply_dashboard_event(&mut model, event, None),
            EventDisposition::Continue
        ));
    }
    assert_eq!(model.modal_owner(), ModalOwner::ServiceReview);
    assert_eq!(model.tasks[TASK].logs.len(), 1, "task log still delivered");
    let (tx, _rx) = mpsc::channel();
    press_code(&mut model, KeyCode::Char(' '), &tx);
    press_code(&mut model, KeyCode::Enter, &tx);
    assert_eq!(answer.recv().unwrap(), vec!["unit-00.service".to_string()]);

    // Dropping the receiver with a request still queued never strands the
    // backend: its reply channel disconnects.
    let (reply, answer) = mpsc::channel();
    sender
        .send(DashboardEvent::ServiceRestartRequested {
            id: TASK.into(),
            units: candidates(units(1)),
            reply,
        })
        .unwrap();
    drop(receiver);
    assert!(answer.recv().is_err());
}

#[test]
fn plain_frontend_declines_service_restart_requests() {
    let (sender, receiver) = crate::ui::dashboard_channel(64, &[TASK.to_string()]);
    let (control_tx, _control_rx) = mpsc::channel();
    let handle = crate::ui::UiModeResolved::Plain
        .spawn_ui_thread(
            receiver,
            control_tx,
            DashboardQuitBehavior::CancelAll,
            MouseRowStride::Auto,
            true,
            64,
            64,
            false,
            None,
        )
        .unwrap()
        .unwrap();
    let (reply, answer) = mpsc::channel();
    sender
        .send(DashboardEvent::ServiceRestartRequested {
            id: TASK.into(),
            units: candidates(units(2)),
            reply,
        })
        .unwrap();
    assert_eq!(
        answer.recv_timeout(Duration::from_secs(10)).unwrap(),
        Vec::<String>::new()
    );
    sender.send(DashboardEvent::UiDone).unwrap();
    handle.join().unwrap().unwrap();
}
