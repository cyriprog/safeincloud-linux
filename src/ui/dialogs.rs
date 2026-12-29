//! Asynchronous, session-guarded native credential dialogs.
use crate::{
    i18n::tr,
    passwords::{self, Mode, Options},
    vault::{AttachmentEdit, Card, Field, MAX_ATTACHMENT},
};
use gtk::{glib, prelude::*};
use std::{cell::RefCell, io::Read, rc::Rc};
use zeroize::{Zeroize, Zeroizing};

pub type Guard = Rc<dyn Fn() -> bool>;
pub type CopyCallback = Rc<dyn Fn(&str)>;
pub type SaveCallback =
    Rc<dyn Fn(String, Vec<Field>, String, Vec<AttachmentEdit>) -> anyhow::Result<()>>;

fn stage_attachment(
    edits: &RefCell<Vec<Option<AttachmentEdit>>>,
    edit: AttachmentEdit,
) -> anyhow::Result<usize> {
    let size = |edit: &AttachmentEdit| match edit {
        AttachmentEdit::Add { data, .. } | AttachmentEdit::Replace { data, .. } => data.len(),
        AttachmentEdit::Remove { .. } => 0,
    };
    let mut edits = edits.borrow_mut();
    let total = edits
        .iter()
        .flatten()
        .try_fold(size(&edit), |total, edit| total.checked_add(size(edit)));
    anyhow::ensure!(
        total.is_some_and(|total| total <= MAX_ATTACHMENT),
        "{}",
        tr("Attachment exceeds the size limit.")
    );
    let index = edits.len();
    edits.push(Some(edit));
    Ok(index)
}

fn attachment_error(parent: &gtk::Window, error: &anyhow::Error) {
    let message = tr("Cannot import attachment: {error}").replace("{error}", &format!("{error:#}"));
    let dialog = gtk::MessageDialog::builder()
        .transient_for(parent)
        .modal(true)
        .message_type(gtk::MessageType::Error)
        .text(message)
        .build();
    dialog.add_button(&tr("Close"), gtk::ResponseType::Close);
    dialog.connect_response(|dialog, _| dialog.close());
    dialog.present();
}

fn choose_attachment(
    parent: &gtk::Window,
    guard: Guard,
    selected: Rc<dyn Fn(String, Zeroizing<Vec<u8>>)>,
) {
    let chooser = gtk::FileChooserNative::builder()
        .transient_for(parent)
        .title(tr("Choose attachment"))
        .action(gtk::FileChooserAction::Open)
        .accept_label(tr("Open"))
        .cancel_label(tr("Cancel"))
        .build();
    let parent = parent.downgrade();
    chooser.connect_response(move |chooser, response| {
        let path = chooser.file().and_then(|file| file.path());
        chooser.destroy();
        if response != gtk::ResponseType::Accept || !guard() {
            return;
        }
        let Some(parent) = parent.upgrade().filter(|parent| parent.is_visible()) else {
            return;
        };
        let result = (|| -> anyhow::Result<(String, Zeroizing<Vec<u8>>)> {
            let path = path.ok_or_else(|| anyhow::anyhow!("{}", tr("Choose a local file.")))?;
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty())
                .ok_or_else(|| anyhow::anyhow!("{}", tr("The filename is not valid UTF-8.")))?;
            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NONBLOCK);
            }
            let file = options.open(&path)?;
            anyhow::ensure!(
                file.metadata()?.is_file(),
                "{}",
                tr("Choose a regular file.")
            );
            let mut data = Zeroizing::new(Vec::new());
            file.take((MAX_ATTACHMENT + 1) as u64)
                .read_to_end(&mut data)?;
            anyhow::ensure!(
                data.len() <= MAX_ATTACHMENT,
                "{}",
                tr("Attachment exceeds the size limit.")
            );
            Ok((name.to_owned(), data))
        })();
        match result {
            Ok((name, data)) => selected(name, data),
            Err(error) => attachment_error(&parent, &error),
        }
    });
    chooser.show();
}

fn confirm_attachment_action(parent: &gtk::Window, guard: Guard, action: Rc<dyn Fn()>) {
    let dialog = gtk::MessageDialog::builder()
        .transient_for(parent)
        .modal(true)
        .text(tr("Change this attachment?"))
        .secondary_text(tr("The change will be applied when you save the entry."))
        .build();
    dialog.set_widget_name("attachment-confirmation");
    dialog.add_button(&tr("Cancel"), gtk::ResponseType::Cancel);
    dialog.add_button(&tr("Continue"), gtk::ResponseType::Accept);
    let parent = parent.downgrade();
    dialog.connect_response(move |dialog, response| {
        dialog.close();
        if response == gtk::ResponseType::Accept
            && guard()
            && parent.upgrade().is_some_and(|parent| parent.is_visible())
        {
            action();
        }
    });
    dialog.present();
}

fn caption(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_xalign(0.0);
    label.add_css_class("section-title");
    label
}

fn margins(widget: &impl IsA<gtk::Widget>, amount: i32) {
    widget.set_margin_top(amount);
    widget.set_margin_bottom(amount);
    widget.set_margin_start(amount);
    widget.set_margin_end(amount);
}

fn secret(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("password") || kind.eq_ignore_ascii_case("secret")
}

// Keyboard and context-menu copies use the same expiring clipboard as the
// explicit Copy button. GtkEntry delegates these action signals to GtkText.
fn route_secret_clipboard(entry: &gtk::Entry, guard: Guard, on_copy: CopyCallback) {
    if let Some(text) = entry.delegate().and_downcast::<gtk::Text>() {
        let copy_guard = guard.clone();
        let copy = on_copy.clone();
        text.connect_copy_clipboard(move |text| {
            text.stop_signal_emission_by_name("copy-clipboard");
            if !copy_guard() || !text.property::<bool>("visibility") {
                return;
            }
            if let Some((start, end)) = text.selection_bounds() {
                let mut selected: String = text
                    .text()
                    .chars()
                    .skip(start.min(end) as usize)
                    .take((end - start).unsigned_abs() as usize)
                    .collect();
                if !selected.is_empty() {
                    copy(&selected);
                }
                selected.zeroize();
            }
        });
        text.connect_cut_clipboard(move |text| {
            text.stop_signal_emission_by_name("cut-clipboard");
            if !guard() || !text.is_editable() || !text.property::<bool>("visibility") {
                return;
            }
            if let Some((start, end)) = text.selection_bounds() {
                let mut selected: String = text
                    .text()
                    .chars()
                    .skip(start.min(end) as usize)
                    .take((end - start).unsigned_abs() as usize)
                    .collect();
                if !selected.is_empty() {
                    on_copy(&selected);
                    text.delete_text(start.min(end), start.max(end));
                }
                selected.zeroize();
            }
        });
    }
}

fn update_strength(widget: &gtk::Box, value: &str, context: &[&str]) {
    let result = passwords::assess(value, context);
    if let Some(label) = widget.first_child().and_downcast::<gtk::Label>() {
        label.set_text(&if result.estimate.is_empty() {
            result.label.clone()
        } else {
            format!("{} · {}", result.label, result.estimate)
        });
        label.set_wrap(true);
    }
    if let Some(bar) = widget.last_child().and_downcast::<gtk::ProgressBar>() {
        bar.set_fraction(result.score.map_or(0.0, |score| (score as f64 + 1.0) / 5.0));
        for class in ["error", "warning", "success"] {
            bar.remove_css_class(class);
        }
        if let Some(score) = result.score {
            bar.add_css_class(if score < 2 {
                "error"
            } else if score < 3 {
                "warning"
            } else {
                "success"
            });
        }
    }
    let tooltip = if result.estimate.is_empty() {
        tr("Local zxcvbn assessment. Model: 10,000 attempts per second; no guarantee.")
    } else {
        format!(
            "{}\n{}",
            result.estimate,
            tr("Local zxcvbn estimate at 10,000 attempts per second; no guarantee.")
        )
    };
    widget.set_tooltip_text(Some(&tooltip));
}

/// A local zxcvbn summary. The tooltip states the estimate's attack-rate model.
pub fn strength_widget(value: &str, context: &[&str]) -> gtk::Box {
    let widget = gtk::Box::new(gtk::Orientation::Vertical, 5);
    let label = gtk::Label::new(None);
    label.set_xalign(0.0);
    label.add_css_class("muted");
    let progress = gtk::ProgressBar::new();
    progress.set_hexpand(true);
    widget.append(&label);
    widget.append(&progress);
    update_strength(&widget, value, context);
    widget
}

/// Build without presenting, so the owner can register the window before use.
pub fn editor(
    parent: &gtk::Window,
    card: Option<Card>,
    guard: Guard,
    on_save: SaveCallback,
    on_copy: CopyCallback,
) -> gtk::Window {
    let existing = card.is_some();
    let window = gtk::Window::builder()
        .title(if existing {
            tr("Edit entry")
        } else {
            tr("New entry")
        })
        .transient_for(parent)
        .modal(true)
        .destroy_with_parent(true)
        .default_width(560)
        .default_height(680)
        .build();
    if let Some(application) = parent.application() {
        window.set_application(Some(&application));
    }
    window.set_widget_name("editor-window");
    let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let body = gtk::Box::new(gtk::Orientation::Vertical, 16);
    margins(&body, 24);
    let heading = gtk::Label::new(Some(&if existing {
        tr("Edit entry")
    } else {
        tr("New entry")
    }));
    heading.set_xalign(0.0);
    heading.add_css_class("heading");
    body.append(&heading);
    body.append(&caption(&tr("Title")));
    let title = gtk::Entry::new();
    title.set_widget_name("editor-title");
    title.set_placeholder_text(Some(&tr("For example: email or bank")));
    body.append(&title);
    let (mut initial_title, initial_fields, mut initial_notes, initial_attachments) = match card {
        Some(card) => (card.title, card.fields, card.notes, card.attachments),
        None => (
            String::new(),
            vec![
                Field {
                    name: tr("Login"),
                    kind: "login".into(),
                    password: false,
                    value: String::new(),
                },
                Field {
                    name: tr("Password"),
                    kind: "password".into(),
                    password: false,
                    value: String::new(),
                },
                Field {
                    name: tr("Website"),
                    kind: "website".into(),
                    password: false,
                    value: String::new(),
                },
            ],
            String::new(),
            Vec::new(),
        ),
    };
    title.set_text(&initial_title);
    initial_title.zeroize();
    let mut fields = Vec::new();
    let mut strengths = Vec::new();
    let mut password_index = 0;
    for mut field in initial_fields {
        body.append(&caption(&field.name));
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let input = gtk::Entry::new();
        input.set_hexpand(true);
        input.set_text(&field.value);
        field.value.zeroize();
        row.append(&input);
        if field.kind.eq_ignore_ascii_case("one_time_password") {
            input.set_widget_name(&format!("editor-totp-{}", fields.len()));
            input.set_visibility(false);
            input.set_input_purpose(gtk::InputPurpose::Password);
            route_secret_clipboard(&input, guard.clone(), on_copy.clone());
            let focus = gtk::EventControllerFocus::new();
            let input_weak = input.downgrade();
            let focus_guard = guard.clone();
            focus.connect_enter(move |_| {
                if let Some(input) = input_weak.upgrade() {
                    input.set_visibility(focus_guard());
                }
            });
            let input_weak = input.downgrade();
            focus.connect_leave(move |_| {
                if let Some(input) = input_weak.upgrade() {
                    input.set_visibility(false);
                }
            });
            input.add_controller(focus);
            body.append(&row);
        } else if secret(field.effective_kind()) {
            input.set_widget_name(&format!("editor-password-{password_index}"));
            password_index += 1;
            input.set_visibility(false);
            input.set_input_purpose(gtk::InputPurpose::Password);
            route_secret_clipboard(&input, guard.clone(), on_copy.clone());
            let reveal = gtk::ToggleButton::with_label(&tr("Show"));
            reveal.set_tooltip_text(Some(&tr("Show or hide password")));
            let input_weak = input.downgrade();
            let reveal_guard = guard.clone();
            reveal.connect_toggled(move |button| {
                if let Some(input) = input_weak.upgrade() {
                    input.set_visibility(reveal_guard() && button.is_active());
                    button.set_label(&if input.property::<bool>("visibility") {
                        tr("Hide")
                    } else {
                        tr("Show")
                    });
                }
            });
            row.append(&reveal);
            let generate = gtk::Button::with_label(&tr("Generate"));
            generate.set_tooltip_text(Some(&tr("Open password generator")));
            let input_weak = input.downgrade();
            let window_weak = window.downgrade();
            let guard = guard.clone();
            let copy = on_copy.clone();
            generate.connect_clicked(move |_| {
                if !guard() {
                    return;
                }
                if let Some(parent) = window_weak.upgrade() {
                    let input_weak = input_weak.clone();
                    let apply_guard = guard.clone();
                    let apply: Rc<dyn Fn(String)> = Rc::new(move |mut value| {
                        if apply_guard() {
                            if let Some(input) = input_weak.upgrade() {
                                input.set_text(&value);
                            }
                        }
                        value.zeroize();
                    });
                    generator(&parent, guard.clone(), copy.clone(), Some(apply)).present();
                }
            });
            row.append(&generate);
            body.append(&row);
            let strength = strength_widget(&input.text(), &[]);
            body.append(&strength);
            strengths.push((input.downgrade(), strength.downgrade()));
        } else {
            input.set_widget_name(&format!("editor-field-{}", fields.len()));
            body.append(&row);
        }
        fields.push((field.name, field.kind, field.password, input));
    }
    let title_weak = title.downgrade();
    let context_entries: Vec<_> = fields
        .iter()
        .filter(|(name, kind, password, _)| {
            let name = name.to_lowercase();
            let kind = kind.to_lowercase();
            !password
                && !secret(&kind)
                && kind != "one_time_password"
                && (kind == "login"
                    || kind == "email"
                    || name.contains("login")
                    || name.contains("benutzer")
                    || name.contains("mail"))
        })
        .map(|(_, _, _, entry)| entry.downgrade())
        .collect();
    let strength_guard = guard.clone();
    let refresh: Rc<dyn Fn()> = Rc::new(move || {
        if !strength_guard() {
            return;
        }
        let mut context = vec![title_weak
            .upgrade()
            .map(|e| e.text().to_string())
            .unwrap_or_default()];
        context.extend(
            context_entries
                .iter()
                .filter_map(|weak| weak.upgrade().map(|entry| entry.text().to_string())),
        );
        let refs: Vec<&str> = context.iter().map(String::as_str).collect();
        for (entry, strength) in &strengths {
            if let (Some(entry), Some(strength)) = (entry.upgrade(), strength.upgrade()) {
                update_strength(&strength, &entry.text(), &refs);
            }
        }
        for item in &mut context {
            item.zeroize();
        }
    });
    let refresh_title = refresh.clone();
    title.connect_changed(move |_| refresh_title());
    for (_, _, _, input) in &fields {
        let refresh = refresh.clone();
        input.connect_changed(move |_| refresh());
    }
    refresh();
    body.append(&caption(&tr("Notes")));
    let notes = gtk::TextView::new();
    notes.set_widget_name("editor-notes");
    notes.set_wrap_mode(gtk::WrapMode::WordChar);
    notes.set_top_margin(10);
    notes.set_bottom_margin(10);
    notes.set_left_margin(10);
    notes.set_right_margin(10);
    notes.buffer().set_text(&initial_notes);
    initial_notes.zeroize();
    let notes_scroll = gtk::ScrolledWindow::builder()
        .min_content_height(110)
        .child(&notes)
        .build();
    notes_scroll.add_css_class("card");
    body.append(&notes_scroll);
    body.append(&caption(&tr("Attachments")));
    let attachment_rows = gtk::Box::new(gtk::Orientation::Vertical, 6);
    let edits = Rc::new(RefCell::new(Vec::<Option<AttachmentEdit>>::new()));
    for attachment in initial_attachments {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let name = gtk::Label::new(Some(&attachment.name));
        name.set_xalign(0.0);
        name.set_hexpand(true);
        row.append(&name);
        let pending = gtk::Label::new(None);
        row.append(&pending);
        if !attachment.supported {
            row.append(&gtk::Label::new(Some(&tr("Unsupported attachment"))));
        } else {
            let replace = gtk::Button::with_label(&tr("Replace"));
            let remove = gtk::Button::with_label(&tr("Remove"));
            replace.set_widget_name(&format!("attachment-replace-{}", attachment.index));
            remove.set_widget_name(&format!("attachment-remove-{}", attachment.index));
            row.append(&replace);
            row.append(&remove);
            let parent = window.downgrade();
            let replace_guard = guard.clone();
            let replace_edits = edits.clone();
            let row_weak = row.downgrade();
            let replace_pending = pending.downgrade();
            let index = attachment.index;
            replace.connect_clicked(move |_| {
                let Some(parent) = parent.upgrade() else {
                    return;
                };
                let parent_weak = parent.downgrade();
                let guard_for_action = replace_guard.clone();
                let edits = replace_edits.clone();
                let row_weak = row_weak.clone();
                let pending = replace_pending.clone();
                confirm_attachment_action(
                    &parent,
                    replace_guard.clone(),
                    Rc::new(move || {
                        let Some(parent) = parent_weak.upgrade() else {
                            return;
                        };
                        let edits = edits.clone();
                        let row_weak = row_weak.clone();
                        let pending = pending.clone();
                        let error_parent = parent.downgrade();
                        choose_attachment(
                            &parent,
                            guard_for_action.clone(),
                            Rc::new(move |name, data| {
                                let change = AttachmentEdit::Replace { index, name, data };
                                if let Err(error) = stage_attachment(&edits, change) {
                                    if let Some(parent) = error_parent.upgrade() {
                                        attachment_error(&parent, &error);
                                    }
                                    return;
                                }
                                if let Some(row) = row_weak.upgrade() {
                                    row.set_sensitive(false);
                                }
                                if let Some(pending) = pending.upgrade() {
                                    pending.set_text(&tr("Pending replacement"));
                                }
                            }),
                        );
                    }),
                );
            });
            let parent = window.downgrade();
            let guard = guard.clone();
            let edits = edits.clone();
            let row_weak = row.downgrade();
            let pending = pending.downgrade();
            remove.connect_clicked(move |_| {
                let Some(parent) = parent.upgrade() else {
                    return;
                };
                let edits = edits.clone();
                let row_weak = row_weak.clone();
                let pending = pending.clone();
                confirm_attachment_action(
                    &parent,
                    guard.clone(),
                    Rc::new(move || {
                        edits
                            .borrow_mut()
                            .push(Some(AttachmentEdit::Remove { index }));
                        if let Some(row) = row_weak.upgrade() {
                            row.set_sensitive(false);
                        }
                        if let Some(pending) = pending.upgrade() {
                            pending.set_text(&tr("Pending removal"));
                        }
                    }),
                );
            });
        }
        attachment_rows.append(&row);
    }
    body.append(&attachment_rows);
    let add_attachment = gtk::Button::with_label(&tr("Add attachment"));
    add_attachment.set_widget_name("attachment-add");
    let parent = window.downgrade();
    let add_guard = guard.clone();
    let add_edits = edits.clone();
    let rows = attachment_rows.downgrade();
    add_attachment.connect_clicked(move |_| {
        let Some(parent) = parent.upgrade() else {
            return;
        };
        let edits = add_edits.clone();
        let rows = rows.clone();
        let error_parent = parent.downgrade();
        choose_attachment(
            &parent,
            add_guard.clone(),
            Rc::new(move |name, data| {
                let Some(rows) = rows.upgrade() else { return };
                let change = AttachmentEdit::Add {
                    name: name.clone(),
                    data,
                };
                let index = match stage_attachment(&edits, change) {
                    Ok(index) => index,
                    Err(error) => {
                        if let Some(parent) = error_parent.upgrade() {
                            attachment_error(&parent, &error);
                        }
                        return;
                    }
                };
                let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                let label = gtk::Label::new(Some(&name));
                label.set_xalign(0.0);
                label.set_hexpand(true);
                row.append(&label);
                let remove = gtk::Button::with_label(&tr("Remove"));
                let edits = edits.clone();
                let row_weak = row.downgrade();
                remove.connect_clicked(move |_| {
                    edits.borrow_mut()[index] = None;
                    if let Some(row) = row_weak.upgrade() {
                        row.set_visible(false);
                    }
                });
                row.append(&remove);
                rows.append(&row);
            }),
        );
    });
    body.append(&add_attachment);
    let scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .child(&body)
        .build();
    outer.append(&scroll);
    outer.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    margins(&actions, 16);
    actions.set_halign(gtk::Align::End);
    let cancel = gtk::Button::with_label(&tr("Cancel"));
    cancel.set_widget_name("editor-cancel");
    let save = gtk::Button::with_label(&tr("Save"));
    save.set_widget_name("editor-save");
    save.add_css_class("suggested-action");
    save.set_sensitive(!title.text().trim().is_empty());
    let save_weak = save.downgrade();
    title.connect_changed(move |entry| {
        if let Some(save) = save_weak.upgrade() {
            save.set_sensitive(!entry.text().trim().is_empty());
        }
    });
    let window_weak = window.downgrade();
    cancel.connect_clicked(move |_| {
        if let Some(window) = window_weak.upgrade() {
            window.close();
        }
    });
    let window_weak = window.downgrade();
    let fields = Rc::new(fields);
    let save_fields = fields.clone();
    let save_title = title.clone();
    let notes_buffer = notes.buffer();
    let save_notes = notes_buffer.clone();
    let save_edits = edits.clone();
    save.connect_clicked(move |_| {
        if !guard() || save_title.text().trim().is_empty() {
            return;
        }
        let values = save_fields
            .iter()
            .map(|(name, kind, password, entry)| Field {
                name: name.clone(),
                kind: kind.clone(),
                password: *password,
                value: entry.text().to_string(),
            })
            .collect();
        let notes = save_notes
            .text(&save_notes.start_iter(), &save_notes.end_iter(), true)
            .to_string();
        let changes = save_edits.borrow().iter().flatten().cloned().collect();
        match on_save(save_title.text().to_string(), values, notes, changes) {
            Ok(()) => {
                if let Some(window) = window_weak.upgrade() {
                    window.close();
                }
            }
            Err(error) => {
                if let Some(window) = window_weak.upgrade() {
                    let message =
                        tr("Cannot save entry: {error}").replace("{error}", &format!("{error:#}"));
                    let dialog = gtk::MessageDialog::builder()
                        .transient_for(&window)
                        .modal(true)
                        .message_type(gtk::MessageType::Error)
                        .text(message)
                        .build();
                    dialog.add_button(&tr("Close"), gtk::ResponseType::Close);
                    dialog.connect_response(|dialog, _| dialog.close());
                    dialog.present();
                }
            }
        }
    });
    window.connect_destroy(move |_| {
        title.set_text("");
        for (_, _, _, entry) in fields.iter() {
            entry.set_text("");
        }
        notes_buffer.set_text("");
        edits.borrow_mut().clear();
    });
    actions.append(&cancel);
    actions.append(&save);
    outer.append(&actions);
    window.set_child(Some(&outer));
    window
}

#[derive(Clone)]
struct GeneratorControls {
    mode: glib::WeakRef<gtk::DropDown>,
    length: glib::WeakRef<gtk::Adjustment>,
    lower: glib::WeakRef<gtk::CheckButton>,
    upper: glib::WeakRef<gtk::CheckButton>,
    digits: glib::WeakRef<gtk::CheckButton>,
    symbols: glib::WeakRef<gtk::CheckButton>,
    ambiguous: glib::WeakRef<gtk::CheckButton>,
    output: glib::WeakRef<gtk::Entry>,
    error: glib::WeakRef<gtk::Label>,
    strength: glib::WeakRef<gtk::Box>,
    copy: glib::WeakRef<gtk::Button>,
    apply: glib::WeakRef<gtk::Button>,
}

/// Build a local generator. Applying is explicit and guarded by the vault session.
pub fn generator(
    parent: &gtk::Window,
    guard: Guard,
    on_copy: CopyCallback,
    on_apply: Option<Rc<dyn Fn(String)>>,
) -> gtk::Window {
    let window = gtk::Window::builder()
        .title(tr("Password generator"))
        .transient_for(parent)
        .modal(true)
        .destroy_with_parent(true)
        .default_width(560)
        .resizable(false)
        .build();
    if let Some(application) = parent.application() {
        window.set_application(Some(&application));
    }
    window.set_widget_name("generator-window");
    let body = gtk::Box::new(gtk::Orientation::Vertical, 18);
    margins(&body, 24);
    let heading = gtk::Label::new(Some(&tr("Password generator")));
    heading.set_xalign(0.0);
    heading.add_css_class("heading");
    body.append(&heading);
    body.append(&caption(&tr("Password type")));
    let mode = gtk::DropDown::from_strings(&[
        &tr("Memorable"),
        &tr("Letters and numbers"),
        &tr("Random"),
        &tr("Numbers only"),
    ]);
    mode.set_widget_name("generator-mode");
    mode.set_selected(2);
    body.append(&mode);
    let length_title = caption(&tr("Length"));
    body.append(&length_title);
    let length = gtk::Adjustment::new(20.0, 4.0, 64.0, 1.0, 4.0, 0.0);
    let lengths = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let slider = gtk::Scale::new(gtk::Orientation::Horizontal, Some(&length));
    slider.set_widget_name("generator-length-slider");
    slider.set_draw_value(false);
    slider.set_hexpand(true);
    let spin = gtk::SpinButton::new(Some(&length), 1.0, 0);
    spin.set_widget_name("generator-length");
    lengths.append(&slider);
    lengths.append(&spin);
    body.append(&lengths);
    let classes = gtk::Box::new(gtk::Orientation::Vertical, 8);
    let lower = gtk::CheckButton::with_label(&tr("Lowercase letters (a–z)"));
    let upper = gtk::CheckButton::with_label(&tr("Uppercase letters (A–Z)"));
    let digits = gtk::CheckButton::with_label(&tr("Numbers (0–9)"));
    let symbols = gtk::CheckButton::with_label(&tr("Symbols (!@#…)"));
    for (index, button) in [&lower, &upper, &digits, &symbols].into_iter().enumerate() {
        button.set_active(true);
        button.set_widget_name(&format!("generator-class-{index}"));
        classes.append(button);
    }
    body.append(&classes);
    let ambiguous =
        gtk::CheckButton::with_label(&tr("Exclude similar characters (I, l, 1, O, 0, o, |)"));
    ambiguous.set_active(true);
    ambiguous.set_widget_name("generator-exclude-ambiguous");
    body.append(&ambiguous);
    let output = gtk::Entry::new();
    output.set_widget_name("generator-output");
    output.set_editable(false);
    output.add_css_class("secret");
    route_secret_clipboard(&output, guard.clone(), on_copy.clone());
    output.set_tooltip_text(Some(&tr(
        "Generated locally using the operating system's secure random source",
    )));
    body.append(&output);
    let strength = strength_widget("", &[]);
    body.append(&strength);
    let error = gtk::Label::new(None);
    error.set_xalign(0.0);
    error.set_wrap(true);
    error.add_css_class("error");
    error.set_visible(false);
    body.append(&error);
    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let regenerate = gtk::Button::with_label(&tr("Generate again"));
    regenerate.set_widget_name("generator-regenerate");
    let copy = gtk::Button::with_label(&tr("Copy"));
    copy.set_widget_name("generator-copy");
    let close = gtk::Button::with_label(&if on_apply.is_some() {
        tr("Cancel")
    } else {
        tr("Close")
    });
    let apply = gtk::Button::with_label(&tr("Apply"));
    apply.set_widget_name("generator-apply");
    apply.add_css_class("suggested-action");
    actions.append(&regenerate);
    actions.append(&copy);
    let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    spacer.set_hexpand(true);
    actions.append(&spacer);
    actions.append(&close);
    apply.set_visible(on_apply.is_some());
    actions.append(&apply);
    body.append(&actions);
    let controls = GeneratorControls {
        mode: mode.downgrade(),
        length: length.downgrade(),
        lower: lower.downgrade(),
        upper: upper.downgrade(),
        digits: digits.downgrade(),
        symbols: symbols.downgrade(),
        ambiguous: ambiguous.downgrade(),
        output: output.downgrade(),
        error: error.downgrade(),
        strength: strength.downgrade(),
        copy: copy.downgrade(),
        apply: apply.downgrade(),
    };
    let refresh_guard = guard.clone();
    let refresh: Rc<dyn Fn()> = Rc::new(move || {
        let c = &controls;
        let (
            Some(mode),
            Some(length),
            Some(lower),
            Some(upper),
            Some(digits),
            Some(symbols),
            Some(ambiguous),
            Some(output),
            Some(error),
            Some(strength),
            Some(copy),
            Some(apply),
        ) = (
            c.mode.upgrade(),
            c.length.upgrade(),
            c.lower.upgrade(),
            c.upper.upgrade(),
            c.digits.upgrade(),
            c.symbols.upgrade(),
            c.ambiguous.upgrade(),
            c.output.upgrade(),
            c.error.upgrade(),
            c.strength.upgrade(),
            c.copy.upgrade(),
            c.apply.upgrade(),
        )
        else {
            return;
        };
        if !refresh_guard() {
            output.set_text("");
            copy.set_sensitive(false);
            apply.set_sensitive(false);
            return;
        }
        let options = Options {
            mode: match mode.selected() {
                0 => Mode::Memorable,
                1 => Mode::Alphanumeric,
                3 => Mode::Digits,
                _ => Mode::Random,
            },
            length: length.value().round() as usize,
            lower: lower.is_active(),
            upper: upper.is_active(),
            digits: digits.is_active(),
            symbols: symbols.is_active(),
            exclude_ambiguous: ambiguous.is_active(),
        };
        match passwords::generate(&options) {
            Ok(mut value) => {
                output.set_text(&value);
                update_strength(&strength, &value, &[]);
                value.zeroize();
                error.set_visible(false);
                copy.set_sensitive(true);
                apply.set_sensitive(true);
            }
            Err(problem) => {
                output.set_text("");
                update_strength(&strength, "", &[]);
                error.set_text(&problem.to_string());
                error.set_visible(true);
                copy.set_sensitive(false);
                apply.set_sensitive(false);
            }
        }
    });
    let change_refresh = refresh.clone();
    let weak_length = length.downgrade();
    let weak_classes = classes.downgrade();
    let weak_ambiguous = ambiguous.downgrade();
    let weak_title = length_title.downgrade();
    mode.connect_selected_notify(move |mode| {
        let memorable = mode.selected() == 0;
        if let Some(classes) = weak_classes.upgrade() {
            classes.set_visible(mode.selected() == 2);
        }
        if let Some(ambiguous) = weak_ambiguous.upgrade() {
            ambiguous.set_sensitive(mode.selected() == 1 || mode.selected() == 2);
        }
        if let Some(title) = weak_title.upgrade() {
            title.set_text(&if memorable {
                tr("Number of words")
            } else {
                tr("Length")
            });
        }
        if let Some(length) = weak_length.upgrade() {
            length.configure(
                if memorable { 6.0 } else { 20.0 },
                4.0,
                if memorable { 10.0 } else { 64.0 },
                1.0,
                if memorable { 1.0 } else { 4.0 },
                0.0,
            );
        }
        change_refresh();
    });
    let length_refresh = refresh.clone();
    length.connect_value_changed(move |_| length_refresh());
    for check in [&lower, &upper, &digits, &symbols, &ambiguous] {
        let refresh = refresh.clone();
        check.connect_toggled(move |_| refresh());
    }
    let regenerate_refresh = refresh.clone();
    regenerate.connect_clicked(move |_| regenerate_refresh());
    let weak_output = output.downgrade();
    let copy_guard = guard.clone();
    copy.connect_clicked(move |_| {
        if !copy_guard() {
            return;
        }
        if let Some(output) = weak_output.upgrade() {
            let mut text = output.text().to_string();
            if !text.is_empty() {
                on_copy(&text);
            }
            text.zeroize();
        }
    });
    let weak_window = window.downgrade();
    close.connect_clicked(move |_| {
        if let Some(window) = weak_window.upgrade() {
            window.close();
        }
    });
    let weak_window = window.downgrade();
    let weak_output = output.downgrade();
    apply.connect_clicked(move |_| {
        if !guard() {
            return;
        }
        if let (Some(output), Some(callback)) = (weak_output.upgrade(), &on_apply) {
            let text = output.text().to_string();
            if !text.is_empty() {
                callback(text);
                if let Some(window) = weak_window.upgrade() {
                    window.close();
                }
            }
        }
    });
    window.connect_destroy(move |_| output.set_text(""));
    window.set_child(Some(&body));
    refresh();
    window
}

#[cfg(test)]
mod attachment_tests {
    use super::*;

    #[test]
    fn staging_bounds_total_data_and_releases_cancelled_additions() {
        let edits = RefCell::new(Vec::new());
        let index = stage_attachment(
            &edits,
            AttachmentEdit::Add {
                name: "large".into(),
                data: Zeroizing::new(vec![0; MAX_ATTACHMENT]),
            },
        )
        .unwrap();
        let small = || AttachmentEdit::Add {
            name: "small".into(),
            data: Zeroizing::new(vec![1]),
        };
        assert!(stage_attachment(&edits, small()).is_err());
        edits.borrow_mut()[index] = None;
        assert!(stage_attachment(&edits, small()).is_ok());
    }
}
