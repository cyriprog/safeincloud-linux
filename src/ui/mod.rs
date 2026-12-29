pub mod dialogs;
mod fonts;
mod theme;

use crate::Arguments;
use gtk::{gdk, gio, glib, prelude::*};
use safeincloud_linux::{
    services::{
        favicons,
        i18n::{ntr, tr},
        session::{self, Recovery},
        totp,
    },
    sync::{
        drive::{Candidate, Drive, DriveSession, PendingMerge, SyncResult},
        oauth,
    },
    vault::{self, Card, Field, MergeChoice, MergeConflict, MergeItem, Vault},
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    rc::{Rc, Weak},
    sync::mpsc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

enum Job {
    Unlock(Result<Vault, String>),
    Sync(Vault, Box<DriveSession>, Result<SyncResult, String>),
    Discover(Result<Vec<Candidate>, String>),
    Open(Result<DriveSession, String>),
    Icon(String, Option<Vec<u8>>),
}

#[derive(Clone, PartialEq)]
enum Filter {
    All,
    Favorites,
    Expiring,
    Archived,
    Trash,
    Label(String),
}

#[derive(Clone, Copy)]
enum CardAction {
    Delete,
    DeletePermanently,
    Archive,
    Unarchive,
    Restore,
}

struct State {
    path: Option<PathBuf>,
    vault: Option<Vault>,
    drive: Option<Drive>,
    session: Option<DriveSession>,
    recovery: Option<Recovery>,
    unlocked: bool,
    busy: bool,
    generation: u64,
    selected: Option<String>,
    filter: Filter,
    icons: HashMap<String, Option<gdk::Texture>>,
    pending_icons: HashSet<String>,
    icon_queue: VecDeque<String>,
    active_icons: usize,
    clipboard: Option<gdk::ContentProvider>,
    clipboard_generation: u64,
}

pub struct Ui {
    application: gtk::Application,
    window: gtk::ApplicationWindow,
    stack: gtk::Stack,
    password: gtk::PasswordEntry,
    unlock_button: gtk::Button,
    unlock_error: gtk::Label,
    source_label: gtk::Label,
    navigation: gtk::ListBox,
    entries: gtk::ListBox,
    detail: gtk::Box,
    search: gtk::SearchEntry,
    status: gtk::Label,
    cloud: gtk::Label,
    count: gtk::Label,
    icons_enabled: gtk::CheckButton,
    empty_trash_button: gtk::Button,
    sync_button: gtk::Button,
    add_button: gtk::Button,
    generator_button: gtk::Button,
    #[cfg(debug_assertions)]
    debug_menu: gtk::MenuButton,
    state: RefCell<State>,
    updating: Cell<bool>,
    activity: Cell<Instant>,
    sender: mpsc::Sender<Job>,
    receiver: RefCell<mpsc::Receiver<Job>>,
    demo_directory: Option<tempfile::TempDir>,
    smoke: bool,
    _appearance: Option<gio::DBusProxy>,
    weak: RefCell<Weak<Ui>>,
}

fn text(value: &str, class: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(&value.replace('\0', "�")));
    label.set_xalign(0.0);
    if !class.is_empty() {
        label.add_css_class(class);
    }
    label
}

fn passkey_badge() -> gtk::Box {
    let badge = gtk::Box::new(gtk::Orientation::Horizontal, 4);
    badge.set_widget_name("passkey-badge");
    let description = tr("Passkey — editing is not supported");
    badge.set_tooltip_text(Some(&description));
    badge.append(&gtk::Image::from_icon_name("dialog-password-symbolic"));
    badge.append(&text(&tr("Passkey"), "muted"));
    badge
}

fn set_totp_label(button: &gtk::Button, value: &str) {
    if button.label().as_deref() == Some(value) {
        return;
    }
    button.set_label(value);
    if let Some(label) = button.child().and_downcast::<gtk::Label>() {
        label.set_xalign(0.0);
        label.set_wrap(true);
    }
}

fn action(value: &str, icon: &str) -> gtk::Button {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    row.append(&gtk::Image::from_icon_name(icon));
    row.append(&text(value, ""));
    gtk::Button::builder().child(&row).build()
}

fn clear(container: &impl IsA<gtk::Widget>) {
    while let Some(child) = container.first_child() {
        if let Some(row) = container.dynamic_cast_ref::<gtk::ListBox>() {
            row.remove(&child);
        } else if let Some(row) = container.dynamic_cast_ref::<gtk::Box>() {
            row.remove(&child);
        } else {
            child.unparent();
        }
    }
}

impl Ui {
    fn new(application: &gtk::Application, mut args: Arguments) -> Rc<Self> {
        let appearance = theme::bind();
        let demo_directory = if args.demo {
            let directory = tempfile::tempdir().expect("Demo-Verzeichnis");
            let path = directory.path().join("demo.db");
            std::fs::write(
                &path,
                vault::encrypt(
                    include_bytes!("../../assets/demo.xml"),
                    "synthetic-demo-only",
                    2,
                )
                .expect("Demo verschlüsseln"),
            )
            .expect("Demo speichern");
            args.path = Some(path);
            Some(directory)
        } else {
            None
        };
        let drive = if args.demo { None } else { Drive::new().ok() };
        let cached = if args.path.is_none() {
            drive
                .as_ref()
                .and_then(|d| d.cached_session().ok().flatten())
        } else {
            drive
                .as_ref()
                .and_then(|d| d.cached_session().ok().flatten())
                .filter(|s| Some(&s.path) == args.path.as_ref())
        };
        if args.path.is_none() {
            args.path = cached.as_ref().map(|s| s.path.clone());
        }
        let restored_session = args
            .recovery
            .as_ref()
            .and_then(|r| r.sync.as_ref())
            .and_then(|s| {
                drive
                    .as_ref()?
                    .restore_session(args.path.clone()?, s.clone())
                    .ok()
            });
        let window = gtk::ApplicationWindow::builder()
            .application(application)
            .title("SafeInCloud Linux")
            .default_width(1320)
            .default_height(820)
            .build();
        window.set_size_request(940, 640);
        let stack = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .transition_duration(140)
            .build();
        window.set_child(Some(&stack));
        let unlock = gtk::Box::new(gtk::Orientation::Vertical, 18);
        unlock.set_valign(gtk::Align::Center);
        unlock.set_halign(gtk::Align::Center);
        unlock.set_width_request(420);
        unlock.add_css_class("unlock-card");
        let mark = gtk::Image::from_icon_name("dialog-password-symbolic");
        mark.set_pixel_size(36);
        mark.set_halign(gtk::Align::Start);
        unlock.append(&mark);
        unlock.append(&text("SafeInCloud Linux", "heading"));
        unlock.append(&text(
            &tr("Your passwords. On your Linux desktop."),
            "muted",
        ));
        let source_label = text(
            &tr("Open a local database or connect Google Drive."),
            "muted",
        );
        source_label.set_wrap(true);
        unlock.append(&source_label);
        let password = gtk::PasswordEntry::builder()
            .placeholder_text(tr("Master password"))
            .show_peek_icon(true)
            .activates_default(true)
            .build();
        password.set_widget_name("master-password");
        unlock.append(&password);
        let unlock_button = gtk::Button::with_label(&tr("Unlock database"));
        unlock_button.add_css_class("suggested-action");
        unlock_button.set_widget_name("unlock");
        unlock.append(&unlock_button);
        let sources = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let local = gtk::Button::with_label(&tr("Open file"));
        local.set_hexpand(true);
        let connect = gtk::Button::with_label(&tr("Connect Google Drive"));
        connect.set_hexpand(true);
        sources.append(&local);
        sources.append(&connect);
        unlock.append(&sources);
        let unlock_error = text(args.notice.as_deref().unwrap_or(""), "muted");
        unlock_error.set_wrap(true);
        unlock_error.set_max_width_chars(48);
        unlock.append(&unlock_error);
        stack.add_named(&unlock, Some("locked"));

        let main = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        let sidebar = gtk::Box::new(gtk::Orientation::Vertical, 0);
        sidebar.set_width_request(220);
        sidebar.add_css_class("sidebar");
        let brand = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        brand.add_css_class("pane-header");
        brand.append(&gtk::Image::from_icon_name("dialog-password-symbolic"));
        brand.append(&text("SafeInCloud Linux", "brand"));
        sidebar.append(&brand);
        let navigation = gtk::ListBox::new();
        navigation.add_css_class("navigation");
        let nav_scroll = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&navigation)
            .build();
        sidebar.append(&nav_scroll);
        let icons_enabled = gtk::CheckButton::with_label(&tr("Website icons"));
        icons_enabled.set_active(!args.smoke && load_icons_preference());
        icons_enabled.set_tooltip_text(Some(&tr("Load icons directly over HTTPS from the website and its image hosts. The cache remains in memory until locking.")));
        icons_enabled.set_margin_start(14);
        icons_enabled.set_margin_bottom(12);
        sidebar.append(&icons_enabled);
        let cloud = text("", "muted");
        cloud.set_wrap(true);
        cloud.set_margin_start(16);
        cloud.set_margin_end(14);
        cloud.set_margin_bottom(16);
        sidebar.append(&cloud);
        main.append(&sidebar);
        let split = gtk::Paned::new(gtk::Orientation::Horizontal);
        split.set_hexpand(true);
        split.set_wide_handle(false);
        split.set_resize_start_child(false);
        split.set_shrink_start_child(false);
        split.set_shrink_end_child(false);
        let middle = gtk::Box::new(gtk::Orientation::Vertical, 0);
        middle.set_width_request(290);
        middle.add_css_class("list-pane");
        let search_header = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        search_header.add_css_class("pane-header");
        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some(&tr("Search")));
        search.set_hexpand(true);
        search.set_widget_name("search");
        let add = gtk::Button::from_icon_name("list-add-symbolic");
        add.add_css_class("flat");
        add.set_tooltip_text(Some(&tr("New password (Ctrl+N)")));
        search_header.append(&search);
        search_header.append(&add);
        middle.append(&search_header);
        let entries = gtk::ListBox::new();
        entries.add_css_class("entries");
        entries.set_activate_on_single_click(false);
        middle.append(
            &gtk::ScrolledWindow::builder()
                .vexpand(true)
                .hscrollbar_policy(gtk::PolicyType::Never)
                .child(&entries)
                .build(),
        );
        let count = text("", "muted");
        count.set_margin_start(16);
        count.set_margin_top(8);
        count.set_margin_bottom(10);
        middle.append(&count);
        split.set_start_child(Some(&middle));
        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.set_hexpand(true);
        content.add_css_class("content");
        let toolbar = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        toolbar.add_css_class("pane-header");
        toolbar.set_halign(gtk::Align::Fill);
        let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        spacer.set_hexpand(true);
        toolbar.append(&spacer);
        let empty_trash = gtk::Button::with_label(&tr("Empty trash"));
        empty_trash.set_widget_name("empty-trash");
        empty_trash.add_css_class("flat");
        empty_trash.add_css_class("destructive-action");
        toolbar.append(&empty_trash);
        let generator = action(&tr("Generator"), "dialog-password-symbolic");
        generator.add_css_class("flat");
        toolbar.append(&generator);
        let sync_button = action(&tr("Sync Drive"), "view-refresh-symbolic");
        sync_button.add_css_class("flat");
        toolbar.append(&sync_button);
        let lock = action(&tr("Lock"), "system-lock-screen-symbolic");
        lock.add_css_class("flat");
        toolbar.append(&lock);
        #[cfg(debug_assertions)]
        let (debug_menu, debug_export, debug_popover) = {
            let menu = gtk::MenuButton::builder()
                .icon_name("open-menu-symbolic")
                .tooltip_text(tr("Debug menu"))
                .build();
            menu.set_widget_name("debug-menu");
            let export = gtk::Button::with_label(&tr("Export redacted XML…"));
            export.set_widget_name("debug-export");
            let popover = gtk::Popover::new();
            popover.set_child(Some(&export));
            menu.set_popover(Some(&popover));
            toolbar.append(&menu);
            (menu, export, popover)
        };
        content.append(&toolbar);
        let detail = gtk::Box::new(gtk::Orientation::Vertical, 20);
        detail.set_margin_start(32);
        detail.set_margin_end(32);
        detail.set_margin_top(30);
        detail.set_margin_bottom(24);
        detail.set_halign(gtk::Align::Fill);
        detail.set_hexpand(true);
        detail.set_width_request(340);
        let scroll = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&detail)
            .build();
        content.append(&scroll);
        let status = text("", "muted");
        status.set_wrap(true);
        status.set_margin_start(22);
        status.set_margin_end(22);
        status.set_margin_bottom(14);
        content.append(&status);
        split.set_end_child(Some(&content));
        split.set_position(330);
        main.append(&split);
        stack.add_named(&main, Some("main"));
        stack.set_visible_child_name("locked");
        let (sender, receiver) = mpsc::channel();
        let ui = Rc::new(Self {
            application: application.clone(),
            window,
            stack,
            password,
            unlock_button,
            unlock_error,
            source_label,
            navigation,
            entries,
            detail,
            search,
            status,
            cloud,
            count,
            icons_enabled,
            empty_trash_button: empty_trash.clone(),
            sync_button,
            add_button: add.clone(),
            generator_button: generator.clone(),
            #[cfg(debug_assertions)]
            debug_menu,
            state: RefCell::new(State {
                path: args.path,
                vault: None,
                drive,
                session: restored_session.or(cached),
                recovery: args.recovery,
                unlocked: false,
                busy: false,
                generation: 0,
                selected: if args.demo {
                    Some("github".into())
                } else {
                    None
                },
                filter: Filter::All,
                icons: HashMap::new(),
                pending_icons: HashSet::new(),
                icon_queue: VecDeque::new(),
                active_icons: 0,
                clipboard: None,
                clipboard_generation: 0,
            }),
            updating: Cell::new(false),
            activity: Cell::new(Instant::now()),
            sender,
            receiver: RefCell::new(receiver),
            demo_directory,
            smoke: args.smoke,
            _appearance: appearance,
            weak: RefCell::new(Weak::new()),
        });
        ui.weak.replace(Rc::downgrade(&ui));
        macro_rules! click { ($button:expr, $method:ident $(,$arg:expr)*) => {{ let weak=Rc::downgrade(&ui); $button.connect_clicked(move |_| { if let Some(ui)=weak.upgrade() { ui.$method($($arg),*); } }); }}; }
        click!(ui.unlock_button, unlock);
        click!(local, choose_local);
        click!(connect, connect_drive);
        click!(add, edit, true);
        click!(generator, generate);
        click!(lock, lock);
        click!(ui.sync_button, sync);
        click!(empty_trash, empty_trash);
        #[cfg(debug_assertions)]
        {
            let weak = Rc::downgrade(&ui);
            debug_export.connect_clicked(move |_| {
                debug_popover.popdown();
                if let Some(ui) = weak.upgrade() {
                    ui.confirm_debug_export();
                }
            });
        }
        {
            let weak = Rc::downgrade(&ui);
            ui.password.connect_activate(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.unlock();
                }
            });
        }
        {
            let weak = Rc::downgrade(&ui);
            ui.search.connect_search_changed(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.refresh_entries();
                }
            });
        }
        {
            let weak = Rc::downgrade(&ui);
            ui.entries.connect_row_selected(move |_, row| {
                if let Some(ui) = weak.upgrade() {
                    if !ui.updating.get() {
                        ui.state.borrow_mut().selected = row.map(|r| r.widget_name().to_string());
                        ui.show_detail();
                    }
                }
            });
        }
        {
            let weak = Rc::downgrade(&ui);
            ui.entries.connect_row_activated(move |_, _| {
                if let Some(ui) = weak.upgrade() {
                    ui.edit(false);
                }
            });
        }
        {
            let weak = Rc::downgrade(&ui);
            ui.navigation.connect_row_selected(move |_, row| {
                if let Some(ui) = weak.upgrade() {
                    if !ui.updating.get() {
                        if let Some(row) = row {
                            let name = row.widget_name();
                            ui.state.borrow_mut().filter = match name.as_str() {
                                "all" => Filter::All,
                                "favorites" => Filter::Favorites,
                                "expiring" => Filter::Expiring,
                                "archived" => Filter::Archived,
                                "trash" => Filter::Trash,
                                _ => Filter::Label(name.to_string()),
                            };
                            ui.refresh_entries();
                        }
                    }
                }
            });
        }
        {
            let weak = Rc::downgrade(&ui);
            ui.icons_enabled.connect_toggled(move |control| {
                if let Some(ui) = weak.upgrade() {
                    if !ui.smoke {
                        save_icons_preference(control.is_active());
                    }
                    {
                        let mut s = ui.state.borrow_mut();
                        s.icons.clear();
                        while let Some(origin) = s.icon_queue.pop_front() {
                            s.pending_icons.remove(&origin);
                        }
                    }
                    ui.refresh_entries();
                }
            });
        }
        {
            let weak = Rc::downgrade(&ui);
            glib::timeout_add_local(Duration::from_millis(40), move || {
                if let Some(ui) = weak.upgrade() {
                    ui.poll();
                    glib::ControlFlow::Continue
                } else {
                    glib::ControlFlow::Break
                }
            });
        }
        {
            let weak = Rc::downgrade(&ui);
            glib::timeout_add_local(Duration::from_secs(5), move || {
                if let Some(ui) = weak.upgrade() {
                    if ui.state.borrow().unlocked
                        && ui.activity.get().elapsed() >= Duration::from_secs(300)
                    {
                        ui.lock();
                    }
                    glib::ControlFlow::Continue
                } else {
                    glib::ControlFlow::Break
                }
            });
        }
        {
            let weak = Rc::downgrade(&ui);
            ui.window.connect_close_request(move |_| {
                let Some(ui) = weak.upgrade() else {
                    return glib::Propagation::Proceed;
                };
                let pending = {
                    let s = ui.state.borrow();
                    s.recovery.is_some() || s.vault.as_ref().is_some_and(|v| v.dirty)
                };
                if pending {
                    ui.confirm_close();
                    glib::Propagation::Stop
                } else {
                    ui.clear_clipboard();
                    glib::Propagation::Proceed
                }
            });
        }
        ui.install_activity(ui.window.upcast_ref());
        {
            let weak = Rc::downgrade(&ui);
            application.connect_window_added(move |_, window| {
                if let Some(ui) = weak.upgrade() {
                    ui.install_activity(window);
                }
            });
        }
        ui.shortcuts();
        ui.update_source();
        if ui.demo_directory.is_some() {
            ui.password.set_text("synthetic-demo-only");
            ui.unlock();
        }
        ui.window.present();
        if let Some(destination) = args.screenshot {
            let weak = Rc::downgrade(&ui);
            glib::timeout_add_local_once(Duration::from_secs(3), move || {
                if let Some(ui) = weak.upgrade() {
                    ui.screenshot(&destination);
                    ui.application.quit();
                }
            });
        }
        if ui.smoke {
            let weak = Rc::downgrade(&ui);
            let started = Instant::now();
            glib::timeout_add_local(Duration::from_millis(100), move || {
                let Some(ui) = weak.upgrade() else {
                    return glib::ControlFlow::Break;
                };
                if ui.state.borrow().unlocked {
                    ui.smoke_test();
                    ui.application.quit();
                    return glib::ControlFlow::Break;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(20),
                    "Demo unlock timed out"
                );
                glib::ControlFlow::Continue
            });
        }
        ui
    }

    fn install_activity(&self, window: &gtk::Window) {
        let controller = gtk::EventControllerLegacy::new();
        let weak = self.weak.borrow().clone();
        controller.connect_event(move |_, event| {
            if matches!(
                event.event_type(),
                gdk::EventType::ButtonPress
                    | gdk::EventType::KeyPress
                    | gdk::EventType::Scroll
                    | gdk::EventType::TouchBegin
            ) {
                if let Some(ui) = weak.upgrade() {
                    ui.activity.set(Instant::now());
                }
            }
            glib::Propagation::Proceed
        });
        window.add_controller(controller);
    }

    fn shortcuts(&self) {
        for (name, keys) in [
            ("search", &["<Primary>f"][..]),
            ("new", &["<Primary>n"][..]),
            ("edit", &["<Primary>e"][..]),
            ("generator", &["<Primary>g"][..]),
            ("lock", &["<Primary>l"][..]),
        ] {
            let action = gio::SimpleAction::new(name, None);
            let weak = self.weak.borrow().clone();
            let name = name.to_owned();
            action.connect_activate(move |_, _| {
                if let Some(ui) = weak.upgrade() {
                    match name.as_str() {
                        "search" => {
                            ui.search.grab_focus();
                        }
                        "new" => ui.edit(true),
                        "edit" => ui.edit(false),
                        "generator" => ui.generate(),
                        "lock" => ui.lock(),
                        _ => {}
                    }
                }
            });
            self.application.add_action(&action);
            self.application
                .set_accels_for_action(&format!("app.{}", action.name()), keys);
        }
    }

    fn update_source(&self) {
        let s = self.state.borrow();
        let editable = s.unlocked && !s.busy;
        self.add_button.set_sensitive(editable);
        self.generator_button.set_sensitive(editable);
        #[cfg(debug_assertions)]
        self.debug_menu.set_sensitive(editable && s.vault.is_some());
        self.navigation.set_sensitive(editable);
        self.search.set_sensitive(editable);
        self.entries.set_sensitive(editable);
        set_editable(self.detail.upcast_ref(), editable);
        for name in ["search", "new", "edit", "generator"] {
            if let Some(action) = self
                .application
                .lookup_action(name)
                .and_downcast::<gio::SimpleAction>()
            {
                action.set_enabled(editable);
            }
        }
        self.source_label.set_text(
            &s.path
                .as_ref()
                .map(|p| {
                    p.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                })
                .unwrap_or_else(|| tr("Open a local database or connect Google Drive.")),
        );
        self.unlock_button
            .set_sensitive(s.path.is_some() && !s.busy);
        // Move focus while GtkText can still receive its focus-out event.
        if s.busy
            && gtk::prelude::GtkWindowExt::focus(&self.window)
                .is_some_and(|focus| focus.is_ancestor(&self.password))
        {
            gtk::prelude::GtkWindowExt::set_focus(&self.window, None::<&gtk::Widget>);
        }
        self.password.set_sensitive(!s.busy);
        self.sync_button.set_visible(s.session.is_some());
        self.sync_button.set_sensitive(s.unlocked && !s.busy);
        self.cloud.set_text(&if s.session.is_some() {
            tr("● Google Drive\nEncrypted local copy")
        } else {
            tr("● Local database\nStored on this device")
        });
    }

    fn unlock(&self) {
        let (path, recovery) = {
            let mut s = self.state.borrow_mut();
            if s.busy || s.unlocked {
                return;
            }
            let Some(path) = s.path.clone() else {
                return;
            };
            s.busy = true;
            (path, s.recovery.clone())
        };
        let password = Zeroizing::new(self.password.text().to_string());
        self.password.set_text("");
        self.unlock_error.set_text(&tr("Unlocking database…"));
        self.update_source();
        let sender = self.sender.clone();
        std::thread::spawn(move || {
            let result = if let Some(r) = recovery {
                r.unlock(&path, &password)
            } else {
                Vault::open(&path, &password)
            }
            .map_err(|e| e.to_string());
            let _ = sender.send(Job::Unlock(result));
        });
    }

    fn poll(&self) {
        loop {
            let job = self.receiver.borrow_mut().try_recv();
            let Ok(job) = job else {
                break;
            };
            match job {
                Job::Unlock(result) => {
                    self.state.borrow_mut().busy = false;
                    let failed = result.is_err();
                    match result {
                        Ok(vault) => {
                            {
                                let mut s = self.state.borrow_mut();
                                s.vault = Some(vault);
                                s.unlocked = true;
                                s.recovery = None;
                            }
                            self.activity.set(Instant::now());
                            self.stack.set_visible_child_name("main");
                            self.status.set_text(&tr(
                                "Unlocked · Changes are stored locally in encrypted form",
                            ));
                            self.refresh();
                            if !self.smoke {
                                self.sync();
                            }
                        }
                        Err(error) => self.unlock_error.set_text(&error),
                    }
                    self.update_source();
                    if failed && gtk::prelude::GtkWindowExt::focus(&self.window).is_none() {
                        self.password.grab_focus();
                    }
                }
                Job::Sync(vault, session, result) => {
                    {
                        let mut s = self.state.borrow_mut();
                        s.vault = Some(vault);
                        s.session = Some(*session);
                        s.busy = false;
                        s.recovery = None;
                    }
                    match result {
                        Ok(SyncResult::Completed(message)) => self.status.set_text(&message),
                        Ok(SyncResult::Conflicts(pending)) => {
                            self.status
                                .set_text(&tr("Resolve synchronization conflicts."));
                            self.show_merge_conflicts(pending);
                        }
                        Err(error) => self.status.set_text(&error),
                    }
                    self.refresh();
                    self.update_source();
                }
                Job::Discover(result) => {
                    self.state.borrow_mut().busy = false;
                    match result {
                        Ok(candidates) => self.select_candidate(candidates),
                        Err(error) => self.unlock_error.set_text(&error),
                    }
                    self.update_source();
                }
                Job::Open(result) => {
                    self.state.borrow_mut().busy = false;
                    match result {
                        Ok(session) => {
                            let mut s = self.state.borrow_mut();
                            s.path = Some(session.path.clone());
                            s.session = Some(session);
                            self.unlock_error.set_text(&tr(
                                "Drive file ready. Please enter the master password.",
                            ));
                        }
                        Err(error) => self.unlock_error.set_text(&error),
                    }
                    self.update_source();
                }
                Job::Icon(origin, bytes) => {
                    let texture = bytes
                        .and_then(|b| gdk::Texture::from_bytes(&glib::Bytes::from_owned(b)).ok());
                    {
                        let mut s = self.state.borrow_mut();
                        s.active_icons = s.active_icons.saturating_sub(1);
                        s.pending_icons.remove(&origin);
                        if self.icons_enabled.is_active() && s.unlocked {
                            s.icons.insert(origin.clone(), texture);
                        }
                    }
                    self.update_icon_widgets(&origin);
                    self.pump_icons();
                }
            }
        }
    }

    fn refresh(&self) {
        self.refresh_navigation();
        self.refresh_entries();
    }

    fn refresh_navigation(&self) {
        let (cards, archived, trashed, labels, filter) = {
            let s = self.state.borrow();
            let Some(v) = s.vault.as_ref() else {
                return;
            };
            (
                v.cards(),
                v.archived_cards().len(),
                v.trashed_cards().len(),
                v.labels(),
                s.filter.clone(),
            )
        };
        self.updating.set(true);
        clear(&self.navigation);
        let mut rows = vec![
            (
                "all".to_owned(),
                tr("All entries"),
                cards.len(),
                "view-list-symbolic",
            ),
            (
                "favorites".to_owned(),
                tr("Favorites"),
                cards.iter().filter(|c| c.favorite).count(),
                "starred-symbolic",
            ),
            (
                "expiring".to_owned(),
                tr("Expiring"),
                cards.iter().filter(|c| c.expiration.is_some()).count(),
                "appointment-soon-symbolic",
            ),
            (
                "archived".to_owned(),
                tr("Archives"),
                archived,
                "package-x-generic-symbolic",
            ),
            (
                "trash".to_owned(),
                tr("Trash"),
                trashed,
                "user-trash-symbolic",
            ),
        ];
        for label in labels {
            let count = cards
                .iter()
                .filter(|c| c.label_ids.contains(&label.id))
                .count();
            rows.push((label.id, label.name, count, "folder-symbolic"));
        }
        for (id, name, count, icon) in rows {
            let line = gtk::Box::new(gtk::Orientation::Horizontal, 9);
            line.set_margin_start(12);
            line.set_margin_end(12);
            line.set_margin_top(10);
            line.set_margin_bottom(10);
            line.append(&gtk::Image::from_icon_name(icon));
            let title = text(&name, "");
            title.set_hexpand(true);
            title.set_ellipsize(gtk::pango::EllipsizeMode::End);
            line.append(&title);
            line.append(&text(&count.to_string(), "muted"));
            let row = gtk::ListBoxRow::new();
            row.set_widget_name(&id);
            row.set_child(Some(&line));
            self.navigation.append(&row);
            if (filter == Filter::All && id == "all")
                || (filter == Filter::Favorites && id == "favorites")
                || (filter == Filter::Expiring && id == "expiring")
                || (filter == Filter::Archived && id == "archived")
                || (filter == Filter::Trash && id == "trash")
                || matches!(&filter,Filter::Label(value)if value==&id)
            {
                self.navigation.select_row(Some(&row));
            }
        }
        self.updating.set(false);
    }

    fn refresh_entries(&self) {
        let (mut cards, selected, filter, busy, trash_count) = {
            let s = self.state.borrow();
            if !s.unlocked {
                return;
            }
            let Some(v) = s.vault.as_ref() else {
                return;
            };
            let filter = s.filter.clone();
            let cards = match &filter {
                Filter::Expiring => v.expiring_cards(),
                Filter::Archived => v.archived_cards(),
                Filter::Trash => v.trashed_cards(),
                _ => v.cards(),
            };
            (
                cards,
                s.selected.clone(),
                filter,
                s.busy,
                v.trashed_cards().len(),
            )
        };
        self.empty_trash_button.set_visible(filter == Filter::Trash);
        self.empty_trash_button
            .set_sensitive(filter == Filter::Trash && trash_count > 0 && !busy);
        self.add_button
            .set_sensitive(!busy && !matches!(&filter, Filter::Archived | Filter::Trash));
        let query = self.search.text().to_lowercase();
        cards.retain(|c| {
            let filter = match &filter {
                Filter::All => true,
                Filter::Favorites => c.favorite,
                Filter::Expiring => c.expiration.is_some(),
                Filter::Archived | Filter::Trash => true,
                Filter::Label(id) => c.label_ids.contains(id),
            };
            filter
                && (query.is_empty()
                    || c.title.to_lowercase().contains(&query)
                    || c.fields
                        .iter()
                        .filter(|f| {
                            matches!(
                                f.effective_kind().to_lowercase().as_str(),
                                "login" | "email" | "website" | "url"
                            )
                        })
                        .any(|f| f.value.to_lowercase().contains(&query)))
        });
        if filter == Filter::Expiring {
            cards.sort_by_key(|c| {
                c.expiration
                    .map(|expiration| expiration.expires_at_millis)
                    .unwrap_or(i64::MAX)
            });
        } else {
            cards.sort_by_key(|c| c.title.to_lowercase());
        }
        self.updating.set(true);
        clear(&self.entries);
        let mut selection = None;
        for card in &cards {
            let line = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            line.set_margin_start(12);
            line.set_margin_end(12);
            line.set_margin_top(11);
            line.set_margin_bottom(11);
            line.append(&self.avatar(card, 36));
            let labels = gtk::Box::new(gtk::Orientation::Vertical, 3);
            labels.set_hexpand(true);
            let title = text(&card.title, "entry-title");
            title.set_ellipsize(gtk::pango::EllipsizeMode::End);
            labels.append(&title);
            let fallback = tr(if card.is_passkey {
                "Passkey"
            } else {
                "Password entry"
            });
            let login = card
                .fields
                .iter()
                .find(|f| {
                    matches!(
                        f.effective_kind().to_lowercase().as_str(),
                        "login" | "email"
                    )
                })
                .map(|f| f.value.as_str())
                .unwrap_or(&fallback);
            let login = text(login, "muted");
            login.set_ellipsize(gtk::pango::EllipsizeMode::End);
            labels.append(&login);
            if filter == Filter::Expiring {
                if let Some(expiration) = card.expiration {
                    let status = match expiration.status {
                        vault::ExpirationStatus::Expired => tr("Expired"),
                        vault::ExpirationStatus::Expiring => tr("Expiring soon"),
                    };
                    labels.append(&text(&status, "muted"));
                }
            }
            line.append(&labels);
            if card.is_passkey {
                line.append(&passkey_badge());
            }
            if card.favorite {
                line.append(&gtk::Image::from_icon_name("starred-symbolic"));
            }
            let row = gtk::ListBoxRow::new();
            row.set_widget_name(&card.id);
            row.set_child(Some(&line));
            self.entries.append(&row);
            if Some(&card.id) == selected.as_ref() {
                selection = Some(row);
            }
        }
        let selection = selection.or_else(|| self.entries.row_at_index(0));
        self.entries.select_row(selection.as_ref());
        self.state.borrow_mut().selected = selection.map(|r| r.widget_name().to_string());
        self.updating.set(false);
        let count = cards.len();
        self.count.set_text(
            &ntr("{count} entry", "{count} entries", count as u64)
                .replace("{count}", &count.to_string()),
        );
        self.show_detail();
        self.pump_icons();
    }

    fn current_card(&self) -> Option<Card> {
        let s = self.state.borrow();
        let vault = s.vault.as_ref()?;
        let cards = match &s.filter {
            Filter::Expiring => vault.expiring_cards(),
            Filter::Archived => vault.archived_cards(),
            Filter::Trash => vault.trashed_cards(),
            _ => vault.cards(),
        };
        cards
            .into_iter()
            .find(|c| Some(&c.id) == s.selected.as_ref())
    }

    fn avatar(&self, card: &Card, size: i32) -> gtk::Box {
        let box_ = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        box_.set_size_request(size, size);
        box_.set_hexpand(false);
        box_.set_valign(gtk::Align::Center);
        box_.add_css_class("avatar");
        let origin = if self.icons_enabled.is_active() {
            card.fields
                .iter()
                .filter(|f| {
                    matches!(
                        f.effective_kind().to_lowercase().as_str(),
                        "website" | "url"
                    )
                })
                .find_map(|f| favicons::website_origin(&f.value))
        } else {
            None
        };
        let texture = origin
            .as_ref()
            .and_then(|o| self.state.borrow().icons.get(o).cloned().flatten());
        if let Some(texture) = texture {
            let picture = gtk::Picture::for_paintable(&texture);
            picture.set_size_request(size - 8, size - 8);
            picture.set_margin_start(4);
            picture.set_margin_end(4);
            picture.set_margin_top(4);
            picture.set_margin_bottom(4);
            picture.set_can_shrink(true);
            box_.append(&picture);
            box_.add_css_class("website-icon");
        } else {
            let letter = text(
                &card
                    .title
                    .chars()
                    .next()
                    .unwrap_or('?')
                    .to_uppercase()
                    .to_string(),
                "",
            );
            letter.set_xalign(0.5);
            letter.set_hexpand(true);
            box_.append(&letter);
        }
        if let Some(origin) = origin {
            box_.set_widget_name(&format!("icon:{origin}"));
            let mut s = self.state.borrow_mut();
            if !s.icons.contains_key(&origin) && s.pending_icons.insert(origin.clone()) {
                s.icon_queue.push_back(origin);
            }
        }
        box_
    }

    fn totp_row(&self, field: &Field) -> gtk::Box {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        row.add_css_class("field");
        let values = gtk::Box::new(gtk::Orientation::Vertical, 4);
        values.set_hexpand(true);
        values.append(&text(&field.name, "muted"));
        let value = gtk::Button::new();
        value.set_widget_name("totp-value");
        value.add_css_class("credential-value");
        value.add_css_class("flat");
        value.set_halign(gtk::Align::Fill);
        value.set_tooltip_text(Some(&tr(
            "Click to copy · Clipboard is cleared after 30 seconds",
        )));
        values.append(&value);
        row.append(&values);

        let copy = gtk::Button::from_icon_name("edit-copy-symbolic");
        copy.set_widget_name("totp-copy");
        copy.add_css_class("flat");
        copy.set_tooltip_text(Some(&tr("Copy")));

        let Ok(totp) = totp::Totp::parse(&field.value) else {
            set_totp_label(&value, &tr("Invalid or unsupported TOTP configuration."));
            value.set_sensitive(false);
            copy.set_sensitive(false);
            row.append(&copy);
            return row;
        };
        let totp = Rc::new(totp);
        let progress = gtk::DrawingArea::new();
        progress.set_widget_name("totp-progress");
        progress.set_size_request(20, 20);
        progress.set_valign(gtk::Align::Center);
        let fraction = Rc::new(Cell::new(0.0_f64));
        let draw_fraction = fraction.clone();
        progress.set_draw_func(move |area, context, width, height| {
            let color = area.style_context().color();
            let (red, green, blue) = (
                f64::from(color.red()),
                f64::from(color.green()),
                f64::from(color.blue()),
            );
            let radius = f64::from(width.min(height)) / 2.0 - 2.0;
            let center = (f64::from(width) / 2.0, f64::from(height) / 2.0);
            context.set_line_width(3.0);
            context.set_source_rgba(red, green, blue, 0.2);
            context.arc(center.0, center.1, radius, 0.0, std::f64::consts::TAU);
            if let Err(error) = context.stroke() {
                eprintln!("Cannot draw TOTP indicator: {error}");
            }
            context.set_source_rgba(red, green, blue, 1.0);
            let start = -std::f64::consts::FRAC_PI_2;
            context.arc(
                center.0,
                center.1,
                radius,
                start,
                start + std::f64::consts::TAU * draw_fraction.get(),
            );
            if let Err(error) = context.stroke() {
                eprintln!("Cannot draw TOTP indicator: {error}");
            }
        });
        row.append(&progress);
        let remaining = text("", "muted");
        remaining.set_widget_name("totp-remaining");
        row.append(&remaining);
        row.append(&copy);

        let copy_code: Rc<dyn Fn()> = {
            let weak = self.weak.borrow().clone();
            let totp = totp.clone();
            Rc::new(move || {
                if let Some(ui) = weak.upgrade() {
                    match totp.now() {
                        Ok(code) => ui.copy_value(&code.value),
                        Err(_) => ui
                            .status
                            .set_text(&tr("Cannot calculate TOTP: system clock is invalid.")),
                    }
                }
            })
        };
        let click = copy_code.clone();
        value.connect_clicked(move |_| click());
        copy.connect_clicked(move |_| copy_code());

        let update = {
            let value = value.downgrade();
            let copy = copy.downgrade();
            let progress = progress.downgrade();
            let remaining = remaining.downgrade();
            let totp = Rc::downgrade(&totp);
            let weak = self.weak.borrow().clone();
            move || {
                let (
                    Some(ui),
                    Some(value),
                    Some(copy),
                    Some(progress),
                    Some(remaining),
                    Some(totp),
                ) = (
                    weak.upgrade(),
                    value.upgrade(),
                    copy.upgrade(),
                    progress.upgrade(),
                    remaining.upgrade(),
                    totp.upgrade(),
                )
                else {
                    return glib::ControlFlow::Break;
                };
                if !ui.state.borrow().unlocked {
                    return glib::ControlFlow::Break;
                }
                match totp.now() {
                    Ok(code) => {
                        set_totp_label(&value, &code.value);
                        value.set_sensitive(true);
                        copy.set_sensitive(true);
                        progress.set_visible(true);
                        remaining.set_visible(true);
                        fraction.set(code.remaining as f64 / code.period as f64);
                        let description = ntr(
                            "{count} second remaining",
                            "{count} seconds remaining",
                            code.remaining,
                        )
                        .replace("{count}", &code.remaining.to_string());
                        progress.set_tooltip_text(Some(&description));
                        remaining.set_text(&format!("{} s", code.remaining));
                        remaining.set_tooltip_text(Some(&description));
                        progress.queue_draw();
                    }
                    Err(_) => {
                        set_totp_label(
                            &value,
                            &tr("Cannot calculate TOTP: system clock is invalid."),
                        );
                        value.set_sensitive(false);
                        copy.set_sensitive(false);
                        progress.set_visible(false);
                        remaining.set_visible(false);
                    }
                }
                glib::ControlFlow::Continue
            }
        };
        update();
        glib::timeout_add_local(Duration::from_millis(250), update);
        row
    }

    fn show_detail(&self) {
        clear(&self.detail);
        let Some(card) = self.current_card() else {
            self.detail
                .append(&text(&tr("Your passwords, at a glance."), "heading"));
            let message = if !self.search.text().is_empty() {
                tr("No matching entries.")
            } else {
                match &self.state.borrow().filter {
                    Filter::Expiring => tr("No expired or soon-to-expire entries."),
                    Filter::Archived => tr("No archived entries."),
                    Filter::Trash => tr("Trash is empty."),
                    _ => tr("Select an entry or add your first password."),
                }
            };
            self.detail.append(&text(&message, "muted"));
            return;
        };
        let header = gtk::Box::new(gtk::Orientation::Horizontal, 18);
        header.append(&self.avatar(&card, 60));
        let title = text(&card.title, "detail-title");
        title.set_wrap(true);
        title.set_hexpand(true);
        header.append(&title);
        if card.is_passkey {
            header.append(&passkey_badge());
        }
        let edit = action(&tr("Edit"), "document-edit-symbolic");
        edit.set_widget_name("edit-entry");
        if card.is_passkey {
            edit.set_sensitive(false);
            edit.set_tooltip_text(Some(&tr("Passkey — editing is not supported")));
        } else {
            edit.add_css_class("requires-edit");
            edit.set_sensitive(!self.state.borrow().busy);
        }
        let weak = self.weak.borrow().clone();
        edit.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.edit(false);
            }
        });
        if !card.deleted {
            header.append(&edit);
        }
        self.detail.append(&header);
        if card.is_passkey {
            self.detail
                .append(&text(&tr("Passkey — editing is not supported"), "muted"));
        }
        self.detail
            .append(&text(&tr("Credentials"), "section-title"));
        let group = gtk::Box::new(gtk::Orientation::Vertical, 0);
        group.add_css_class("card");
        for field in &card.fields {
            if field.kind.eq_ignore_ascii_case("one_time_password") {
                group.append(&self.totp_row(field));
                continue;
            }
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            row.add_css_class("field");
            let values = gtk::Box::new(gtk::Orientation::Vertical, 4);
            values.set_hexpand(true);
            let public = matches!(
                field.effective_kind().to_lowercase().as_str(),
                "login" | "email" | "website" | "url"
            );
            values.append(&text(&field.name, "muted"));
            let value = gtk::Button::with_label(if public {
                &field.value
            } else {
                "••••••••••••"
            });
            value.set_widget_name(if public {
                "public-value"
            } else {
                "secret-value"
            });
            value.add_css_class("credential-value");
            value.add_css_class("flat");
            if !public {
                value.add_css_class("secret");
            }
            value.set_tooltip_text(Some(&tr(
                "Click to copy · Clipboard is cleared after 30 seconds",
            )));
            value.set_halign(gtk::Align::Fill);
            if let Some(label) = value.child().and_downcast::<gtk::Label>() {
                label.set_xalign(0.0);
                label.set_wrap(true);
                label.set_wrap_mode(gtk::pango::WrapMode::WordChar);
                label.set_max_width_chars(60);
            }
            let weak = self.weak.borrow().clone();
            let secret = Zeroizing::new(field.value.clone());
            value.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.copy_value(&secret);
                }
            });
            values.append(&value);
            if field.effective_kind().eq_ignore_ascii_case("password") {
                let login = card
                    .fields
                    .iter()
                    .find(|f| {
                        matches!(
                            f.effective_kind().to_lowercase().as_str(),
                            "login" | "email"
                        )
                    })
                    .map(|f| f.value.as_str())
                    .unwrap_or("");
                values.append(&dialogs::strength_widget(
                    &field.value,
                    &[&card.title, login],
                ));
            }
            row.append(&values);
            if !public {
                let reveal = gtk::ToggleButton::with_label(&tr("Show"));
                reveal.add_css_class("flat");
                let label = value.clone();
                let weak = self.weak.borrow().clone();
                let secret = Zeroizing::new(field.value.clone());
                reveal.connect_toggled(move |toggle| {
                    if let Some(ui) = weak.upgrade() {
                        if ui.state.borrow().unlocked {
                            label.set_label(if toggle.is_active() {
                                &secret
                            } else {
                                "••••••••••••"
                            });
                            toggle.set_label(&if toggle.is_active() {
                                tr("Hide")
                            } else {
                                tr("Show")
                            });
                        }
                    }
                });
                row.append(&reveal);
            }
            let copy = gtk::Button::from_icon_name("edit-copy-symbolic");
            copy.add_css_class("flat");
            copy.set_tooltip_text(Some(&tr("Copy")));
            let weak = self.weak.borrow().clone();
            let secret = Zeroizing::new(field.value.clone());
            copy.connect_clicked(move |_| {
                if let Some(ui) = weak.upgrade() {
                    ui.copy_value(&secret);
                }
            });
            row.append(&copy);
            group.append(&row);
        }
        self.detail.append(&group);
        if !card.attachments.is_empty() {
            self.detail
                .append(&text(&tr("Attachments"), "section-title"));
            let attachments = gtk::Box::new(gtk::Orientation::Vertical, 0);
            attachments.set_widget_name("attachment-list");
            attachments.add_css_class("card");
            for attachment in &card.attachments {
                let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                row.add_css_class("field");
                let label = text(&attachment.name, "");
                label.set_hexpand(true);
                label.set_wrap(true);
                row.append(&label);
                if attachment.supported {
                    for (label, open) in [(tr("Export"), false), (tr("Open"), true)] {
                        let button = gtk::Button::with_label(&label);
                        button.add_css_class("requires-edit");
                        button.set_sensitive(!self.state.borrow().busy);
                        let weak = self.weak.borrow().clone();
                        let id = card.id.clone();
                        let name = attachment.name.clone();
                        let index = attachment.index;
                        button.connect_clicked(move |_| {
                            if let Some(ui) = weak.upgrade() {
                                ui.request_attachment_export(&id, index, &name, open);
                            }
                        });
                        row.append(&button);
                    }
                } else {
                    row.append(&text(&tr("Unsupported attachment"), "muted"));
                }
                attachments.append(&row);
            }
            self.detail.append(&attachments);
        }
        let metadata = gtk::Box::new(gtk::Orientation::Vertical, 14);
        metadata.add_css_class("card");
        metadata.add_css_class("metadata");
        let label_row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let name = text(&tr("Label"), "");
        name.set_hexpand(true);
        label_row.append(&name);
        let names = {
            let s = self.state.borrow();
            s.vault
                .as_ref()
                .map(|v| {
                    v.labels()
                        .into_iter()
                        .filter(|l| card.label_ids.contains(&l.id))
                        .map(|l| l.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default()
        };
        let no_label = tr("No label");
        label_row.append(&text(
            if names.is_empty() { &no_label } else { &names },
            "muted",
        ));
        metadata.append(&label_row);
        let favorite_row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let label = text(&tr("Favorite"), "");
        label.set_hexpand(true);
        favorite_row.append(&label);
        let favorite = gtk::Switch::new();
        favorite.add_css_class("requires-edit");
        favorite.set_active(card.favorite);
        favorite.set_sensitive(!self.state.borrow().busy && !card.deleted);
        let weak = self.weak.borrow().clone();
        let id = card.id.clone();
        favorite.connect_state_set(move |_, checked| {
            if let Some(ui) = weak.upgrade() {
                let result = {
                    let mut s = ui.state.borrow_mut();
                    s.vault.as_mut().map(|v| v.set_favorite(&id, checked))
                };
                if let Some(result) = result {
                    match result {
                        Ok(_) => ui.persist(),
                        Err(e) => ui.status.set_text(&e.to_string()),
                    }
                }
            }
            glib::Propagation::Proceed
        });
        favorite_row.append(&favorite);
        metadata.append(&favorite_row);
        self.detail.append(&metadata);
        if !card.notes.is_empty() {
            self.detail.append(&text(&tr("Note"), "section-title"));
            let notes = text(&card.notes, "note");
            notes.set_wrap(true);
            notes.set_selectable(true);
            notes.add_css_class("card");
            self.detail.append(&notes);
        }
        let spacer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        spacer.set_vexpand(true);
        self.detail.append(&spacer);
        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        actions.set_halign(gtk::Align::End);
        if card.deleted {
            actions.append(&self.lifecycle_button(
                &tr("Restore from trash"),
                "edit-undo-symbolic",
                card.id.clone(),
                CardAction::Restore,
            ));
            actions.append(&self.lifecycle_button(
                &tr("Archive entry"),
                "package-x-generic-symbolic",
                card.id.clone(),
                CardAction::Archive,
            ));
        } else if card.archived {
            actions.append(&self.lifecycle_button(
                &tr("Unarchive entry"),
                "folder-symbolic",
                card.id.clone(),
                CardAction::Unarchive,
            ));
        } else {
            actions.append(&self.lifecycle_button(
                &tr("Archive entry"),
                "package-x-generic-symbolic",
                card.id.clone(),
                CardAction::Archive,
            ));
        }
        let delete = gtk::Button::with_label(&tr(if card.deleted {
            "Delete permanently"
        } else {
            "Delete entry"
        }));
        delete.set_widget_name(if card.deleted {
            "delete-permanently"
        } else {
            "delete-entry"
        });
        delete.add_css_class("requires-edit");
        delete.add_css_class("flat");
        delete.add_css_class("destructive-action");
        delete.set_sensitive(!self.state.borrow().busy);
        let weak = self.weak.borrow().clone();
        let id = card.id.clone();
        let delete_action = if card.deleted {
            CardAction::DeletePermanently
        } else {
            CardAction::Delete
        };
        delete.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.request_card_action(&id, delete_action);
            }
        });
        actions.append(&delete);
        self.detail.append(&actions);
    }

    fn lifecycle_button(
        &self,
        label: &str,
        icon: &str,
        id: String,
        card_action: CardAction,
    ) -> gtk::Button {
        let button = action(label, icon);
        button.set_widget_name(match card_action {
            CardAction::Delete => "delete-entry",
            CardAction::DeletePermanently => "delete-permanently",
            CardAction::Archive => "archive-entry",
            CardAction::Unarchive => "unarchive-entry",
            CardAction::Restore => "restore-entry",
        });
        button.add_css_class("flat");
        button.set_sensitive(!self.state.borrow().busy);
        let weak = self.weak.borrow().clone();
        button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.request_card_action(&id, card_action);
            }
        });
        button
    }

    fn request_attachment_export(&self, id: &str, index: usize, name: &str, open: bool) {
        let guard = self.guard();
        if !guard() {
            return;
        }
        let snapshot = {
            let state = self.state.borrow();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            vault.snapshot_digest()
        };
        let dialog = gtk::MessageDialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .text(tr("Export attachment?"))
            .secondary_text(tr("The exported file is stored unencrypted and remains on disk. Other applications may copy it. Existing files are never replaced. A private temporary file may remain after a crash."))
            .build();
        dialog.set_application(Some(&self.application));
        dialog.add_button(&tr("Cancel"), gtk::ResponseType::Cancel);
        dialog.add_button(&tr("Continue"), gtk::ResponseType::Accept);
        let weak = self.weak.borrow().clone();
        let id = id.to_owned();
        let name = name.to_owned();
        dialog.connect_response(move |dialog, response| {
            dialog.close();
            if response != gtk::ResponseType::Accept || !guard() {
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            let chooser = gtk::FileChooserNative::builder()
                .transient_for(&ui.window)
                .title(tr("Export attachment"))
                .action(gtk::FileChooserAction::Save)
                .accept_label(tr("Export"))
                .cancel_label(tr("Cancel"))
                .build();
            let basename = std::path::Path::new(&name)
                .file_name()
                .and_then(|part| part.to_str())
                .filter(|part| !part.is_empty() && !part.contains('\0'))
                .unwrap_or("attachment");
            chooser.set_current_name(basename);
            let weak = weak.clone();
            let id = id.clone();
            let guard = guard.clone();
            chooser.connect_response(move |chooser, response| {
                let path = chooser.file().and_then(|file| file.path());
                chooser.destroy();
                if response != gtk::ResponseType::Accept || !guard() {
                    return;
                }
                let Some(ui) = weak.upgrade() else { return };
                let result = (|| -> anyhow::Result<()> {
                    let path = path.ok_or_else(|| {
                        anyhow::anyhow!("{}", tr("Choose a local export destination."))
                    })?;
                    {
                        let state = ui.state.borrow();
                        let vault = state.vault.as_ref().ok_or_else(|| {
                            anyhow::anyhow!("{}", tr("The database is unavailable."))
                        })?;
                        anyhow::ensure!(
                            vault.snapshot_digest() == snapshot && !vault.dirty,
                            "{}",
                            tr("The database changed; select the attachment again.")
                        );
                        vault.export_attachment(&id, index, &path)?;
                    }
                    if open {
                        let uri = gio::File::for_path(&path).uri();
                        gio::AppInfo::launch_default_for_uri(&uri, None::<&gio::AppLaunchContext>)
                            .map_err(|error| {
                                anyhow::anyhow!(
                                    "{}",
                                    tr("The file was exported, but could not be opened: {error}")
                                        .replace("{error}", &error.to_string())
                                )
                            })?;
                    }
                    Ok(())
                })();
                match result {
                    Ok(()) => ui.status.set_text(&tr("Attachment exported in plaintext.")),
                    Err(error) => {
                        let message = tr("Attachment operation failed: {error}")
                            .replace("{error}", &format!("{error:#}"));
                        ui.status.set_text(&message);
                        let error_dialog = gtk::MessageDialog::builder()
                            .transient_for(&ui.window)
                            .modal(true)
                            .message_type(gtk::MessageType::Error)
                            .text(&message)
                            .build();
                        error_dialog.add_button(&tr("Close"), gtk::ResponseType::Close);
                        error_dialog.connect_response(|dialog, _| dialog.close());
                        error_dialog.present();
                    }
                }
            });
            chooser.show();
        });
        dialog.present();
    }

    fn guard(&self) -> dialogs::Guard {
        let weak = self.weak.borrow().clone();
        let generation = self.state.borrow().generation;
        Rc::new(move || {
            weak.upgrade().is_some_and(|ui| {
                ui.activity.set(Instant::now());
                let s = ui.state.borrow();
                s.unlocked && !s.busy && s.generation == generation
            })
        })
    }
    fn copy_callback(&self) -> dialogs::CopyCallback {
        let weak = self.weak.borrow().clone();
        Rc::new(move |value| {
            if let Some(ui) = weak.upgrade() {
                ui.copy_value(value);
            }
        })
    }
    fn generate(&self) {
        if !(self.guard())() {
            return;
        }
        let dialog = dialogs::generator(
            self.window.upcast_ref(),
            self.guard(),
            self.copy_callback(),
            None,
        );
        dialog.present();
    }
    fn edit(&self, new: bool) {
        if !(self.guard())() {
            return;
        }
        let card = if new { None } else { self.current_card() };
        if !new && card.as_ref().is_none_or(|card| card.deleted) {
            return;
        }
        if card.as_ref().is_some_and(|card| card.is_passkey) {
            self.status
                .set_text(&tr("Passkey — editing is not supported"));
            return;
        }
        let id = card.as_ref().map(|c| c.id.clone());
        let weak = self.weak.borrow().clone();
        let generation = self.state.borrow().generation;
        let baseline = self
            .state
            .borrow()
            .vault
            .as_ref()
            .map(Vault::snapshot_digest);
        let card_revision = match (&id, self.state.borrow().vault.as_ref()) {
            (Some(id), Some(vault)) => match vault.card_revision(id) {
                Ok(revision) => Some(revision),
                Err(error) => {
                    self.status.set_text(&error.to_string());
                    return;
                }
            },
            _ => None,
        };
        let save = Rc::new(
            move |title: String,
                  fields: Vec<Field>,
                  notes: String,
                  edits: Vec<vault::AttachmentEdit>| {
                let Some(ui) = weak.upgrade() else {
                    anyhow::bail!("{}", tr("The database is unavailable."));
                };
                let result = {
                    let mut s = ui.state.borrow_mut();
                    if !s.unlocked || s.busy || s.generation != generation {
                        anyhow::bail!("{}", tr("The session is no longer available."));
                    }
                    s.vault.as_mut().map(|v| {
                        anyhow::ensure!(
                            Some(v.snapshot_digest()) == baseline,
                            "{}",
                            tr("The database changed; reopen the editor.")
                        );
                        if let Some(id) = id.as_deref() {
                            anyhow::ensure!(
                                !v.card_is_passkey(id)?,
                                "{}",
                                tr("Passkey — editing is not supported")
                            );
                            anyhow::ensure!(
                                Some(v.card_revision(id)?) == card_revision,
                                "{}",
                                tr("The database changed; reopen the editor.")
                            );
                        }
                        v.upsert_with_attachments(id.as_deref(), &title, &fields, &notes, &edits)
                    })
                };
                let id = result
                    .ok_or_else(|| anyhow::anyhow!("{}", tr("The database is unavailable.")))??;
                ui.state.borrow_mut().selected = Some(id);
                ui.persist();
                Ok(())
            },
        );
        let dialog = dialogs::editor(
            self.window.upcast_ref(),
            card,
            self.guard(),
            save,
            self.copy_callback(),
        );
        dialog.present();
    }

    fn persist(&self) {
        let result = {
            let mut s = self.state.borrow_mut();
            s.vault.as_mut().map(Vault::save)
        };
        match result {
            Some(Ok(_)) => {
                self.status
                    .set_text(&tr("Saved locally · Encrypted backup created"));
                self.state.borrow_mut().recovery = None;
                self.refresh();
                self.sync();
            }
            Some(Err(e)) => {
                self.status.set_text(&tr("Saving failed. Changes can be recovered in encrypted form until saved: {error}").replace("{error}", &e.to_string()));
                self.refresh();
            }
            None => {}
        }
    }
    fn sync(&self) {
        let pair = {
            let mut s = self.state.borrow_mut();
            if !s.unlocked || s.busy || s.session.is_none() {
                return;
            }
            let Some(mut vault) = s.vault.take() else {
                return;
            };
            let session = s.session.take().unwrap();
            if vault.dirty {
                // Checkpoint before dispatch: lock may exec the process while
                // the worker is waiting on the network. Its disk baseline must
                // never advance behind an older in-memory recovery snapshot.
                if let Err(error) = vault.save() {
                    s.vault = Some(vault);
                    s.session = Some(session);
                    self.status
                            .set_text(&tr("Drive synchronization paused: changes could not be saved locally. {error}").replace("{error}", &error.to_string()));
                    return;
                }
            }
            s.recovery = None;
            debug_assert!(!vault.dirty);
            s.busy = true;
            (vault, session)
        };
        self.status.set_text(&tr("Synchronizing Drive…"));
        self.update_source();
        let sender = self.sender.clone();
        std::thread::spawn(move || {
            let (mut vault, mut session) = pair;
            let result = session.sync(&mut vault).map_err(|e| e.to_string());
            let _ = sender.send(Job::Sync(vault, Box::new(session), result));
        });
    }

    fn merge_item_view(&self, heading: &str, item: Option<&MergeItem>) -> gtk::Box {
        let container = gtk::Box::new(gtk::Orientation::Vertical, 6);
        container.set_hexpand(true);
        container.append(&text(heading, "section-title"));
        let Some(item) = item else {
            container.append(&text(&tr("Item absent"), "muted"));
            return container;
        };
        let kind = match item.kind.as_str() {
            "card" => tr("Card"),
            "label" => tr("Label"),
            "ghost" => tr("Permanently deleted"),
            _ => tr("Unknown item"),
        };
        container.append(&text(&kind, "muted"));
        if !item.title.is_empty() {
            let title = text(&item.title, "");
            title.set_wrap(true);
            container.append(&title);
        }
        if item.archived {
            container.append(&text(&tr("Archived"), "muted"));
        }
        if item.deleted {
            container.append(&text(&tr("In trash"), "muted"));
        }
        for field in &item.fields {
            container.append(&text(&field.name, "muted"));
            container.append(&self.merge_secret_view(&field.value));
        }
        if !item.notes.is_empty() {
            container.append(&text(&tr("Note"), "muted"));
            container.append(&self.merge_secret_view(&item.notes));
        }
        if item.kind == "card" {
            container.append(&text(&tr("Attachments"), "muted"));
            if item.attachments.is_empty() {
                container.append(&text(&tr("No attachments"), ""));
            } else {
                for attachment in &item.attachments {
                    container.append(&text(&attachment.name, ""));
                }
            }
            let warning = text(
                &tr("Choosing this version replaces all attachments."),
                "muted",
            );
            warning.set_wrap(true);
            container.append(&warning);
        }
        container
    }

    fn merge_secret_view(&self, value: &str) -> gtk::Box {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let label = text("••••••••", "");
        label.set_hexpand(true);
        label.set_wrap(true);
        let toggle = gtk::ToggleButton::with_label(&tr("Show"));
        let secret = Zeroizing::new(value.to_owned());
        let shown = label.clone();
        toggle.connect_toggled(move |button| {
            shown.set_text(if button.is_active() {
                &secret
            } else {
                "••••••••"
            });
            button.set_label(&if button.is_active() {
                tr("Hide")
            } else {
                tr("Show")
            });
        });
        row.append(&label);
        row.append(&toggle);
        row
    }

    fn show_merge_conflicts(&self, pending: PendingMerge) {
        let guard = self.guard();
        if !guard() {
            return;
        }
        let conflicts = pending.conflicts.clone();
        let pending = RefCell::new(Some(pending));
        let weak = self.weak.borrow().clone();
        let dialog = self.merge_conflict_dialog(&conflicts, guard, move |choices| {
            if let (Some(ui), Some(pending)) = (weak.upgrade(), pending.borrow_mut().take()) {
                ui.resolve_merge(pending, choices);
            }
        });
        dialog.present();
    }

    fn merge_conflict_dialog(
        &self,
        conflicts: &[MergeConflict],
        guard: dialogs::Guard,
        apply: impl Fn(HashMap<String, MergeChoice>) + 'static,
    ) -> gtk::Dialog {
        let dialog = gtk::Dialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .title(tr("Resolve synchronization conflicts"))
            .default_width(850)
            .default_height(600)
            .build();
        dialog.set_widget_name("merge-conflicts");
        dialog.add_button(&tr("Cancel"), gtk::ResponseType::Cancel);
        dialog.add_button(&tr("Apply choices"), gtk::ResponseType::Accept);
        let content = gtk::Box::new(gtk::Orientation::Vertical, 16);
        content.set_margin_start(20);
        content.set_margin_end(20);
        content.set_margin_top(20);
        content.set_margin_bottom(20);
        let info = text(
            &tr("Choose a complete version for each conflict. The other version, including any undisplayed data, remains only in an encrypted backup."),
            "muted",
        );
        info.set_wrap(true);
        content.append(&info);
        let mut selectors = Vec::new();
        for conflict in conflicts {
            let group = gtk::Box::new(gtk::Orientation::Vertical, 8);
            group.add_css_class("card");
            group.append(&text(
                &format!("{} {}", tr("Item ID:"), conflict.id),
                "muted",
            ));
            let versions = gtk::Box::new(gtk::Orientation::Horizontal, 20);
            versions.append(&self.merge_item_view(&tr("Local version"), conflict.local.as_ref()));
            versions.append(&self.merge_item_view(&tr("Drive version"), conflict.remote.as_ref()));
            group.append(&versions);
            let selection = gtk::DropDown::from_strings(&[
                &tr("Choose a version"),
                &tr("Keep local version"),
                &tr("Keep Drive version"),
            ]);
            selection.set_widget_name(&format!("merge-choice-{}", conflict.id));
            group.append(&selection);
            selectors.push((conflict.id.clone(), selection));
            content.append(&group);
        }
        let warning = text("", "muted");
        warning.set_widget_name("merge-warning");
        warning.set_wrap(true);
        content.append(&warning);
        let scroll = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&content)
            .build();
        dialog.content_area().append(&scroll);
        dialog.connect_response(move |dialog, response| {
            if response != gtk::ResponseType::Accept || !guard() {
                dialog.close();
                return;
            }
            let mut choices = HashMap::new();
            for (id, selector) in &selectors {
                let choice = match selector.selected() {
                    1 => MergeChoice::Local,
                    2 => MergeChoice::Remote,
                    _ => {
                        warning.set_text(&tr("Choose a version for every conflict."));
                        return;
                    }
                };
                choices.insert(id.clone(), choice);
            }
            dialog.close();
            apply(choices);
        });
        dialog
    }

    fn resolve_merge(&self, pending: PendingMerge, choices: HashMap<String, MergeChoice>) {
        let pair = {
            let mut state = self.state.borrow_mut();
            if !state.unlocked || state.busy {
                return;
            }
            if state.vault.is_none() || state.session.is_none() {
                self.status.set_text(&tr("The vault is not available."));
                return;
            }
            let vault = state.vault.take().unwrap();
            let session = state.session.take().unwrap();
            state.busy = true;
            (vault, session)
        };
        self.status.set_text(&tr("Synchronizing Drive…"));
        self.update_source();
        let sender = self.sender.clone();
        std::thread::spawn(move || {
            let (mut vault, mut session) = pair;
            let result = session
                .resolve_merge(&mut vault, pending, &choices)
                .map_err(|error| error.to_string());
            let _ = sender.send(Job::Sync(vault, Box::new(session), result));
        });
    }

    fn copy_value(&self, value: &str) {
        if !self.state.borrow().unlocked {
            return;
        }
        self.activity.set(Instant::now());
        let provider = gdk::ContentProvider::for_value(&value.to_value());
        let clipboard = self.window.clipboard();
        if clipboard.set_content(Some(&provider)).is_err() {
            return;
        }
        let generation = {
            let mut s = self.state.borrow_mut();
            s.clipboard = Some(provider);
            s.clipboard_generation += 1;
            s.clipboard_generation
        };
        self.status
            .set_text(&tr("Copied · Clipboard is cleared after 30 seconds"));
        let weak = self.weak.borrow().clone();
        glib::timeout_add_local_once(Duration::from_secs(30), move || {
            if let Some(ui) = weak.upgrade() {
                if ui.state.borrow().clipboard_generation == generation {
                    ui.clear_clipboard();
                }
            }
        });
    }
    fn clear_clipboard(&self) {
        let provider = self.state.borrow_mut().clipboard.take();
        let clipboard = self.window.clipboard();
        if provider.is_some() && clipboard.content() == provider {
            let _ = clipboard.set_content(None::<&gdk::ContentProvider>);
        }
    }

    fn lock(&self) {
        let (path, recovery) = {
            let s = self.state.borrow();
            if !s.unlocked {
                return;
            }
            let recovery = if let Some(v) = s.vault.as_ref().filter(|v| v.dirty) {
                match Recovery::capture(v, s.session.as_ref().map(DriveSession::state)) {
                    Ok(r) => Some(r),
                    Err(_) => {
                        drop(s);
                        self.stack.set_visible_child_name("locked");
                        self.clear_clipboard();
                        session::restart_locked(
                            self.state.borrow().path.as_deref(),
                            None,
                            Some(&tr(
                                "The session was locked. Unsaved changes could not be recovered.",
                            )),
                        );
                    }
                }
            } else {
                s.recovery.clone()
            };
            (s.path.clone(), recovery)
        };
        self.stack.set_visible_child_name("locked");
        self.password.set_text("");
        self.clear_clipboard();
        let primary = gtk::prelude::WidgetExt::display(&self.window).primary_clipboard();
        if primary.is_local() {
            let _ = primary.set_content(None::<&gdk::ContentProvider>);
        }
        if self.smoke {
            let mut s = self.state.borrow_mut();
            s.unlocked = false;
            s.generation += 1;
            s.vault = None;
            s.recovery = recovery;
            s.icons.clear();
            drop(s);
            for window in self.application.windows() {
                if window != self.window.clone().upcast::<gtk::Window>() {
                    window.destroy();
                }
            }
            clear(&self.entries);
            clear(&self.navigation);
            clear(&self.detail);
            return;
        }
        let notice = recovery.as_ref().map(|_| tr("Unsaved changes are preserved in encrypted form. Unlock again to recover them and keep the app open until they are saved."));
        session::restart_locked(path.as_deref(), recovery.as_ref(), notice.as_deref());
    }

    fn request_card_action(&self, id: &str, action: CardAction) {
        let guard = self.guard();
        if !guard() {
            return;
        }
        let (title, message, accept) = match action {
            CardAction::Delete => (
                tr("Delete entry?"),
                tr("The entry will be moved to the trash."),
                tr("Delete"),
            ),
            CardAction::DeletePermanently => (
                tr("Delete entry permanently?"),
                tr("The entry content will be permanently removed. A synchronization tombstone will remain."),
                tr("Delete permanently"),
            ),
            CardAction::Archive => {
                self.apply_card_action(id, action);
                return;
            }
            CardAction::Unarchive | CardAction::Restore => {
                self.apply_card_action(id, action);
                return;
            }
        };
        let dialog = gtk::MessageDialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .text(title)
            .secondary_text(message)
            .build();
        dialog.add_button(&tr("Cancel"), gtk::ResponseType::Cancel);
        dialog.add_button(&accept, gtk::ResponseType::Accept);
        let weak = self.weak.borrow().clone();
        let id = id.to_owned();
        dialog.connect_response(move |dialog, response| {
            if response == gtk::ResponseType::Accept && guard() {
                if let Some(ui) = weak.upgrade() {
                    ui.apply_card_action(&id, action);
                }
            }
            dialog.close();
        });
        dialog.present();
    }

    fn apply_card_action(&self, id: &str, action: CardAction) {
        let result = {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_mut() else {
                self.status.set_text(&tr("The vault is not available."));
                return;
            };
            match action {
                CardAction::Delete | CardAction::DeletePermanently => vault.delete(id),
                CardAction::Archive => vault.archive(id),
                CardAction::Unarchive => vault.unarchive(id),
                CardAction::Restore => vault.restore(id),
            }
        };
        match result {
            Ok(()) => self.persist(),
            Err(error) => self.status.set_text(&error.to_string()),
        }
    }

    fn empty_trash(&self) {
        let guard = self.guard();
        if !guard() {
            return;
        }
        let dialog = gtk::MessageDialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .text(tr("Empty trash?"))
            .secondary_text(tr(
                "All entries in the trash will be permanently removed. This cannot be undone.",
            ))
            .build();
        dialog.add_button(&tr("Cancel"), gtk::ResponseType::Cancel);
        dialog.add_button(&tr("Empty trash"), gtk::ResponseType::Accept);
        let weak = self.weak.borrow().clone();
        dialog.connect_response(move |dialog, response| {
            if response == gtk::ResponseType::Accept && guard() {
                if let Some(ui) = weak.upgrade() {
                    let result = {
                        let mut state = ui.state.borrow_mut();
                        state.vault.as_mut().map(Vault::empty_trash)
                    };
                    match result {
                        Some(Ok(_)) => ui.persist(),
                        Some(Err(error)) => ui.status.set_text(&error.to_string()),
                        None => ui.status.set_text(&tr("The vault is not available.")),
                    }
                }
            }
            dialog.close();
        });
        dialog.present();
    }
    fn confirm_close(&self) {
        let dialog=gtk::MessageDialog::builder().transient_for(&self.window).modal(true).text(tr("Unsaved changes")).secondary_text(tr("Keep the app open and save the changes after unlocking. Closing discards the recovery.")).build();
        dialog.add_button(&tr("Back"), gtk::ResponseType::Cancel);
        dialog.add_button(&tr("Discard and close"), gtk::ResponseType::Accept);
        let weak = self.weak.borrow().clone();
        dialog.connect_response(move |dialog, response| {
            if response == gtk::ResponseType::Accept {
                if let Some(ui) = weak.upgrade() {
                    ui.clear_clipboard();
                    ui.application.quit();
                }
            }
            dialog.close();
        });
        dialog.present();
    }

    #[cfg(debug_assertions)]
    fn confirm_debug_export(&self) {
        let guard = self.guard();
        if !guard() {
            return;
        }
        let dialog = gtk::MessageDialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .text(tr("Export redacted XML?"))
            .secondary_text(tr("The saved database on disk will be exported in plaintext; unsaved changes are excluded. Values, notes, history and unknown content are masked. Outside history, id, autofill and color attributes are kept unmasked. Titles, field names, identifiers, types, XML names and namespaces may contain sensitive information. Review the file before sharing it."))
            .build();
        dialog.set_application(Some(&self.application));
        dialog.set_widget_name("debug-export-confirmation");
        dialog.add_button(&tr("Cancel"), gtk::ResponseType::Cancel);
        dialog.add_button(&tr("Continue"), gtk::ResponseType::Accept);
        let weak = self.weak.borrow().clone();
        dialog.connect_response(move |dialog, response| {
            dialog.close();
            if response == gtk::ResponseType::Accept && guard() {
                if let Some(ui) = weak.upgrade() {
                    ui.choose_debug_export(guard.clone());
                }
            }
        });
        dialog.present();
    }

    #[cfg(debug_assertions)]
    fn choose_debug_export(&self, guard: dialogs::Guard) {
        let chooser = gtk::FileChooserNative::builder()
            .transient_for(&self.window)
            .title(tr("Export redacted XML"))
            .action(gtk::FileChooserAction::Save)
            .accept_label(tr("Export"))
            .cancel_label(tr("Cancel"))
            .build();
        chooser.set_current_name("safeincloud-diagnostic.xml");
        let weak = self.weak.borrow().clone();
        chooser.connect_response(move |chooser, response| {
            let path = chooser.file().and_then(|file| file.path());
            chooser.destroy();
            if response == gtk::ResponseType::Accept && guard() {
                if let Some(ui) = weak.upgrade() {
                    let result = if let Some(path) = path {
                        let state = ui.state.borrow();
                        match state.vault.as_ref() {
                            Some(vault) => vault.export_redacted(&path),
                            None => Err(anyhow::anyhow!("{}", tr("The database is unavailable."))),
                        }
                    } else {
                        Err(anyhow::anyhow!(
                            "{}",
                            tr("Choose a local export destination.")
                        ))
                    };
                    match result {
                        Ok(()) => ui
                            .status
                            .set_text(&tr("Redacted XML exported. Review it before sharing.")),
                        Err(error) => ui.report_debug_export_error(&error),
                    }
                }
            }
        });
        chooser.show();
    }

    #[cfg(debug_assertions)]
    fn report_debug_export_error(&self, error: &anyhow::Error) {
        let message = tr("XML export failed: {error}").replace("{error}", &format!("{error:#}"));
        self.status.set_text(&message);
        let dialog = gtk::MessageDialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .message_type(gtk::MessageType::Error)
            .text(&message)
            .build();
        dialog.set_application(Some(&self.application));
        dialog.set_widget_name("debug-export-error");
        dialog.add_button(&tr("Close"), gtk::ResponseType::Close);
        dialog.connect_response(|dialog, _| dialog.close());
        dialog.present();
    }

    fn choose_local(&self) {
        if self.state.borrow().busy {
            return;
        }
        let chooser = gtk::FileChooserNative::builder()
            .transient_for(&self.window)
            .title(tr("Open SafeInCloud database"))
            .action(gtk::FileChooserAction::Open)
            .accept_label(tr("Open"))
            .cancel_label(tr("Cancel"))
            .build();
        let filter = gtk::FileFilter::new();
        filter.set_name(Some(&tr("SafeInCloud database (*.db)")));
        filter.add_pattern("*.db");
        chooser.add_filter(&filter);
        let weak = self.weak.borrow().clone();
        chooser.connect_response(move |chooser, response| {
            if response == gtk::ResponseType::Accept {
                if let (Some(ui), Some(path)) =
                    (weak.upgrade(), chooser.file().and_then(|f| f.path()))
                {
                    let mut s = ui.state.borrow_mut();
                    if !s.busy && !s.unlocked && s.recovery.is_none() {
                        s.path = Some(path);
                        s.session = None;
                        drop(s);
                        ui.unlock_error.set_text("");
                        ui.update_source();
                    }
                }
            }
            chooser.destroy();
        });
        chooser.show();
    }
    fn connect_drive(&self) {
        if self.state.borrow().busy || self.state.borrow().recovery.is_some() {
            return;
        }
        let drive = self.state.borrow().drive.clone();
        let Some(drive) = drive else {
            self.unlock_error
                .set_text(&tr("Drive configuration is unavailable."));
            return;
        };
        let dialog = gtk::Dialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .title(tr("Connect Google Drive"))
            .build();
        dialog.add_button(&tr("Cancel"), gtk::ResponseType::Cancel);
        dialog.add_button(&tr("Connect"), gtk::ResponseType::Accept);
        let box_ = dialog.content_area();
        box_.set_spacing(12);
        box_.set_margin_start(22);
        box_.set_margin_end(22);
        box_.set_margin_top(22);
        box_.set_margin_bottom(22);
        let info=text(&tr("The locally available original application is used as a compatibility reference for the private SafeInCloud folder."),"muted");
        info.set_wrap(true);
        info.set_max_width_chars(60);
        box_.append(&info);
        let path = gtk::Entry::builder()
            .placeholder_text(tr(
                "Path to the official SafeInCloud.exe (optional if already configured)",
            ))
            .width_chars(65)
            .build();
        box_.append(&path);
        let browse = gtk::Button::with_label(&tr("Select original file…"));
        box_.append(&browse);
        let parent = dialog.clone();
        let entry = path.clone();
        browse.connect_clicked(move |_| {
            let chooser = gtk::FileChooserNative::builder()
                .transient_for(&parent)
                .title(tr("Select official SafeInCloud.exe"))
                .action(gtk::FileChooserAction::Open)
                .build();
            let entry = entry.clone();
            chooser.connect_response(move |chooser, response| {
                if response == gtk::ResponseType::Accept {
                    if let Some(file) = chooser.file().and_then(|f| f.path()) {
                        entry.set_text(&file.to_string_lossy());
                    }
                }
                chooser.destroy();
            });
            chooser.show();
        });
        let weak = self.weak.borrow().clone();
        dialog.connect_response(move |dialog, response| {
            if response == gtk::ResponseType::Accept {
                if let Some(ui) = weak.upgrade() {
                    ui.state.borrow_mut().busy = true;
                    ui.unlock_error
                        .set_text(&tr("Complete Google sign-in in your browser…"));
                    ui.update_source();
                    let sender = ui.sender.clone();
                    let drive = drive.clone();
                    let path = path.text().to_string();
                    std::thread::spawn(move || {
                        let result = (|| {
                            if !path.trim().is_empty() {
                                drive.set_client_executable(&PathBuf::from(path.trim()))?;
                            }
                            drive.connect()?;
                            drive.discover()
                        })()
                        .map_err(|e: anyhow::Error| e.to_string());
                        let _ = sender.send(Job::Discover(result));
                    });
                }
            }
            dialog.close();
        });
        dialog.present();
    }
    fn select_candidate(&self, candidates: Vec<Candidate>) {
        let drive = self.state.borrow().drive.clone();
        let Some(drive) = drive else {
            return;
        };
        if let Some(candidate) = drive.preferred(&candidates) {
            self.open_candidate(candidate);
            return;
        }
        if candidates.is_empty() {
            self.unlock_error.set_text(&tr(
                "No SafeInCloud database found in the private Google folder.",
            ));
            return;
        }
        let dialog = gtk::Dialog::builder()
            .transient_for(&self.window)
            .modal(true)
            .title(tr("Select Drive database"))
            .build();
        dialog.add_button(&tr("Cancel"), gtk::ResponseType::Cancel);
        dialog.add_button(&tr("Open"), gtk::ResponseType::Accept);
        let names: Vec<_> = candidates
            .iter()
            .map(|c| c.name.replace('\0', "�"))
            .collect();
        let refs: Vec<_> = names.iter().map(String::as_str).collect();
        let selection = gtk::DropDown::from_strings(&refs);
        dialog.content_area().append(&selection);
        let weak = self.weak.borrow().clone();
        dialog.connect_response(move |dialog, response| {
            if response == gtk::ResponseType::Accept {
                if let (Some(ui), Some(candidate)) = (
                    weak.upgrade(),
                    candidates.get(selection.selected() as usize),
                ) {
                    ui.open_candidate(candidate.clone());
                }
            }
            dialog.close();
        });
        dialog.present();
    }
    fn open_candidate(&self, candidate: Candidate) {
        let drive = {
            let mut s = self.state.borrow_mut();
            if s.busy || s.unlocked {
                return;
            }
            s.busy = true;
            s.drive.clone()
        };
        let Some(drive) = drive else {
            return;
        };
        self.unlock_error
            .set_text(&tr("Loading encrypted Drive file…"));
        self.update_source();
        let sender = self.sender.clone();
        std::thread::spawn(move || {
            let result = drive.open_candidate(candidate).map_err(|e| e.to_string());
            let _ = sender.send(Job::Open(result));
        });
    }

    fn pump_icons(&self) {
        if !self.icons_enabled.is_active() {
            return;
        }
        loop {
            let origin = {
                let mut s = self.state.borrow_mut();
                if !s.unlocked || s.active_icons >= 4 {
                    return;
                }
                let Some(origin) = s.icon_queue.pop_front() else {
                    return;
                };
                s.active_icons += 1;
                origin
            };
            let sender = self.sender.clone();
            std::thread::spawn(move || {
                let bytes = favicons::fetch(&origin).ok();
                let _ = sender.send(Job::Icon(origin, bytes));
            });
        }
    }
    fn update_icon_widgets(&self, origin: &str) {
        let texture = self.state.borrow().icons.get(origin).cloned().flatten();
        let Some(texture) = texture else {
            return;
        };
        fn visit(widget: &gtk::Widget, name: &str, texture: &gdk::Texture) {
            if widget.widget_name() == name {
                if let Some(box_) = widget.downcast_ref::<gtk::Box>() {
                    let size = box_.width_request();
                    clear(box_);
                    let picture = gtk::Picture::for_paintable(texture);
                    picture.set_size_request(size - 8, size - 8);
                    picture.set_margin_start(4);
                    picture.set_margin_end(4);
                    picture.set_margin_top(4);
                    picture.set_margin_bottom(4);
                    box_.append(&picture);
                    box_.add_css_class("website-icon");
                }
            }
            let mut child = widget.first_child();
            while let Some(value) = child {
                visit(&value, name, texture);
                child = value.next_sibling();
            }
        }
        visit(
            self.entries.upcast_ref(),
            &format!("icon:{origin}"),
            &texture,
        );
        visit(
            self.detail.upcast_ref(),
            &format!("icon:{origin}"),
            &texture,
        );
    }

    fn screenshot(&self, path: &std::path::Path) {
        let paintable = gtk::WidgetPaintable::new(Some(&self.window));
        let snapshot = gtk::Snapshot::new();
        paintable.snapshot(
            &snapshot,
            self.window.width() as f64,
            self.window.height() as f64,
        );
        if let (Some(node), Some(renderer)) = (snapshot.to_node(), self.window.renderer()) {
            let texture = renderer.render_texture(&node, None);
            if let Err(e) = texture.save_to_png(path) {
                eprintln!("Vorschau konnte nicht gespeichert werden: {e}");
            }
        }
    }

    fn smoke_test(&self) {
        assert!(self.state.borrow().unlocked, "Demo entsperrt");
        assert!(self.entries.row_at_index(0).is_some());
        for action in [gtk::FileChooserAction::Open, gtk::FileChooserAction::Save] {
            let chooser = gtk::FileChooserNative::builder()
                .transient_for(&self.window)
                .action(action)
                .build();
            chooser.show();
            chooser.destroy();
        }
        #[cfg(debug_assertions)]
        {
            assert!(self.debug_menu.is_sensitive());
            self.state.borrow_mut().busy = true;
            self.update_source();
            assert!(!self.debug_menu.is_sensitive());
            self.state.borrow_mut().busy = false;
            self.update_source();
            self.debug_menu
                .popover()
                .unwrap()
                .child()
                .unwrap()
                .downcast::<gtk::Button>()
                .unwrap()
                .emit_clicked();
            let confirmation = self
                .application
                .windows()
                .into_iter()
                .find(|window| window.widget_name() == "debug-export-confirmation")
                .expect("debug export requires confirmation")
                .downcast::<gtk::MessageDialog>()
                .unwrap();
            confirmation.response(gtk::ResponseType::Cancel);
            let error = {
                let state = self.state.borrow();
                let vault = state.vault.as_ref().unwrap();
                vault.export_redacted(&vault.path).unwrap_err()
            };
            self.report_debug_export_error(&error);
            let error_dialog = self
                .application
                .windows()
                .into_iter()
                .find(|window| window.widget_name() == "debug-export-error")
                .expect("debug export errors are visible")
                .downcast::<gtk::MessageDialog>()
                .unwrap();
            assert!(error_dialog.text().unwrap().contains(&error.to_string()));
            error_dialog.response(gtk::ResponseType::Close);
        }
        #[cfg(not(debug_assertions))]
        assert!(named(self.window.upcast_ref(), "debug-menu").is_none());
        assert_eq!(
            self.search.placeholder_text().as_deref(),
            Some(tr("Search").as_str())
        );
        assert_eq!(
            self.unlock_button.label().as_deref(),
            Some(tr("Unlock database").as_str())
        );
        let before_count = self.state.borrow().vault.as_ref().unwrap().cards().len();
        let original_fields: Vec<_> = self
            .current_card()
            .unwrap()
            .fields
            .into_iter()
            .map(|field| (field.name, field.kind))
            .collect();
        self.edit(false);
        let editor = self
            .application
            .windows()
            .into_iter()
            .find(|w| w.widget_name() == "editor-window")
            .expect("editor opens from selected saved record");
        let title = named(editor.upcast_ref(), "editor-title")
            .unwrap()
            .downcast::<gtk::Entry>()
            .unwrap();
        title.set_text("Geänderter Demo-Eintrag");
        let password = named(editor.upcast_ref(), "editor-password-0")
            .unwrap()
            .downcast::<gtk::Entry>()
            .unwrap();
        let apply_field = password.clone();
        let generated = dialogs::generator(
            &editor,
            self.guard(),
            self.copy_callback(),
            Some(Rc::new(move |value| apply_field.set_text(&value))),
        );
        generated.present();
        let mode = named(generated.upcast_ref(), "generator-mode")
            .unwrap()
            .downcast::<gtk::DropDown>()
            .unwrap();
        let output = named(generated.upcast_ref(), "generator-output")
            .unwrap()
            .downcast::<gtk::Entry>()
            .unwrap();
        for index in 0..4 {
            mode.set_selected(index);
            let value = output.text();
            assert!(!value.is_empty());
            match index {
                0 => assert_eq!(value.split('-').count(), 6),
                1 => assert!(value.chars().all(|c| c.is_ascii_alphanumeric())),
                3 => assert!(value.chars().all(|c| c.is_ascii_digit())),
                _ => {}
            }
        }
        mode.set_selected(2);
        let expected = Zeroizing::new(output.text().to_string());
        named(generated.upcast_ref(), "generator-copy")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        assert!(self.state.borrow().clipboard.is_some());
        named(generated.upcast_ref(), "generator-apply")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        assert_eq!(password.text().as_str(), expected.as_str());
        named(editor.upcast_ref(), "editor-save")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        let path = self.state.borrow().path.clone().unwrap();
        let reopened = Vault::open(&path, "synthetic-demo-only").unwrap();
        assert_eq!(reopened.cards().len(), before_count);
        let changed = reopened
            .cards()
            .into_iter()
            .find(|c| c.title == "Geänderter Demo-Eintrag")
            .expect("edited title survives reopen");
        assert_eq!(
            changed
                .fields
                .iter()
                .map(|field| (field.name.clone(), field.kind.clone()))
                .collect::<Vec<_>>(),
            original_fields
        );
        assert!(changed
            .fields
            .iter()
            .any(|f| f.kind == "password" && f.value == *expected));
        let created = Rc::new(RefCell::new(None));
        let captured = created.clone();
        let new_editor = dialogs::editor(
            self.window.upcast_ref(),
            None,
            self.guard(),
            Rc::new(move |_, fields, _, _| {
                *captured.borrow_mut() = Some(fields);
                Ok(())
            }),
            self.copy_callback(),
        );
        let new_title = named(new_editor.upcast_ref(), "editor-title")
            .unwrap()
            .downcast::<gtk::Entry>()
            .unwrap();
        new_title.set_text("Synthetic new entry");
        named(new_editor.upcast_ref(), "editor-save")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        let fields = created.borrow();
        let fields = fields.as_ref().expect("new entry was saved");
        assert_eq!(
            fields
                .iter()
                .map(|field| field.kind.as_str())
                .collect::<Vec<_>>(),
            ["login", "password", "website"]
        );
        assert_eq!(
            fields
                .iter()
                .map(|field| field.name.as_str())
                .collect::<Vec<_>>(),
            [tr("Login"), tr("Password"), tr("Website")]
                .each_ref()
                .map(String::as_str)
        );
        new_editor.destroy();
        let lifecycle_id = self.current_card().unwrap().id;
        let navigation_row = |name: &str| {
            (0..64)
                .filter_map(|index| self.navigation.row_at_index(index))
                .find(|row| row.widget_name() == name)
                .expect("lifecycle navigation row exists")
        };
        let expiring_id = {
            let mut state = self.state.borrow_mut();
            let id = state
                .vault
                .as_mut()
                .unwrap()
                .upsert(
                    None,
                    "Synthetic expired entry",
                    &[Field {
                        name: "Expiry".into(),
                        kind: "expiry".into(),
                        password: false,
                        value: "01/2000".into(),
                    }],
                    "",
                )
                .unwrap();
            state.filter = Filter::Expiring;
            state.selected = Some(id.clone());
            id
        };
        self.refresh();
        let expiring_row = navigation_row("expiring");
        self.navigation.select_row(Some(&expiring_row));
        let expiring_card = self.current_card().expect("expired entry is listed");
        assert_eq!(expiring_card.id, expiring_id);
        assert_eq!(
            expiring_card.expiration.unwrap().status,
            vault::ExpirationStatus::Expired
        );
        assert!(self.add_button.is_sensitive());
        assert!(named(self.detail.upcast_ref(), "edit-entry").is_some());
        let entry_status = self
            .entries
            .row_at_index(0)
            .unwrap()
            .child()
            .unwrap()
            .last_child()
            .unwrap()
            .last_child()
            .unwrap()
            .downcast::<gtk::Label>()
            .unwrap();
        assert_eq!(entry_status.text().as_str(), tr("Expired"));
        self.edit(false);
        let expiration_editor = self
            .application
            .windows()
            .into_iter()
            .find(|window| window.widget_name() == "editor-window")
            .expect("expired entry remains editable");
        named(expiration_editor.upcast_ref(), "editor-title")
            .unwrap()
            .downcast::<gtk::Entry>()
            .unwrap()
            .set_text("Synthetic edited expiration");
        named(expiration_editor.upcast_ref(), "editor-save")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        assert_eq!(
            self.current_card().unwrap().title,
            "Synthetic edited expiration"
        );
        {
            let mut state = self.state.borrow_mut();
            state.filter = Filter::All;
            state.selected = Some(lifecycle_id.clone());
        }
        self.refresh();
        {
            let mut state = self.state.borrow_mut();
            let vault = state.vault.as_mut().unwrap();
            vault.archive(&lifecycle_id).unwrap();
            state.selected = Some(lifecycle_id.clone());
        }
        self.refresh_navigation();
        let archived_row = navigation_row("archived");
        self.navigation.select_row(Some(&archived_row));
        assert!(self.current_card().unwrap().archived);
        assert!(named(self.detail.upcast_ref(), "unarchive-entry").is_some());
        assert!(named(self.detail.upcast_ref(), "edit-entry").is_some());
        assert!(!self.add_button.is_sensitive());

        {
            let mut state = self.state.borrow_mut();
            let vault = state.vault.as_mut().unwrap();
            vault.delete(&lifecycle_id).unwrap();
            state.selected = Some(lifecycle_id.clone());
        }
        self.refresh_navigation();
        let trash_row = navigation_row("trash");
        self.navigation.select_row(Some(&trash_row));
        assert!(self.current_card().unwrap().deleted);
        assert!(self.empty_trash_button.is_visible());
        assert!(self.empty_trash_button.is_sensitive());
        assert!(named(self.detail.upcast_ref(), "restore-entry").is_some());
        assert!(named(self.detail.upcast_ref(), "archive-entry").is_some());
        assert!(named(self.detail.upcast_ref(), "edit-entry").is_none());
        assert!(!self.add_button.is_sensitive());
        self.search.set_text("No matching lifecycle entry");
        self.refresh_entries();
        assert!(self.current_card().is_none());
        assert!(self.empty_trash_button.is_visible());
        assert!(self.empty_trash_button.is_sensitive());
        self.search.set_text("");
        self.refresh_entries();

        {
            let mut state = self.state.borrow_mut();
            let vault = state.vault.as_mut().unwrap();
            vault.restore(&lifecycle_id).unwrap();
            vault.unarchive(&lifecycle_id).unwrap();
            state.filter = Filter::All;
            state.selected = Some(lifecycle_id);
        }
        self.refresh();
        assert!(!self.empty_trash_button.is_visible());
        assert!(self.add_button.is_sensitive());
        let dialog = dialogs::generator(
            self.window.upcast_ref(),
            self.guard(),
            self.copy_callback(),
            None,
        );
        dialog.present();
        self.copy_value("synthetic-clipboard-only");
        assert!(self.state.borrow().clipboard.is_some());
        let stale_guard = self.guard();
        self.lock();
        assert!(!stale_guard());
        assert!(self.state.borrow().vault.is_none());
        assert!(self.state.borrow().clipboard.is_none());
        assert_eq!(self.stack.visible_child_name().as_deref(), Some("locked"));
        println!("GTK smoke OK: unlock, file choosers, select, edit, encrypted save/reopen, generator, clipboard and lock.");
    }
}

fn named(root: &gtk::Widget, name: &str) -> Option<gtk::Widget> {
    if root.widget_name() == name {
        return Some(root.clone());
    }
    let mut child = root.first_child();
    while let Some(widget) = child {
        if let Some(found) = named(&widget, name) {
            return Some(found);
        }
        child = widget.next_sibling();
    }
    None
}

fn set_editable(root: &gtk::Widget, enabled: bool) {
    if root.has_css_class("requires-edit") {
        root.set_sensitive(enabled);
    }
    let mut child = root.first_child();
    while let Some(widget) = child {
        set_editable(&widget, enabled);
        child = widget.next_sibling();
    }
}

fn load_icons_preference() -> bool {
    oauth::config_dir()
        .ok()
        .and_then(|dir| std::fs::read(dir.join("preferences.json")).ok())
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .and_then(|value| value.get("website_icons").and_then(|v| v.as_bool()))
        .unwrap_or(true)
}
fn save_icons_preference(enabled: bool) {
    if let Ok(dir) = oauth::config_dir() {
        if std::fs::create_dir_all(&dir).is_ok() {
            let path = dir.join("preferences.json");
            let _ = std::fs::write(path, format!("{{\"website_icons\":{enabled}}}"));
        }
    }
}

pub fn run(args: Arguments) {
    fonts::register();
    let application = gtk::Application::builder()
        .application_id("io.github.vassiljevnikita.SafeInCloudLinux")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    let args = RefCell::new(Some(args));
    let owner: Rc<RefCell<Option<Rc<Ui>>>> = Rc::new(RefCell::new(None));
    let hold = owner.clone();
    application.connect_activate(move |application| {
        if let Some(args) = args.borrow_mut().take() {
            let provider = gtk::CssProvider::new();
            provider.load_from_data(include_str!("../../assets/style.css"));
            gtk::style_context_add_provider_for_display(
                &gdk::Display::default().expect("GTK display"),
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
            hold.replace(Some(Ui::new(application, args)));
        } else if let Some(ui) = hold.borrow().as_ref() {
            ui.window.present();
        }
    });
    application.run_with_args::<&str>(&[]);
    owner.borrow_mut().take();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a graphical display"]
    fn passkey_badge_and_edit_guard() {
        gtk::init().unwrap();
        let application = gtk::Application::builder()
            .application_id("io.github.vassiljevnikita.SafeInCloudLinux.PasskeyTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        application.register(None::<&gio::Cancellable>).unwrap();
        let xml = br#"<database><card id="1" title="Passkey" type="passkey" star="true"/><card id="2" title="Ordinary"/></database>"#;
        let encrypted = vault::encrypt(xml, "test-only", 2).unwrap();
        let vault = Vault::from_encrypted("unused", &encrypted, "test-only").unwrap();
        let ui = Ui::new(
            &application,
            Arguments {
                smoke: true,
                ..Arguments::default()
            },
        );
        {
            let mut state = ui.state.borrow_mut();
            state.vault = Some(vault);
            state.unlocked = true;
            state.selected = Some("1".into());
        }
        ui.refresh_entries();
        let row = ui.entries.selected_row().unwrap();
        assert!(named(row.upcast_ref(), "passkey-badge").is_some());
        let line = row.child().unwrap();
        assert!(line.first_child().unwrap().has_css_class("avatar"));
        let subtitle = line
            .first_child()
            .unwrap()
            .next_sibling()
            .unwrap()
            .last_child()
            .unwrap()
            .downcast::<gtk::Label>()
            .unwrap();
        assert_eq!(subtitle.text().as_str(), tr("Passkey"));
        assert_eq!(
            line.last_child()
                .unwrap()
                .downcast::<gtk::Image>()
                .unwrap()
                .icon_name()
                .as_deref(),
            Some("starred-symbolic")
        );
        assert!(named(ui.detail.upcast_ref(), "passkey-badge").is_some());
        let edit = named(ui.detail.upcast_ref(), "edit-entry").unwrap();
        assert!(!edit.is_sensitive());
        ui.update_source();
        assert!(!edit.is_sensitive());
        ui.entries.emit_by_name::<()>("row-activated", &[&row]);
        application.activate_action("edit", None);
        assert_eq!(
            ui.status.text().as_str(),
            tr("Passkey — editing is not supported")
        );
        assert!(application
            .windows()
            .iter()
            .all(|w| w.widget_name() != "editor-window"));
        assert!(named(ui.detail.upcast_ref(), "archive-entry")
            .unwrap()
            .is_sensitive());
        {
            let mut state = ui.state.borrow_mut();
            state.vault.as_mut().unwrap().archive("1").unwrap();
            state.filter = Filter::Archived;
            state.selected = Some("1".into());
        }
        ui.refresh_entries();
        assert!(named(ui.detail.upcast_ref(), "passkey-badge").is_some());
        assert!(!named(ui.detail.upcast_ref(), "edit-entry")
            .unwrap()
            .is_sensitive());
        assert!(named(ui.detail.upcast_ref(), "unarchive-entry")
            .unwrap()
            .is_sensitive());
        {
            let mut state = ui.state.borrow_mut();
            state.vault.as_mut().unwrap().delete("1").unwrap();
            state.filter = Filter::Trash;
            state.selected = Some("1".into());
        }
        ui.refresh_entries();
        assert!(named(ui.detail.upcast_ref(), "passkey-badge").is_some());
        assert!(named(ui.detail.upcast_ref(), "edit-entry").is_none());
        assert!(named(ui.detail.upcast_ref(), "restore-entry")
            .unwrap()
            .is_sensitive());
        {
            let mut state = ui.state.borrow_mut();
            state.filter = Filter::All;
            state.selected = Some("2".into());
        }
        ui.refresh_entries();
        assert!(named(
            ui.entries.selected_row().unwrap().upcast_ref(),
            "passkey-badge"
        )
        .is_none());
        assert!(named(ui.detail.upcast_ref(), "passkey-badge").is_none());
        assert!(named(ui.detail.upcast_ref(), "edit-entry")
            .unwrap()
            .is_sensitive());
        ui.window.close();
    }

    #[test]
    #[ignore = "requires a graphical display"]
    fn attachment_list_and_edit_confirmation() {
        gtk::init().unwrap();
        let application = gtk::Application::builder()
            .application_id("io.github.vassiljevnikita.SafeInCloudLinux.AttachmentTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        application.register(None::<&gio::Cancellable>).unwrap();
        let xml = br#"<database><card id="7" title="Test"><file name="test">eJwrSS0uAQAEXQHB</file><file name="remote" external="42"/></card></database>"#;
        let encrypted = vault::encrypt(xml, "test-only", 2).unwrap();
        let vault = Vault::from_encrypted("unused", &encrypted, "test-only").unwrap();
        let card = vault.cards().remove(0);
        let ui = Ui::new(&application, Arguments::default());
        {
            let mut state = ui.state.borrow_mut();
            state.vault = Some(vault);
            state.unlocked = true;
            state.selected = Some(card.id.clone());
        }
        ui.show_detail();
        assert!(named(ui.detail.upcast_ref(), "attachment-list").is_some());

        let saved = Rc::new(RefCell::new(None));
        let make_editor = || {
            let captured = saved.clone();
            dialogs::editor(
                ui.window.upcast_ref(),
                Some(card.clone()),
                Rc::new(|| true),
                Rc::new(move |_, _, _, edits| {
                    *captured.borrow_mut() = Some(edits);
                    Ok(())
                }),
                Rc::new(|_| {}),
            )
        };
        let editor = make_editor();
        editor.present();
        assert!(named(editor.upcast_ref(), "attachment-remove-1").is_none());
        let remove = named(editor.upcast_ref(), "attachment-remove-0")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap();
        remove.emit_clicked();
        let confirmation = gtk::Window::list_toplevels()
            .into_iter()
            .find(|window| window.widget_name() == "attachment-confirmation")
            .unwrap()
            .downcast::<gtk::MessageDialog>()
            .unwrap();
        confirmation.response(gtk::ResponseType::Cancel);
        assert!(remove.is_sensitive());
        remove.emit_clicked();
        let confirmation = gtk::Window::list_toplevels()
            .into_iter()
            .find(|window| window.widget_name() == "attachment-confirmation" && window.is_visible())
            .unwrap()
            .downcast::<gtk::MessageDialog>()
            .unwrap();
        confirmation.response(gtk::ResponseType::Accept);
        assert!(!remove.is_sensitive());
        named(editor.upcast_ref(), "editor-cancel")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        assert!(saved.borrow().is_none());
        assert_eq!(
            ui.state.borrow().vault.as_ref().unwrap().cards()[0]
                .attachments
                .len(),
            2
        );
        editor.destroy();

        let editor = make_editor();
        editor.present();
        named(editor.upcast_ref(), "attachment-remove-0")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        let confirmation = gtk::Window::list_toplevels()
            .into_iter()
            .find(|window| window.widget_name() == "attachment-confirmation" && window.is_visible())
            .unwrap()
            .downcast::<gtk::MessageDialog>()
            .unwrap();
        confirmation.response(gtk::ResponseType::Accept);
        named(editor.upcast_ref(), "editor-save")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        assert!(matches!(
            saved.borrow().as_ref().unwrap().as_slice(),
            [vault::AttachmentEdit::Remove { index: 0 }]
        ));
        editor.destroy();
        ui.state.borrow_mut().unlocked = false;
        ui.window.close();
    }

    #[test]
    #[ignore = "requires a graphical display"]
    fn totp_view_copy_and_editor() {
        gtk::init().unwrap();
        let application = gtk::Application::builder()
            .application_id("io.github.vassiljevnikita.SafeInCloudLinux.TotpTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        application.register(None::<&gio::Cancellable>).unwrap();
        let xml = br#"<database><card id="7" title="Test"><field name="TOTP" type="one_time_password" password="true">otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&amp;period=2</field></card></database>"#;
        let encrypted = vault::encrypt(xml, "test-only", 2).unwrap();
        let vault = Vault::from_encrypted("unused", &encrypted, "test-only").unwrap();
        let card = vault.cards().remove(0);
        let ui = Ui::new(&application, Arguments::default());
        {
            let mut state = ui.state.borrow_mut();
            state.vault = Some(vault);
            state.unlocked = true;
            state.selected = Some(card.id.clone());
        }
        ui.show_detail();
        ui.stack.set_visible_child_name("main");
        let context = glib::MainContext::default();
        while context.pending() {
            context.iteration(false);
        }
        let value = named(ui.detail.upcast_ref(), "totp-value")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap();
        let copy = named(ui.detail.upcast_ref(), "totp-copy")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap();
        let remaining = named(ui.detail.upcast_ref(), "totp-remaining")
            .unwrap()
            .downcast::<gtk::Label>()
            .unwrap();
        let progress = named(ui.detail.upcast_ref(), "totp-progress").unwrap();
        assert!(progress.is_mapped());
        assert!(!remaining.text().is_empty());
        assert!(named(ui.detail.upcast_ref(), "secret-value").is_none());
        let generator = totp::Totp::parse(&card.fields[0].value).unwrap();
        for button in [&value, &copy] {
            let before = generator.now().unwrap().value;
            button.emit_clicked();
            let copied = context
                .block_on(ui.window.clipboard().read_text_future())
                .unwrap()
                .unwrap();
            let after = generator.now().unwrap().value;
            assert!(copied == before || copied == after);
            assert_ne!(copied.as_str(), card.fields[0].value);
        }
        let first = value.label().unwrap();
        let first_remaining = remaining.text();
        let mut countdown_changed = false;
        let deadline = Instant::now() + Duration::from_secs(4);
        while (value.label().as_ref() == Some(&first) || !countdown_changed)
            && Instant::now() < deadline
        {
            while context.pending() {
                context.iteration(false);
            }
            countdown_changed |= remaining.text() != first_remaining;
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(value.label().as_ref(), Some(&first));
        assert!(countdown_changed);
        let before = generator.now().unwrap().value;
        copy.emit_clicked();
        let copied = context
            .block_on(ui.window.clipboard().read_text_future())
            .unwrap()
            .unwrap();
        let after = generator.now().unwrap().value;
        assert!(copied == before || copied == after);

        let invalid = ui.totp_row(&Field {
            name: "Invalid".into(),
            kind: "one_time_password".into(),
            password: false,
            value: "invalid!".into(),
        });
        assert!(!named(invalid.upcast_ref(), "totp-value")
            .unwrap()
            .is_sensitive());
        assert!(!named(invalid.upcast_ref(), "totp-copy")
            .unwrap()
            .is_sensitive());
        assert!(named(invalid.upcast_ref(), "totp-progress").is_none());

        let saved = Rc::new(RefCell::new(None));
        let captured = saved.clone();
        let editor = dialogs::editor(
            ui.window.upcast_ref(),
            Some(card),
            Rc::new(|| true),
            Rc::new(move |_, fields, _, _| {
                *captured.borrow_mut() = Some(fields);
                Ok(())
            }),
            Rc::new(|_| {}),
        );
        editor.present();
        let input = named(editor.upcast_ref(), "editor-totp-0")
            .unwrap()
            .downcast::<gtk::Entry>()
            .unwrap();
        let title = named(editor.upcast_ref(), "editor-title")
            .unwrap()
            .downcast::<gtk::Entry>()
            .unwrap();
        while context.pending() {
            context.iteration(false);
        }
        assert!(!input.property::<bool>("visibility"));
        assert!(input.grab_focus());
        while context.pending() {
            context.iteration(false);
        }
        assert!(input.property::<bool>("visibility"));
        input.set_text("MZXW6===");
        assert!(title.grab_focus());
        while context.pending() {
            context.iteration(false);
        }
        assert!(!input.property::<bool>("visibility"));
        named(editor.upcast_ref(), "editor-save")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        let fields = saved.borrow();
        let fields = fields.as_ref().unwrap();
        assert_eq!(fields[0].value, "MZXW6===");
        assert_eq!(fields[0].kind, "one_time_password");
        assert!(fields[0].password);
        ui.state
            .borrow_mut()
            .vault
            .as_mut()
            .unwrap()
            .upsert(Some("7"), "Test", fields, "")
            .unwrap();
        let restored = ui.state.borrow().vault.as_ref().unwrap().cards();
        assert_eq!(restored[0].fields[0].value, "MZXW6===");
        assert_eq!(restored[0].fields[0].kind, "one_time_password");
        assert!(restored[0].fields[0].password);
        editor.destroy();
        ui.state.borrow_mut().unlocked = false;
        ui.clear_clipboard();
        clear(&ui.detail);
        assert!(ui.state.borrow().clipboard.is_none());
        assert!(ui.detail.first_child().is_none());
        ui.window.close();
    }

    #[test]
    #[ignore = "requires a graphical display"]
    fn totp_lock_clears_session() {
        gtk::init().unwrap();
        let application = gtk::Application::builder()
            .application_id("io.github.vassiljevnikita.SafeInCloudLinux.TotpLockTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        application.register(None::<&gio::Cancellable>).unwrap();
        let xml = br#"<database><card id="7" title="Test"><field name="TOTP" type="one_time_password">GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ</field></card></database>"#;
        let encrypted = vault::encrypt(xml, "test-only", 2).unwrap();
        let vault = Vault::from_encrypted("unused", &encrypted, "test-only").unwrap();
        let ui = Ui::new(
            &application,
            Arguments {
                smoke: true,
                ..Arguments::default()
            },
        );
        {
            let mut state = ui.state.borrow_mut();
            state.vault = Some(vault);
            state.unlocked = true;
            state.selected = Some("7".into());
        }
        ui.show_detail();
        let value = named(ui.detail.upcast_ref(), "totp-value").unwrap();
        let weak_value = value.downgrade();
        value.downcast::<gtk::Button>().unwrap().emit_clicked();
        assert!(ui.state.borrow().clipboard.is_some());
        ui.lock();
        assert!(!ui.state.borrow().unlocked);
        assert!(ui.state.borrow().vault.is_none());
        assert!(ui.state.borrow().clipboard.is_none());
        assert!(ui.detail.first_child().is_none());
        assert!(weak_value.upgrade().is_none());
        ui.window.close();
    }

    #[test]
    #[ignore = "requires a graphical display"]
    fn merge_conflict_values_are_hidden_until_revealed() {
        gtk::init().unwrap();
        let application = gtk::Application::builder()
            .application_id("io.github.vassiljevnikita.SafeInCloudLinux.MergeTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        application.register(None::<&gio::Cancellable>).unwrap();
        let ui = Ui::new(&application, Arguments::default());
        let row = ui.merge_secret_view("synthetic-conflict-secret");
        let label = row.first_child().unwrap().downcast::<gtk::Label>().unwrap();
        let toggle = row
            .last_child()
            .unwrap()
            .downcast::<gtk::ToggleButton>()
            .unwrap();
        assert_eq!(label.text().as_str(), "••••••••");
        toggle.set_active(true);
        assert_eq!(label.text().as_str(), "synthetic-conflict-secret");
        toggle.set_active(false);
        assert_eq!(label.text().as_str(), "••••••••");
        ui.window.close();
    }

    #[test]
    #[ignore = "requires a graphical display"]
    fn merge_dialog_requires_choices_and_respects_cancellation_and_lock() {
        gtk::init().unwrap();
        let application = gtk::Application::builder()
            .application_id("io.github.vassiljevnikita.SafeInCloudLinux.MergeDialogTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        application.register(None::<&gio::Cancellable>).unwrap();
        let ui = Ui::new(&application, Arguments::default());
        ui.state.borrow_mut().unlocked = true;
        let conflicts = [MergeConflict {
            id: "1".into(),
            local: None,
            remote: None,
        }];
        let applied = Rc::new(RefCell::new(Vec::new()));
        let captured = applied.clone();
        let dialog = ui.merge_conflict_dialog(&conflicts, ui.guard(), move |choices| {
            captured.borrow_mut().push(choices);
        });
        dialog.response(gtk::ResponseType::Accept);
        let warning = named(dialog.upcast_ref(), "merge-warning")
            .unwrap()
            .downcast::<gtk::Label>()
            .unwrap();
        assert!(!warning.text().is_empty());
        assert!(applied.borrow().is_empty());
        dialog.response(gtk::ResponseType::Cancel);
        assert!(applied.borrow().is_empty());

        let captured = applied.clone();
        let dialog = ui.merge_conflict_dialog(&conflicts, ui.guard(), move |choices| {
            captured.borrow_mut().push(choices);
        });
        named(dialog.upcast_ref(), "merge-choice-1")
            .unwrap()
            .downcast::<gtk::DropDown>()
            .unwrap()
            .set_selected(2);
        ui.state.borrow_mut().unlocked = false;
        dialog.response(gtk::ResponseType::Accept);
        assert!(applied.borrow().is_empty());

        ui.state.borrow_mut().unlocked = true;
        let captured = applied.clone();
        let dialog = ui.merge_conflict_dialog(&conflicts, ui.guard(), move |choices| {
            captured.borrow_mut().push(choices);
        });
        named(dialog.upcast_ref(), "merge-choice-1")
            .unwrap()
            .downcast::<gtk::DropDown>()
            .unwrap()
            .set_selected(2);
        dialog.response(gtk::ResponseType::Accept);
        assert_eq!(applied.borrow()[0].get("1"), Some(&MergeChoice::Remote));
        ui.window.close();
    }

    #[test]
    #[ignore = "requires a graphical display"]
    fn password_attribute_hides_fields_everywhere() {
        gtk::init().unwrap();
        let application = gtk::Application::builder()
            .application_id("io.github.vassiljevnikita.SafeInCloudLinux.PasswordFieldsTest")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        application.register(None::<&gio::Cancellable>).unwrap();
        let xml = br#"<database><card id="7" title="Test"><field name="Login" type="login" password="true">synthetic-secret</field><field name="Website" type="website" password="true">https://example.invalid</field></card></database>"#;
        let encrypted = vault::encrypt(xml, "test-only", 2).unwrap();
        let vault = Vault::from_encrypted("unused", &encrypted, "test-only").unwrap();
        let card = vault.cards().remove(0);
        let ui = Ui::new(&application, Arguments::default());
        {
            let mut state = ui.state.borrow_mut();
            state.vault = Some(vault);
            state.unlocked = true;
            state.selected = Some(card.id.clone());
        }
        ui.icons_enabled.set_active(true);
        ui.refresh_entries();
        assert!(ui.state.borrow().pending_icons.is_empty());
        let entry_row = ui.entries.row_at_index(0).unwrap();
        let labels = entry_row.child().unwrap().last_child().unwrap();
        let subtitle = labels
            .last_child()
            .unwrap()
            .downcast::<gtk::Label>()
            .unwrap();
        assert_ne!(subtitle.text().as_str(), "synthetic-secret");
        assert!(named(ui.detail.upcast_ref(), "public-value").is_none());
        let value = named(ui.detail.upcast_ref(), "secret-value")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap();
        assert_eq!(value.label().as_deref(), Some("••••••••••••"));
        let row = value.parent().unwrap().parent().unwrap();
        let reveal = row
            .first_child()
            .unwrap()
            .next_sibling()
            .unwrap()
            .downcast::<gtk::ToggleButton>()
            .unwrap();
        reveal.set_active(true);
        assert_eq!(value.label().as_deref(), Some("synthetic-secret"));
        reveal.set_active(false);
        assert_eq!(value.label().as_deref(), Some("••••••••••••"));
        ui.search.set_text("synthetic-secret");
        ui.refresh_entries();
        assert!(ui.entries.row_at_index(0).is_none());
        ui.search.set_text("example.invalid");
        ui.refresh_entries();
        assert!(ui.entries.row_at_index(0).is_none());

        let saved = Rc::new(RefCell::new(None));
        let captured = saved.clone();
        let editor = dialogs::editor(
            ui.window.upcast_ref(),
            Some(card),
            Rc::new(|| true),
            Rc::new(move |_, fields, _, _| {
                *captured.borrow_mut() = Some(fields);
                Ok(())
            }),
            Rc::new(|_| {}),
        );
        for index in 0..2 {
            let input = named(editor.upcast_ref(), &format!("editor-password-{index}"))
                .unwrap()
                .downcast::<gtk::Entry>()
                .unwrap();
            assert!(!input.property::<bool>("visibility"));
        }
        named(editor.upcast_ref(), "editor-save")
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        let saved = saved.borrow();
        let fields = saved.as_ref().unwrap();
        assert_eq!(
            fields.iter().map(|f| f.kind.as_str()).collect::<Vec<_>>(),
            ["login", "website"]
        );
        assert!(fields.iter().all(|f| f.password));
        editor.destroy();
        ui.window.close();
    }

    #[test]
    #[ignore = "requires a graphical display"]
    fn wrong_password_keeps_entry_usable() {
        gtk::init().unwrap();
        let application = gtk::Application::builder()
            .application_id("io.github.vassiljevnikita.SafeInCloudLinux.Test")
            .flags(gio::ApplicationFlags::NON_UNIQUE)
            .build();
        application.register(None::<&gio::Cancellable>).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("test.db");
        std::fs::write(
            &path,
            vault::encrypt(b"<database/>", "test-only", 2).unwrap(),
        )
        .unwrap();
        let ui = Ui::new(
            &application,
            Arguments {
                path: Some(path),
                ..Arguments::default()
            },
        );
        let context = glib::MainContext::default();
        let iterate_until = |phase: &str, predicate: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !predicate() {
                assert!(Instant::now() < deadline, "GTK test timed out: {phase}");
                context.iteration(false);
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        iterate_until("window active", &|| ui.window.is_active());
        assert!(ui.password.grab_focus());
        iterate_until("password focus", &|| {
            gtk::prelude::GtkWindowExt::focus(&ui.window)
                .is_some_and(|focus| focus.is_ancestor(&ui.password))
        });
        ui.password.set_text("incorrect");
        ui.password.emit_by_name::<()>("activate", &[]);
        assert!(ui.state.borrow().busy);
        assert!(!ui.password.is_sensitive());
        iterate_until("unlock", &|| !ui.state.borrow().busy);
        assert!(!ui.state.borrow().unlocked);
        assert!(!ui.unlock_error.text().is_empty());
        assert!(ui.password.is_sensitive());
        assert!(ui.password.text().is_empty());
        assert!(
            gtk::prelude::GtkWindowExt::focus(&ui.window)
                .is_some_and(|focus| focus.is_ancestor(&ui.password)),
            "password entry regains focus after an unsuccessful unlock"
        );
        let until = Instant::now() + Duration::from_secs(2);
        iterate_until("cursor blink", &|| Instant::now() >= until);

        ui.password.set_text("incorrect by button");
        assert!(ui.unlock_button.grab_focus());
        ui.unlock_button.emit_clicked();
        iterate_until("button unlock", &|| !ui.state.borrow().busy);
        assert!(
            gtk::prelude::GtkWindowExt::focus(&ui.window)
                .is_some_and(|focus| focus.is_ancestor(&ui.password)),
            "password entry regains focus after clicking unlock"
        );

        ui.password.set_text("incorrect again");
        ui.password.emit_by_name::<()>("activate", &[]);
        let open_file = ui
            .unlock_button
            .next_sibling()
            .unwrap()
            .first_child()
            .unwrap();
        assert!(open_file.grab_focus());
        iterate_until("second unlock", &|| !ui.state.borrow().busy);
        assert_eq!(
            gtk::prelude::GtkWindowExt::focus(&ui.window).as_ref(),
            Some(&open_file),
            "an intentional focus change is preserved"
        );

        assert!(ui.password.grab_focus());
        ui.password.set_text("test-only");
        ui.password.emit_by_name::<()>("activate", &[]);
        iterate_until("successful retry", &|| !ui.state.borrow().busy);
        assert!(ui.state.borrow().unlocked);
        ui.window.close();
    }
}
